#include "http3.h"

#include "client.h"
#include "conn.h"
#include "draft.h"
#include "log.h"
#include "qpack.h"
#include "session.h"
#include "settings.h"
#include "stream.h"
#include "utils.h"
#include "varint.h"

typedef struct {
    wtf_varint_t type;
    wtf_varint_t length;
} wtf_frame_info;

typedef enum {
    WTF_FRAME_RESULT_SUCCESS,
    WTF_FRAME_RESULT_NEED_MORE_DATA,
    WTF_FRAME_RESULT_INVALID_FRAME,
    WTF_FRAME_RESULT_PROTOCOL_ERROR
} wtf_frame_result_t;

typedef enum {
    WTF_CAPSULE_PARSE_COMPLETE,
    WTF_CAPSULE_PARSE_NEED_MORE_DATA,
    WTF_CAPSULE_PARSE_ERROR
} wtf_capsule_parse_result_t;

static wtf_result_t wtf_http3_send_response(wtf_http3_stream* stream, uint16_t status_code,
                                            const wtf_connection_response_t* response);
static wtf_result_t wtf_http3_flush_qpack_encoder_stream(wtf_connection* conn);
static wtf_result_t wtf_http3_client_start_connect_stream(wtf_http3_stream* stream);
static wtf_result_t wtf_http3_client_send_connect_request(wtf_http3_stream* stream);
static wtf_result_t wtf_session_establish(wtf_http3_stream* stream,
                                          const wtf_connect_response* response);
static wtf_result_t wtf_http3_finish_connect_request(
    wtf_http3_stream* stream, wtf_connection_decision_t decision,
    const wtf_connection_response_t* response);
static bool wtf_http3_process_connect_response(wtf_http3_stream* stream,
                                               wtf_connect_response* response);
static bool wtf_http3_process_complete_connect_request(wtf_http3_stream* stream,
                                                       wtf_connect_request* request);

static size_t wtf_http3_stream_buffer_limit(const wtf_http3_stream* stream)
{
    size_t limit = WTF_MAX_STREAM_BUFFER_SIZE;
    if (stream && stream->connection && stream->connection->local_settings.max_field_section_size) {
        limit = stream->connection->local_settings.max_field_section_size;
    }
    return limit > WTF_MAX_STREAM_BUFFER_SIZE ? WTF_MAX_STREAM_BUFFER_SIZE : limit;
}

static bool wtf_http3_stream_buffer_reserve(wtf_http3_stream* stream, size_t length)
{
    if (!stream) {
        return false;
    }

    size_t limit = wtf_http3_stream_buffer_limit(stream);
    if (length > limit) {
        WTF_LOG_ERROR(stream->connection->context, "http3",
                      "Buffered stream data exceeds limit: %zu > %zu", length, limit);
        return false;
    }

    if (length <= stream->buffered_data_capacity) {
        return true;
    }

    size_t new_capacity = stream->buffered_data_capacity ? stream->buffered_data_capacity : 256;
    while (new_capacity < length) {
        if (new_capacity > limit / 2) {
            new_capacity = limit;
            break;
        }
        new_capacity *= 2;
    }

    uint8_t* buffer = realloc(stream->buffered_data, new_capacity);
    if (!buffer) {
        WTF_LOG_ERROR(stream->connection->context, "http3",
                      "Failed to grow stream buffer to %zu bytes", new_capacity);
        return false;
    }

    stream->buffered_data = buffer;
    stream->buffered_data_capacity = new_capacity;
    return true;
}

static bool wtf_http3_conn_is_live(const wtf_connection* conn)
{
    return conn
        && atomic_load_explicit(&conn->lifecycle, memory_order_acquire) == WTF_LIFECYCLE_LIVE;
}

static bool wtf_http3_conn_failed(const wtf_connection* conn)
{
    return !conn
        || atomic_load_explicit(&conn->http3_status, memory_order_acquire)
            != WTF_HTTP3_STATUS_OK;
}

static bool wtf_http3_stream_is_client_connect(wtf_http3_stream_mode_t mode)
{
    return mode == WTF_HTTP3_STREAM_MODE_CLIENT_CONNECT
        || mode == WTF_HTTP3_STREAM_MODE_CLIENT_CONNECT_SENT
        || mode == WTF_HTTP3_STREAM_MODE_CLIENT_CONNECT_ESTABLISHED;
}

static bool wtf_http3_stream_is_webtransport(wtf_http3_stream_mode_t mode)
{
    return mode == WTF_HTTP3_STREAM_MODE_WEBTRANSPORT_PENDING
        || mode == WTF_HTTP3_STREAM_MODE_WEBTRANSPORT_TRANSFERRED;
}

static bool wtf_http3_stream_is_terminated_state(wtf_internal_stream_state_t state)
{
    return state == WTF_INTERNAL_STREAM_STATE_HALF_CLOSED_REMOTE
        || state == WTF_INTERNAL_STREAM_STATE_CLOSED
        || state == WTF_INTERNAL_STREAM_STATE_RESET
        || state == WTF_INTERNAL_STREAM_STATE_DESTROYED;
}

static void wtf_http3_shutdown_connection(wtf_connection* conn, uint64_t error_code)
{
    if (!conn) {
        return;
    }

    HQUIC quic_connection = NULL;
    const QUIC_API_TABLE* api = NULL;
    bool pinned = false;
    if (!wtf_connection_pin_transport(conn, &quic_connection, &api, &pinned)) {
        return;
    }
    if (!quic_connection) {
        wtf_connection_unpin_transport(conn, api->ConnectionClose, pinned);
        return;
    }
    if (atomic_exchange_explicit(&conn->http3_status, WTF_HTTP3_STATUS_FAILED, memory_order_acq_rel)
        != WTF_HTTP3_STATUS_OK) {
        wtf_connection_unpin_transport(conn, api->ConnectionClose, pinned);
        return;
    }

    api->ConnectionShutdown(quic_connection, QUIC_CONNECTION_SHUTDOWN_FLAG_NONE, error_code);
    wtf_connection_unpin_transport(conn, api->ConnectionClose, pinned);
}

static bool wtf_http3_is_critical_stream_type(uint64_t type)
{
    return type == WTF_STREAM_TYPE_CONTROL || type == WTF_STREAM_TYPE_QPACK_ENCODER
        || type == WTF_STREAM_TYPE_QPACK_DECODER;
}

static void wtf_http3_abort_stream(wtf_http3_stream* stream, uint64_t error_code)
{
    if (!stream) {
        return;
    }

    HQUIC handle = NULL;
    const QUIC_API_TABLE* api = NULL;
    mtx_lock(&stream->mutex);
    if (stream->state != WTF_INTERNAL_STREAM_STATE_DESTROYED) {
        stream->state = WTF_INTERNAL_STREAM_STATE_RESET;
    }
    mtx_unlock(&stream->mutex);

    if (wtf_http3_stream_pin_handle(stream, &handle, &api)) {
        api->StreamShutdown(
            handle,
            QUIC_STREAM_SHUTDOWN_FLAG_ABORT_SEND | QUIC_STREAM_SHUTDOWN_FLAG_ABORT_RECEIVE,
            error_code);
        wtf_http3_stream_unpin_handle(stream);
    }
}

static bool wtf_http3_is_valid_session_id(uint64_t session_id)
{
    return session_id <= WTF_VARINT_MAX && !WTF_STREAM_IS_UNIDIRECTIONAL(session_id)
        && WTF_STREAM_IS_CLIENT_INITIATED(session_id);
}

static bool wtf_http3_validate_session_id_or_shutdown(wtf_connection* conn, uint64_t session_id,
                                                      const char* context)
{
    if (wtf_http3_is_valid_session_id(session_id)) {
        return true;
    }

    WTF_LOG_ERROR(conn->context, "webtransport",
                  "Invalid WebTransport session ID %llu received in %s",
                  (unsigned long long)session_id, context ? context : "WebTransport data");
    wtf_http3_shutdown_connection(conn, WTF_H3_ID_ERROR);
    return false;
}

static bool wtf_http3_stream_buffer_replace(wtf_http3_stream* stream, const uint8_t* data,
                                            size_t length)
{
    if (length == 0) {
        stream->buffered_data_length = 0;
        return true;
    }

    if (!data || !wtf_http3_stream_buffer_reserve(stream, length)) {
        return false;
    }

    memmove(stream->buffered_data, data, length);
    stream->buffered_data_length = length;
    return true;
}

static bool wtf_http3_stream_buffer_append(wtf_http3_stream* stream, const uint8_t* data,
                                           size_t length)
{
    if (!stream || (!data && length > 0)) {
        return false;
    }
    if (length == 0) {
        return true;
    }
    if (stream->buffered_data_length > SIZE_MAX - length) {
        return false;
    }

    size_t new_length = stream->buffered_data_length + length;
    if (!wtf_http3_stream_buffer_reserve(stream, new_length)) {
        return false;
    }

    memcpy(stream->buffered_data + stream->buffered_data_length, data, length);
    stream->buffered_data_length = new_length;
    return true;
}

static uint32_t wtf_http3_pending_connect_limit(const wtf_connection* conn)
{
    uint32_t session_limit = conn && conn->max_sessions ? conn->max_sessions
                                                        : WTF_DEFAULT_MAX_SESSIONS;
    return min(session_limit, WTF_MAX_PENDING_CONNECT_REQUESTS);
}

static bool wtf_http3_connect_processing_ready(const wtf_connection* conn)
{
    return conn && conn->local_settings.state == WTF_SETTINGS_EXCHANGED
        && conn->peer_settings.state == WTF_SETTINGS_EXCHANGED
        && conn->selected_webtransport_draft != WTF_WEBTRANSPORT_DRAFT_NONE;
}

static void wtf_http3_clear_pending_connect_headers(wtf_http3_stream* stream)
{
    if (!stream) {
        return;
    }

    wtf_connection* conn = stream->connection;
    uint8_t* block = NULL;
    if (conn) {
        mtx_lock(&conn->streams_mutex);
        block = stream->pending_connect_header_block;
        if (block) {
            stream->pending_connect_header_block = NULL;
            stream->pending_connect_header_length = 0;
            if (conn->pending_connect_count > 0) {
                conn->pending_connect_count--;
            }
        }
        mtx_unlock(&conn->streams_mutex);
    } else {
        block = stream->pending_connect_header_block;
        stream->pending_connect_header_block = NULL;
        stream->pending_connect_header_length = 0;
    }

    free(block);
}

static bool wtf_http3_queue_connect_headers(wtf_http3_stream* stream, const uint8_t* data,
                                            uint32_t length)
{
    if (!stream || !stream->connection || !data || length == 0) {
        return false;
    }

    size_t limit = wtf_http3_stream_buffer_limit(stream);
    if (length > limit) {
        WTF_LOG_ERROR(stream->connection->context, "connect",
                      "CONNECT header block exceeds buffer limit: %u > %zu", length, limit);
        return false;
    }

    uint8_t* copy = malloc(length);
    if (!copy) {
        WTF_LOG_ERROR(stream->connection->context, "connect",
                      "Failed to buffer CONNECT header block");
        return false;
    }
    memcpy(copy, data, length);

    wtf_connection* conn = stream->connection;
    bool queued = false;

    mtx_lock(&conn->streams_mutex);
    uint32_t pending_limit = wtf_http3_pending_connect_limit(conn);
    if (conn->pending_connect_count >= pending_limit) {
        WTF_LOG_WARN(conn->context, "connect",
                     "Pending CONNECT limit reached (%u) - rejecting stream %llu",
                     pending_limit, (unsigned long long)stream->id);
    } else {
        stream->pending_connect_header_block = copy;
        stream->pending_connect_header_length = length;
        conn->pending_connect_count++;
        queued = true;
    }
    mtx_unlock(&conn->streams_mutex);

    if (!queued) {
        free(copy);
        wtf_http3_abort_stream(stream, WTF_H3_REQUEST_REJECTED);
        return false;
    }

    WTF_LOG_DEBUG(conn->context, "connect",
                  "Buffered CONNECT headers on stream %llu pending SETTINGS",
                  (unsigned long long)stream->id);
    return true;
}

wtf_http3_stream* wtf_http3_stream_create(wtf_connection* conn, HQUIC quic_stream,
                                          uint64_t stream_id)
{
    wtf_http3_stream* stream = malloc(sizeof(wtf_http3_stream));
    if (!stream) {
        return NULL;
    }

    memset(stream, 0, sizeof(*stream));
    if (mtx_init(&stream->mutex, mtx_plain) != thrd_success) {
        free(stream);
        return NULL;
    }

    atomic_init(&stream->ref_count, 1);
    stream->id = stream_id;
    stream->quic_stream = quic_stream;
    stream->connection = conn;
    stream->type = UINT64_MAX;
    stream->state = WTF_INTERNAL_STREAM_STATE_IDLE;
    stream->mode = WTF_HTTP3_STREAM_MODE_UNDECIDED;
    stream->capsule_state = WTF_CAPSULE_STATE_HEADER;
    stream->draft02_datagrams = WTF_DRAFT02_DATAGRAMS_UNREGISTERED;
    wtf_connection_add_ref(conn);

    // Only add to streams map if it's not a placeholder stream
    if (stream_id != UINT64_MAX) {
        mtx_lock(&conn->streams_mutex);
        http3_stream_map_itr itr = http3_stream_map_insert(&conn->streams, stream_id, stream);
        if (http3_stream_map_is_end(itr)) {
            mtx_unlock(&conn->streams_mutex);
            mtx_destroy(&stream->mutex);
            wtf_connection_release(conn);
            free(stream);
            return NULL;
        }
        mtx_unlock(&conn->streams_mutex);
    }

    return stream;
}

void wtf_http3_stream_add_ref(wtf_http3_stream* stream)
{
    if (!stream) {
        return;
    }
    atomic_fetch_add_explicit(&stream->ref_count, 1, memory_order_relaxed);
}

bool wtf_http3_stream_pin_handle(wtf_http3_stream* stream, HQUIC* handle,
                                 const QUIC_API_TABLE** api)
{
    if (!stream || !handle || !api) {
        return false;
    }

    mtx_lock(&stream->mutex);
    if (stream->state == WTF_INTERNAL_STREAM_STATE_DESTROYED || !stream->quic_stream
        || !wtf_http3_conn_is_live(stream->connection) || !stream->connection->context
        || !stream->connection->context->quic_api) {
        mtx_unlock(&stream->mutex);
        return false;
    }
    *handle = stream->quic_stream;
    *api = stream->connection->context->quic_api;
    stream->transport_users++;
    wtf_http3_stream_add_ref(stream);
    mtx_unlock(&stream->mutex);
    return true;
}

void wtf_http3_stream_unpin_handle(wtf_http3_stream* stream)
{
    if (!stream) {
        return;
    }

    HQUIC deferred = NULL;
    QUIC_STREAM_CLOSE_FN close_fn = NULL;
    mtx_lock(&stream->mutex);
    if (stream->transport_users > 0 && --stream->transport_users == 0) {
        deferred = stream->deferred_handle_close;
        close_fn = stream->deferred_close_fn;
        stream->deferred_handle_close = NULL;
        stream->deferred_close_fn = NULL;
    }
    mtx_unlock(&stream->mutex);

    if (deferred && close_fn) {
        close_fn(deferred);
    }
    wtf_http3_stream_release(stream);
}

static void wtf_http3_stream_dispose(wtf_http3_stream* stream)
{
    if (!stream) {
        return;
    }

    HQUIC handle = NULL;
    QUIC_STREAM_CLOSE_FN close_fn = NULL;
    wtf_session* session = NULL;

    mtx_lock(&stream->mutex);
    if (stream->state == WTF_INTERNAL_STREAM_STATE_DESTROYED) {
        mtx_unlock(&stream->mutex);
        return;
    }
    stream->state = WTF_INTERNAL_STREAM_STATE_DESTROYED;
    handle = stream->quic_stream;
    stream->quic_stream = NULL;
    if (handle && stream->connection && stream->connection->context
        && stream->connection->context->quic_api) {
        close_fn = stream->connection->context->quic_api->StreamClose;
        if (stream->transport_users > 0) {
            stream->deferred_handle_close = handle;
            stream->deferred_close_fn = close_fn;
            handle = NULL;
        }
    } else {
        handle = NULL;
    }
    session = stream->webtransport_session;
    stream->webtransport_session = NULL;
    mtx_unlock(&stream->mutex);

    if (handle && close_fn) {
        close_fn(handle);
    }

    if (stream->buffered_data) {
        free(stream->buffered_data);
        stream->buffered_data = NULL;
    }
    wtf_http3_clear_pending_connect_headers(stream);
    if (stream->capsule_buffer && stream->capsule_buffer != stream->capsule_inline) {
        free(stream->capsule_buffer);
        stream->capsule_buffer = NULL;
    }

    if (session) {
        mtx_lock(&session->streams_mutex);
        if (session->connect_stream == stream) {
            session->connect_stream = NULL;
        }
        mtx_unlock(&session->streams_mutex);
        wtf_session_release(session);
    }
}

void wtf_http3_stream_release(wtf_http3_stream* stream)
{
    if (!stream) {
        return;
    }

    if (atomic_fetch_sub_explicit(&stream->ref_count, 1, memory_order_acq_rel) != 1) {
        return;
    }

    wtf_http3_stream_dispose(stream);
    wtf_connection* conn = stream->connection;
    stream->connection = NULL;
    mtx_destroy(&stream->mutex);
    free(stream);
    wtf_connection_release(conn);
}

void wtf_http3_stream_destroy(wtf_http3_stream* stream)
{
    if (!stream) {
        return;
    }

    wtf_http3_stream_dispose(stream);
    wtf_http3_stream_release(stream);
}

static size_t wtf_connection_response_header_bytes(const wtf_connection_response_t* response)
{
    if (!response) {
        return 0;
    }

    size_t total = 0;
    for (size_t i = 0; i < response->header_count; i++) {
        total += strlen(response->headers[i].name) + strlen(response->headers[i].value);
    }
    return total;
}

static void wtf_connection_response_cleanup(wtf_connection_response_t* response)
{
    if (!response) {
        return;
    }

    for (size_t i = 0; i < response->header_count; i++) {
        free((void*)response->headers[i].name);
        free((void*)response->headers[i].value);
    }
    free(response->headers);
    memset(response, 0, sizeof(*response));
}

wtf_result_t wtf_connection_response_add_header(wtf_connection_response_t* response,
                                                const char* name, const char* value)
{
    if (!response || !name || !value || name[0] == ':' || name[0] == '\0') {
        return WTF_ERROR_INVALID_PARAMETER;
    }

    if (response->header_count >= WTF_MAX_CONNECT_RESPONSE_HEADERS) {
        return WTF_ERROR_BUFFER_TOO_SMALL;
    }

    size_t current_bytes = wtf_connection_response_header_bytes(response);
    size_t added_bytes = strlen(name) + strlen(value);
    if (added_bytes > WTF_MAX_CONNECT_RESPONSE_HEADER_BYTES
        || current_bytes + added_bytes > WTF_MAX_CONNECT_RESPONSE_HEADER_BYTES) {
        return WTF_ERROR_BUFFER_TOO_SMALL;
    }

    if (response->header_count == response->header_capacity) {
        size_t new_capacity = response->header_capacity == 0 ? 4 : response->header_capacity * 2;
        if (new_capacity > WTF_MAX_CONNECT_RESPONSE_HEADERS) {
            new_capacity = WTF_MAX_CONNECT_RESPONSE_HEADERS;
        }
        wtf_http_header_t* headers = realloc(response->headers, new_capacity * sizeof(*headers));
        if (!headers) {
            return WTF_ERROR_OUT_OF_MEMORY;
        }
        response->headers = headers;
        response->header_capacity = new_capacity;
    }

    char* copied_name = wtf_strdup(name);
    char* copied_value = wtf_strdup(value);
    if (!copied_name || !copied_value) {
        free(copied_name);
        free(copied_value);
        return WTF_ERROR_OUT_OF_MEMORY;
    }

    response->headers[response->header_count++] = (wtf_http_header_t){
        .name = copied_name,
        .value = copied_value,
    };
    return WTF_SUCCESS;
}

static wtf_connection_request_handle* wtf_connection_request_handle_create(
    wtf_http3_stream* stream)
{
    if (!stream) {
        return NULL;
    }

    wtf_connection_request_handle* handle = calloc(1, sizeof(*handle));
    if (!handle) {
        return NULL;
    }

    if (mtx_init(&handle->mutex, mtx_plain) != thrd_success) {
        free(handle);
        return NULL;
    }

    atomic_init(&handle->ref_count, 1);
    handle->stream = stream;
    wtf_http3_stream_add_ref(stream);
    return handle;
}

void wtf_connection_request_ref(wtf_connection_request_handle_t* handle)
{
    if (!handle) {
        return;
    }

    atomic_fetch_add_explicit(&handle->ref_count, 1, memory_order_relaxed);
}

void wtf_connection_request_unref(wtf_connection_request_handle_t* handle)
{
    if (!handle) {
        return;
    }

    if (atomic_fetch_sub_explicit(&handle->ref_count, 1, memory_order_acq_rel) != 1) {
        return;
    }

    wtf_connection_response_cleanup(&handle->response);
    wtf_http3_stream_release(handle->stream);
    mtx_destroy(&handle->mutex);
    free(handle);
}

wtf_result_t wtf_connection_request_add_response_header(wtf_connection_request_handle_t* handle,
                                                        const char* name, const char* value)
{
    if (!handle) {
        return WTF_ERROR_INVALID_PARAMETER;
    }

    mtx_lock(&handle->mutex);
    if (handle->state != WTF_REQUEST_HANDLE_PENDING) {
        mtx_unlock(&handle->mutex);
        return WTF_ERROR_INVALID_STATE;
    }
    wtf_result_t result = wtf_connection_response_add_header(&handle->response, name, value);
    mtx_unlock(&handle->mutex);
    return result;
}

wtf_result_t wtf_connection_request_complete(wtf_connection_request_handle_t* handle,
                                             wtf_connection_decision_t decision)
{
    if (!handle || decision == WTF_CONNECTION_DEFER) {
        return WTF_ERROR_INVALID_PARAMETER;
    }

    mtx_lock(&handle->mutex);
    if (handle->state != WTF_REQUEST_HANDLE_PENDING) {
        mtx_unlock(&handle->mutex);
        return WTF_ERROR_INVALID_STATE;
    }
    handle->state = WTF_REQUEST_HANDLE_COMPLETED;
    mtx_unlock(&handle->mutex);

    wtf_result_t result = wtf_http3_finish_connect_request(
        handle->stream, decision, &handle->response);
    wtf_connection_request_unref(handle);
    return result;
}

static void wtf_http3_stream_retire_transferred(wtf_http3_stream* stream)
{
    if (!stream || stream->mode != WTF_HTTP3_STREAM_MODE_WEBTRANSPORT_TRANSFERRED) {
        return;
    }

    wtf_connection* conn = stream->connection;
    bool release_map_ref = false;

    if (wtf_http3_conn_is_live(conn) && stream->id != UINT64_MAX) {
        mtx_lock(&conn->streams_mutex);
        http3_stream_map_itr itr = http3_stream_map_get(&conn->streams, stream->id);
        if (!http3_stream_map_is_end(itr) && itr.data->val == stream) {
            http3_stream_map_erase(&conn->streams, stream->id);
            release_map_ref = true;
        }
        mtx_unlock(&conn->streams_mutex);
    }

    if (release_map_ref) {
        wtf_http3_stream_release(stream);
    }
    wtf_http3_stream_destroy(stream);
}

bool wtf_http3_create_control_stream(wtf_connection* conn)
{
    WTF_LOG_INFO(conn->context, "http3", "Creating control stream...");

    // Control streams are NOT associated with WebTransport sessions
    wtf_http3_stream* stream = wtf_http3_stream_create(conn, NULL, UINT64_MAX);
    if (!stream) {
        WTF_LOG_ERROR(conn->context, "conn", "Failed to create control stream context");
        return false;
    }

    stream->type = WTF_STREAM_TYPE_CONTROL;
    // Control stream is connection infrastructure, not session-specific
    conn->control_stream = stream;

    HQUIC control_stream;
    QUIC_STATUS status = conn->context->quic_api->StreamOpen(
        conn->quic_connection, QUIC_STREAM_OPEN_FLAG_UNIDIRECTIONAL, wtf_http3_stream_callback,
        stream, &control_stream);

    if (QUIC_FAILED(status)) {
        WTF_LOG_ERROR(conn->context, "conn", "Failed to create control stream: 0x%x",
                      status);
        conn->control_stream = NULL;
        wtf_http3_stream_destroy(stream);
        return false;
    }

    stream->quic_stream = control_stream;

    status = conn->context->quic_api->StreamStart(
        control_stream, QUIC_STREAM_START_FLAG_NONE);
    if (QUIC_FAILED(status) && status != QUIC_STATUS_PENDING) {
        WTF_LOG_ERROR(conn->context, "conn", "StreamStart failed for control stream: 0x%x",
                      status);
        conn->control_stream = NULL;
        wtf_http3_stream_destroy(stream);
        return false;
    }

    WTF_LOG_INFO(conn->context, "http3", "Control stream creation initiated");
    return true;
}

bool wtf_http3_create_qpack_streams(wtf_connection* conn)
{
    WTF_LOG_INFO(conn->context, "http3", "Creating QPACK streams...");

    // QPACK encoder stream - connection infrastructure, not session-specific
    wtf_http3_stream* enc_stream = wtf_http3_stream_create(conn, NULL, UINT64_MAX);
    if (!enc_stream) {
        WTF_LOG_ERROR(conn->context, "conn", "Failed to create encoder stream context");
        return false;
    }

    enc_stream->type = WTF_STREAM_TYPE_QPACK_ENCODER;
    conn->qpack_encoder_stream = enc_stream;

    HQUIC encoder_stream = NULL;
    QUIC_STATUS status = conn->context->quic_api->StreamOpen(
        conn->quic_connection, QUIC_STREAM_OPEN_FLAG_UNIDIRECTIONAL, wtf_http3_stream_callback,
        enc_stream, &encoder_stream);

    if (QUIC_FAILED(status)) {
        WTF_LOG_ERROR(conn->context, "conn", "StreamOpen failed for encoder stream: 0x%x",
                      status);
        conn->qpack_encoder_stream = NULL;
        wtf_http3_stream_destroy(enc_stream);
        return false;
    }

    enc_stream->quic_stream = encoder_stream;

    status = conn->context->quic_api->StreamStart(
        encoder_stream, QUIC_STREAM_START_FLAG_NONE);
    if (QUIC_FAILED(status) && status != QUIC_STATUS_PENDING) {
        WTF_LOG_ERROR(conn->context, "conn", "StreamStart failed for encoder stream: 0x%x",
                      status);
        conn->qpack_encoder_stream = NULL;
        wtf_http3_stream_destroy(enc_stream);
        return false;
    }

    WTF_LOG_DEBUG(conn->context, "http3", "QPACK encoder stream creation initiated");

    // QPACK decoder stream - connection infrastructure, not session-specific
    wtf_http3_stream* dec_stream = wtf_http3_stream_create(conn, NULL, UINT64_MAX);
    if (!dec_stream) {
        WTF_LOG_ERROR(conn->context, "conn", "Failed to create decoder stream context");
        return false;
    }

    dec_stream->type = WTF_STREAM_TYPE_QPACK_DECODER;
    conn->qpack_decoder_stream = dec_stream;

    HQUIC decoder_stream = NULL;
    status = conn->context->quic_api->StreamOpen(
        conn->quic_connection, QUIC_STREAM_OPEN_FLAG_UNIDIRECTIONAL, wtf_http3_stream_callback,
        dec_stream, &decoder_stream);

    if (QUIC_FAILED(status)) {
        WTF_LOG_ERROR(conn->context, "conn", "StreamOpen failed for decoder stream: 0x%x",
                      status);
        conn->qpack_decoder_stream = NULL;
        wtf_http3_stream_destroy(dec_stream);
        return false;
    }

    dec_stream->quic_stream = decoder_stream;

    status = conn->context->quic_api->StreamStart(
        decoder_stream, QUIC_STREAM_START_FLAG_NONE);
    if (QUIC_FAILED(status) && status != QUIC_STATUS_PENDING) {
        WTF_LOG_ERROR(conn->context, "conn", "StreamStart failed for decoder stream: 0x%x",
                      status);
        conn->qpack_decoder_stream = NULL;
        wtf_http3_stream_destroy(dec_stream);
        return false;
    }

    WTF_LOG_DEBUG(conn->context, "http3", "QPACK decoder stream creation initiated");
    WTF_LOG_INFO(conn->context, "http3", "QPACK streams creation initiated successfully");
    return true;
}

static bool wtf_http3_has_initial_webtransport_credit(const wtf_settings* settings)
{
    return settings->wt_initial_max_data != 0 || settings->wt_initial_max_streams_bidi != 0
        || settings->wt_initial_max_streams_uni != 0;
}

static bool wtf_http3_validate_settings(wtf_connection* conn)
{
    if (!conn) {
        return false;
    }

    if (conn->selected_webtransport_draft == WTF_WEBTRANSPORT_DRAFT_NONE) {
        WTF_LOG_TRACE(conn->context, "settings",
                      "No supported WebTransport draft enabled by peer");
        return false;
    }

    conn->flow_control = WTF_FLOW_CONTROL_DISABLED;

    switch (conn->selected_webtransport_draft) {
        case WTF_WEBTRANSPORT_DRAFT_15: {
            if (conn->role == WTF_ENDPOINT_CLIENT
                && !wtf_settings_has_capability(&conn->peer_settings, WTF_CAP_CONNECT_PROTOCOL)) {
                WTF_LOG_TRACE(conn->context, "settings",
                              "CONNECT protocol not enabled by draft-15 peer");
                return false;
            }

            if (!wtf_settings_has_capability(&conn->peer_settings, WTF_CAP_H3_DATAGRAM_RFC)) {
                WTF_LOG_TRACE(conn->context, "settings",
                              "RFC H3 datagrams not enabled by draft-15 peer");
                return false;
            }

            if (wtf_http3_has_initial_webtransport_credit(&conn->local_settings)
                && wtf_http3_has_initial_webtransport_credit(&conn->peer_settings)) {
                conn->flow_control = WTF_FLOW_CONTROL_ENABLED;
            }
            return true;
        }

        case WTF_WEBTRANSPORT_DRAFT_07:
            if (conn->role == WTF_ENDPOINT_CLIENT
                && !wtf_settings_has_capability(&conn->peer_settings, WTF_CAP_CONNECT_PROTOCOL)) {
                WTF_LOG_TRACE(conn->context, "settings",
                              "CONNECT protocol not enabled by peer");
                return false;
            }
            if (!wtf_settings_has_capability(&conn->peer_settings, WTF_CAP_H3_DATAGRAM_RFC)) {
                WTF_LOG_TRACE(conn->context, "settings",
                              "RFC H3 datagrams not enabled by peer");
                return false;
            }
            return true;

        case WTF_WEBTRANSPORT_DRAFT_02:
            if (wtf_connection_uses_original_draft02(conn)
                && !wtf_settings_has_capability(&conn->peer_settings,
                                                WTF_CAP_H3_DATAGRAM_DRAFT04)) {
                WTF_LOG_TRACE(conn->context, "settings",
                              "H3 datagrams not enabled by draft-02 peer");
                return false;
            }
            return true;

        case WTF_WEBTRANSPORT_DRAFT_NONE:
        default:
            return false;
    }
}

static const char* wtf_http3_protocol_for_draft(wtf_webtransport_draft_t draft)
{
    switch (draft) {
        case WTF_WEBTRANSPORT_DRAFT_15:
            return WTF_WEBTRANSPORT_PROTOCOL_DRAFT15;
        case WTF_WEBTRANSPORT_DRAFT_07:
        case WTF_WEBTRANSPORT_DRAFT_02:
            return WTF_WEBTRANSPORT_PROTOCOL_DRAFT02;
        default:
            return NULL;
    }
}

static bool wtf_http3_process_pending_connects(wtf_connection* conn)
{
    if (!conn || !wtf_http3_connect_processing_ready(conn) || conn->pending_connect_count == 0) {
        return true;
    }

    wtf_http3_stream* pending[WTF_MAX_PENDING_CONNECT_REQUESTS] = {0};
    size_t pending_count = 0;

    mtx_lock(&conn->streams_mutex);
    for (http3_stream_map_itr itr = http3_stream_map_first(&conn->streams);
         !http3_stream_map_is_end(itr) && pending_count < ARRAYSIZE(pending);
         itr = http3_stream_map_next(itr)) {
        wtf_http3_stream* stream = itr.data->val;
        if (stream && stream->pending_connect_header_block) {
            wtf_http3_stream_add_ref(stream);
            pending[pending_count++] = stream;
        }
    }
    mtx_unlock(&conn->streams_mutex);

    for (size_t i = 0; i < pending_count; i++) {
        wtf_http3_stream* stream = pending[i];
        mtx_lock(&stream->mutex);
        bool terminated = wtf_http3_stream_is_terminated_state(stream->state);
        mtx_unlock(&stream->mutex);

        if (terminated) {
            wtf_http3_clear_pending_connect_headers(stream);
            wtf_http3_stream_release(stream);
            continue;
        }

        wtf_connect_request request = {0};

        WTF_LOG_DEBUG(conn->context, "connect",
                      "Processing buffered CONNECT headers on stream %llu",
                      (unsigned long long)stream->id);

        wtf_result_t parse_result = wtf_qpack_parse_connect_headers(
            conn->context, stream, stream->pending_connect_header_block,
            stream->pending_connect_header_length, &request);
        wtf_http3_clear_pending_connect_headers(stream);

        if (parse_result == WTF_SUCCESS) {
            wtf_http3_process_complete_connect_request(stream, &request);
        } else {
            WTF_LOG_ERROR(conn->context, "connect",
                          "Buffered CONNECT headers failed to decode on stream %llu",
                          (unsigned long long)stream->id);
            wtf_connect_request_cleanup(&request);
            wtf_http3_send_response(stream, 400, NULL);
        }

        wtf_http3_stream_release(stream);
    }

    return true;
}

static bool wtf_http3_handle_settings_exchange(wtf_connection* conn)
{
    if (!conn) {
        return false;
    }

    if (conn->role == WTF_ENDPOINT_CLIENT) {
        wtf_client_mark_transport_ready(conn->client);
        return wtf_http3_client_drain_pending_connects(conn);
    }

    return wtf_http3_process_pending_connects(conn);
}

static wtf_frame_result_t wtf_http3_process_settings_frame(wtf_http3_stream* stream,
                                                           const uint8_t* data, size_t data_len)
{
    if (!wtf_settings_decode_frame(stream->connection, data, data_len)) {
        WTF_LOG_ERROR(stream->connection->context, "http3",
                      "Failed to decode SETTINGS frame on stream %llu",
                      (unsigned long long)stream->id);
        wtf_http3_shutdown_connection(stream->connection, WTF_H3_SETTINGS_ERROR);
        return WTF_FRAME_RESULT_PROTOCOL_ERROR;
    }

    stream->connection->selected_webtransport_draft = wtf_draft_select(
        stream->connection->requested_webtransport_draft, &stream->connection->peer_settings,
        stream->connection->reliable_reset == WTF_RELIABLE_RESET_NEGOTIATED);

    if (!wtf_http3_validate_settings(stream->connection)) {
        WTF_LOG_ERROR(stream->connection->context, "settings",
                      "Peer SETTINGS do not meet WebTransport requirements");
        wtf_http3_shutdown_connection(stream->connection, WTF_WEBTRANSPORT_REQUIREMENTS_NOT_MET);
        return WTF_FRAME_RESULT_PROTOCOL_ERROR;
    }

    stream->connection->peer_settings.state = WTF_SETTINGS_EXCHANGED;

    if (!wtf_qpack_init_encoder(stream->connection->context, &stream->connection->qpack)) {
        WTF_LOG_ERROR(stream->connection->context, "settings",
                      "Failed to initialize QPACK encoder");
        return WTF_FRAME_RESULT_INVALID_FRAME;
    }

    if (wtf_http3_flush_qpack_encoder_stream(stream->connection) != WTF_SUCCESS) {
        WTF_LOG_ERROR(stream->connection->context, "qpack",
                      "Failed to flush initial QPACK encoder updates");
        return WTF_FRAME_RESULT_INVALID_FRAME;
    }

    if (!wtf_http3_handle_settings_exchange(stream->connection)) {
        return WTF_FRAME_RESULT_INVALID_FRAME;
    }

    return WTF_FRAME_RESULT_SUCCESS;
}

static wtf_result_t wtf_http3_requeue_qpack_encoder_data(wtf_connection* conn, const uint8_t* data,
                                                         size_t length)
{
    if (!conn || !data || length == 0) {
        return WTF_SUCCESS;
    }

    wtf_result_t result = WTF_SUCCESS;
    mtx_lock(&conn->qpack.mutex);
    if (conn->qpack.tsu_buf_sz + length <= sizeof(conn->qpack.tsu_buf)) {
        memmove(conn->qpack.tsu_buf + length, conn->qpack.tsu_buf, conn->qpack.tsu_buf_sz);
        memcpy(conn->qpack.tsu_buf, data, length);
        conn->qpack.tsu_buf_sz += length;
    } else {
        result = WTF_ERROR_BUFFER_TOO_SMALL;
    }
    mtx_unlock(&conn->qpack.mutex);
    return result;
}

static wtf_result_t wtf_http3_flush_qpack_encoder_stream(wtf_connection* conn)
{
    if (!conn || !conn->context || !conn->context->quic_api) {
        return WTF_ERROR_INVALID_PARAMETER;
    }

    wtf_http3_stream* encoder_stream = NULL;
    mtx_lock(&conn->streams_mutex);
    if (conn->qpack_encoder_stream && conn->qpack_encoder_stream->quic_stream
        && conn->qpack_encoder_stream->state == WTF_INTERNAL_STREAM_STATE_OPEN) {
        encoder_stream = conn->qpack_encoder_stream;
        wtf_http3_stream_add_ref(encoder_stream);
    }
    mtx_unlock(&conn->streams_mutex);

    if (!encoder_stream) {
        return WTF_SUCCESS;
    }

    mtx_lock(&conn->qpack.mutex);
    if (conn->qpack.encoder_state != WTF_QPACK_ENCODER_READY || conn->qpack.tsu_buf_sz == 0) {
        mtx_unlock(&conn->qpack.mutex);
        wtf_http3_stream_release(encoder_stream);
        return WTF_SUCCESS;
    }

    size_t length = conn->qpack.tsu_buf_sz;
    if (length > UINT32_MAX) {
        mtx_unlock(&conn->qpack.mutex);
        wtf_http3_stream_release(encoder_stream);
        return WTF_ERROR_BUFFER_TOO_SMALL;
    }

    wtf_internal_send_context* send_ctx = NULL;
    uint8_t* payload = NULL;
    wtf_result_t context_result = wtf_internal_send_context_create(length, &send_ctx, &payload);
    if (context_result != WTF_SUCCESS) {
        mtx_unlock(&conn->qpack.mutex);
        wtf_http3_stream_release(encoder_stream);
        return context_result;
    }

    memcpy(payload, conn->qpack.tsu_buf, length);
    conn->qpack.tsu_buf_sz = 0;
    mtx_unlock(&conn->qpack.mutex);

    HQUIC handle = NULL;
    const QUIC_API_TABLE* api = NULL;
    if (!wtf_http3_stream_pin_handle(encoder_stream, &handle, &api)) {
        wtf_http3_requeue_qpack_encoder_data(conn, payload, length);
        wtf_internal_send_context_destroy(send_ctx);
        wtf_http3_stream_release(encoder_stream);
        return WTF_ERROR_INVALID_STATE;
    }

    QUIC_STATUS status = api->StreamSend(
        handle, (QUIC_BUFFER*)send_ctx->buffers, 1, QUIC_SEND_FLAG_NONE, send_ctx);
    wtf_http3_stream_unpin_handle(encoder_stream);

    if (QUIC_FAILED(status)) {
        wtf_result_t result = wtf_quic_status_to_result(status);
        wtf_http3_requeue_qpack_encoder_data(conn, payload, length);
        wtf_internal_send_context_destroy(send_ctx);
        wtf_http3_stream_release(encoder_stream);
        return result;
    }

    WTF_LOG_DEBUG(conn->context, "qpack", "Sent %zu bytes on QPACK encoder stream", length);
    wtf_http3_stream_release(encoder_stream);
    return WTF_SUCCESS;
}

static wtf_frame_result_t wtf_http3_process_goaway_frame(wtf_http3_stream* stream,
                                                         const uint8_t* data, size_t data_len)
{
    size_t offset = 0;
    uint64_t stream_id;

    if (!wtf_varint_decode(data_len, data, &offset, &stream_id) || offset != data_len) {
        WTF_LOG_ERROR(stream->connection->context, "http3",
                      "Invalid GOAWAY payload");
        wtf_http3_shutdown_connection(stream->connection, WTF_H3_FRAME_ERROR);
        return WTF_FRAME_RESULT_INVALID_FRAME;
    }

    WTF_LOG_INFO(stream->connection->context, "http3", "Received GOAWAY for stream ID %llu",
                 (unsigned long long)stream_id);

    stream->connection->state = WTF_CONNECTION_STATE_CLOSING;

    wtf_connection* conn = stream->connection;
    size_t session_count = 0;
    wtf_session** sessions = NULL;

    mtx_lock(&conn->sessions_mutex);
    session_count = session_map_size(&conn->sessions);
    if (session_count > 0) {
        sessions = malloc(sizeof(wtf_session*) * session_count);
        if (sessions) {
            size_t session_index = 0;
            for (session_map_itr itr = session_map_first(&conn->sessions);
                 !session_map_is_end(itr) && session_index < session_count;
                 itr = session_map_next(itr)) {
                wtf_session* session = itr.data->val;
                wtf_session_add_ref(session);
                sessions[session_index++] = session;
            }
            session_count = session_index;
        } else {
            session_count = 0;
        }
    }
    mtx_unlock(&conn->sessions_mutex);

    for (size_t i = 0; i < session_count; i++) {
        wtf_session* session = sessions[i];
        bool should_drain = false;
        wtf_session_callback_t callback = NULL;
        void* user_context = NULL;

        mtx_lock(&session->streams_mutex);
        if (session->state == WTF_SESSION_CONNECTED) {
            session->state = WTF_SESSION_DRAINING;
            callback = session->callback;
            user_context = session->user_context;
            should_drain = true;
        }
        mtx_unlock(&session->streams_mutex);

        if (should_drain) {
            WTF_LOG_INFO(conn->context, "session", "Draining session %llu due to GOAWAY",
                         (unsigned long long)session->id);

            wtf_session_send_capsule(session, WTF_CAPSULE_DRAIN_WEBTRANSPORT_SESSION, NULL, 0);

            if (callback) {
                wtf_session_event_t event = {.type = WTF_SESSION_EVENT_DRAINING,
                                             .session = (wtf_session_t*)session,
                                             .user_context = user_context};
                callback(&event);
            }
        }

        wtf_session_release(session);
    }

    free(sessions);
    return WTF_FRAME_RESULT_SUCCESS;
}

static wtf_capsule_parse_result_t wtf_http3_parse_capsule(wtf_http3_stream* stream,
                                                          const uint8_t* data, size_t length,
                                                          wtf_capsule* capsule, size_t* consumed)
{
    if (!stream || !data || !capsule || !consumed || length == 0) {
        return WTF_CAPSULE_PARSE_ERROR;
    }

    size_t offset = 0;
    *consumed = 0;

    if (stream->capsule_state == WTF_CAPSULE_STATE_HEADER) {
        bool complete = false;
        while (offset < length && stream->capsule_header_length < sizeof(stream->capsule_header)) {
            stream->capsule_header[stream->capsule_header_length++] = data[offset++];
            size_t header_offset = 0;
            if (wtf_varint_decode(stream->capsule_header_length, stream->capsule_header,
                                  &header_offset, &stream->capsule_type)
                && wtf_varint_decode(stream->capsule_header_length, stream->capsule_header,
                                     &header_offset, &stream->capsule_length)) {
                complete = true;
                break;
            }
        }
        *consumed = offset;
        if (!complete) {
            if (stream->capsule_header_length == sizeof(stream->capsule_header)) {
                return WTF_CAPSULE_PARSE_ERROR;
            }
            return WTF_CAPSULE_PARSE_NEED_MORE_DATA;
        }

        stream->capsule_state = WTF_CAPSULE_STATE_PAYLOAD;
        stream->capsule_bytes_read = 0;

        if (stream->capsule_length > 0) {
            if (stream->capsule_length > WTF_MAX_DATAGRAM_SIZE) {
                WTF_LOG_ERROR(stream->connection->context, "capsule",
                              "Capsule too large: %llu bytes",
                              (unsigned long long)stream->capsule_length);
                return WTF_CAPSULE_PARSE_ERROR;
            }

            if (stream->capsule_buffer && stream->capsule_buffer != stream->capsule_inline) {
                free(stream->capsule_buffer);
            }

            if (stream->capsule_length <= sizeof(stream->capsule_inline)) {
                stream->capsule_buffer = stream->capsule_inline;
            } else {
                stream->capsule_buffer = malloc((size_t)stream->capsule_length);
                if (!stream->capsule_buffer) {
                    return WTF_CAPSULE_PARSE_ERROR;
                }
            }
        }
    }

    size_t available_data = length - offset;
    size_t bytes_needed = (size_t)stream->capsule_length - stream->capsule_bytes_read;
    size_t bytes_to_copy = min(available_data, bytes_needed);

    if (bytes_to_copy > 0 && stream->capsule_buffer) {
        memcpy(stream->capsule_buffer + stream->capsule_bytes_read, data + offset, bytes_to_copy);
        stream->capsule_bytes_read += bytes_to_copy;
    }

    *consumed = offset + bytes_to_copy;

    if (stream->capsule_bytes_read >= (size_t)stream->capsule_length) {
        capsule->type = stream->capsule_type;
        capsule->length = stream->capsule_length;
        capsule->data = stream->capsule_buffer;

        stream->capsule_state = WTF_CAPSULE_STATE_HEADER;
        stream->capsule_header_length = 0;
        stream->capsule_length = 0;
        stream->capsule_bytes_read = 0;
        stream->capsule_buffer = NULL;

        return WTF_CAPSULE_PARSE_COMPLETE;
    }

    return WTF_CAPSULE_PARSE_NEED_MORE_DATA;
}

static bool wtf_http3_register_draft02_datagrams(wtf_http3_stream* stream,
                                                const wtf_capsule* capsule)
{
    wtf_connection* conn = stream->connection;
    bool draft02 = wtf_connection_uses_original_draft02(conn);
    if (conn->peer_settings.state == WTF_SETTINGS_EXCHANGED && !draft02) {
        return true;
    }

    size_t offset = 0;
    uint64_t format = 0;
    if (conn->role != WTF_ENDPOINT_SERVER || capsule->length == 0
        || !wtf_varint_decode((size_t)capsule->length, capsule->data, &offset, &format)
        || format != WTF_DRAFT02_DATAGRAM_FORMAT || offset != capsule->length) {
        return !draft02;
    }

    mtx_lock(&conn->sessions_mutex);
    stream->draft02_datagrams = WTF_DRAFT02_DATAGRAMS_REGISTERED;
    session_map_itr itr = session_map_get(&conn->sessions, stream->id);
    if (!session_map_is_end(itr)) {
        atomic_store_explicit(&itr.data->val->draft02_datagrams, WTF_DRAFT02_DATAGRAMS_REGISTERED,
                              memory_order_release);
    }
    mtx_unlock(&conn->sessions_mutex);
    return true;
}

static wtf_frame_result_t wtf_http3_process_webtransport_capsules(
    wtf_http3_stream* stream, const uint8_t* data, size_t length)
{
    wtf_connection* conn = stream->connection;
    mtx_lock(&stream->mutex);
    wtf_session* session = stream->webtransport_session;
    if (session) {
        wtf_session_add_ref(session);
    }
    mtx_unlock(&stream->mutex);

    bool active = false;
    if (session) {
        mtx_lock(&session->streams_mutex);
        active = session->state == WTF_SESSION_CONNECTED || session->state == WTF_SESSION_DRAINING;
        mtx_unlock(&session->streams_mutex);
    }
    bool waiting_for_draft02_session = !session && conn->role == WTF_ENDPOINT_SERVER
        && stream->mode == WTF_HTTP3_STREAM_MODE_CONNECT_HEADERS_DONE
        && (conn->peer_settings.state != WTF_SETTINGS_EXCHANGED
            || wtf_connection_uses_original_draft02(conn));
    if (!active && !waiting_for_draft02_session) {
        if (session) {
            wtf_session_release(session);
        }
        return WTF_FRAME_RESULT_SUCCESS;
    }

    size_t offset = 0;
    while (offset < length) {
        wtf_capsule capsule;
        size_t consumed = 0;
        wtf_capsule_parse_result_t result = wtf_http3_parse_capsule(
            stream, data + offset, length - offset, &capsule, &consumed);
        if (result == WTF_CAPSULE_PARSE_ERROR || consumed == 0) {
            if (session) {
                wtf_session_release(session);
            }
            return WTF_FRAME_RESULT_INVALID_FRAME;
        }
        offset += consumed;
        if (result == WTF_CAPSULE_PARSE_COMPLETE) {
            bool processed = capsule.type == WTF_DRAFT02_REGISTER_DATAGRAM
                ? wtf_http3_register_draft02_datagrams(stream, &capsule)
                : !active || wtf_session_process_capsule(session, &capsule);
            if (capsule.data && capsule.data != stream->capsule_inline) {
                free(capsule.data);
            }
            if (!processed) {
                if (session) {
                    wtf_session_release(session);
                }
                return WTF_FRAME_RESULT_PROTOCOL_ERROR;
            }
        }
    }
    if (session) {
        wtf_session_release(session);
    }
    return WTF_FRAME_RESULT_SUCCESS;
}

static wtf_frame_result_t wtf_http3_process_headers_frame(wtf_http3_stream* stream,
                                                          const uint8_t* data, uint32_t length,
                                                          wtf_connect_request* pending_request,
                                                          bool* has_connect_headers)
{
    // HEADERS frames should only be processed on bidirectional streams (CONNECT requests)
    if (!WTF_STREAM_IS_UNIDIRECTIONAL(stream->id)) {
        if (stream->connection->role == WTF_ENDPOINT_CLIENT) {
            if (!wtf_http3_stream_is_client_connect(stream->mode)) {
                WTF_LOG_ERROR(stream->connection->context, "http3",
                              "Unexpected response HEADERS on non-CONNECT client stream %llu",
                              (unsigned long long)stream->id);
                return WTF_FRAME_RESULT_PROTOCOL_ERROR;
            }

            wtf_connect_response response = {0};
            wtf_result_t parse_result = wtf_qpack_parse_response_headers(
                stream->connection->context, stream, data, length, &response);
            if (parse_result != WTF_SUCCESS) {
                return WTF_FRAME_RESULT_INVALID_FRAME;
            }

            bool processed = wtf_http3_process_connect_response(stream, &response);
            wtf_connect_response_cleanup(&response);
            return processed ? WTF_FRAME_RESULT_SUCCESS : WTF_FRAME_RESULT_PROTOCOL_ERROR;
        }

        stream->mode = WTF_HTTP3_STREAM_MODE_CONNECT_HEADERS_DONE;
        if (!wtf_http3_connect_processing_ready(stream->connection)) {
            return wtf_http3_queue_connect_headers(stream, data, length)
                ? WTF_FRAME_RESULT_SUCCESS
                : WTF_FRAME_RESULT_PROTOCOL_ERROR;
        }

        wtf_context* ctx = stream->connection->context;
        if (wtf_qpack_parse_connect_headers(ctx, stream, data, length, pending_request)
            == WTF_SUCCESS) {
            if (has_connect_headers) {
                *has_connect_headers = true;
            }
            return WTF_FRAME_RESULT_SUCCESS;
        }
        return WTF_FRAME_RESULT_INVALID_FRAME;
    }

    WTF_LOG_ERROR(stream->connection->context, "http3",
                  "HEADERS frame received on unidirectional stream %llu",
                  (unsigned long long)stream->id);
    return WTF_FRAME_RESULT_PROTOCOL_ERROR;
}

static uint64_t wtf_http3_check_frame_type(const wtf_http3_stream* stream, uint64_t type)
{
    // WT_STREAM has no length field. Only the bidirectional stream prefix parser accepts it.
    if (type == WTF_FRAME_BIDIR_WEBTRANSPORT_STREAM) {
        return WTF_H3_FRAME_ERROR;
    }

    const wtf_connection* conn = stream->connection;
    bool control = stream->type == WTF_STREAM_TYPE_CONTROL;
    bool settings_received = conn->peer_settings.state == WTF_SETTINGS_EXCHANGED;
    bool connect_headers_complete = stream->mode == WTF_HTTP3_STREAM_MODE_CONNECT_HEADERS_DONE
        || stream->mode == WTF_HTTP3_STREAM_MODE_CLIENT_CONNECT_ESTABLISHED;
    if (control && !settings_received && type != WTF_FRAME_SETTINGS) {
        return WTF_H3_MISSING_SETTINGS;
    }

    switch (type) {
        case WTF_FRAME_SETTINGS:
            return control && !settings_received ? WTF_H3_NO_ERROR : WTF_H3_FRAME_UNEXPECTED;
        case WTF_FRAME_GOAWAY:
        case WTF_FRAME_CANCEL_PUSH:
            return control ? WTF_H3_NO_ERROR : WTF_H3_FRAME_UNEXPECTED;
        case WTF_FRAME_MAX_PUSH_ID:
            return control && conn->role == WTF_ENDPOINT_SERVER
                ? WTF_H3_NO_ERROR : WTF_H3_FRAME_UNEXPECTED;
        case WTF_FRAME_HEADERS:
            return control || connect_headers_complete
                ? WTF_H3_FRAME_UNEXPECTED : WTF_H3_NO_ERROR;
        case WTF_FRAME_DATA:
            return control ? WTF_H3_FRAME_UNEXPECTED : WTF_H3_NO_ERROR;
        case WTF_FRAME_PUSH_PROMISE:
            return control || conn->role == WTF_ENDPOINT_SERVER || connect_headers_complete
                ? WTF_H3_FRAME_UNEXPECTED : WTF_H3_NO_ERROR;
        case 0x02: // PRIORITY
        case 0x06: // PING
        case 0x08: // WINDOW_UPDATE
        case 0x09: // CONTINUATION
            return WTF_H3_FRAME_UNEXPECTED;
        default:
            return WTF_H3_NO_ERROR;
    }
}

static wtf_frame_result_t wtf_http3_process_single_frame(
    wtf_http3_stream* stream, const wtf_frame_info* frame, const uint8_t* frame_data,
    wtf_connect_request* pending_request, bool* has_connect_headers)
{
    switch (frame->type) {
        case WTF_FRAME_SETTINGS:
            return wtf_http3_process_settings_frame(stream, frame_data, (size_t)frame->length);

        case WTF_FRAME_HEADERS:
            return wtf_http3_process_headers_frame(
                stream, frame_data, (uint32_t)frame->length, pending_request,
                has_connect_headers);

        case WTF_FRAME_DATA:
            return wtf_http3_process_webtransport_capsules(stream, frame_data,
                                                            (size_t)frame->length);

        case WTF_FRAME_GOAWAY:
            return wtf_http3_process_goaway_frame(stream, frame_data, (size_t)frame->length);

        default:
            // Unknown frame types are ignored per HTTP/3 spec
            WTF_LOG_DEBUG(stream->connection->context, "http3",
                          "Ignoring unknown frame type %llu on stream %llu",
                          (unsigned long long)frame->type, (unsigned long long)stream->id);
            return WTF_FRAME_RESULT_SUCCESS;
    }
}

static wtf_frame_result_t wtf_http3_process_frames(
    wtf_http3_stream* stream, const uint8_t* data, uint32_t length, uint32_t offset,
    wtf_connect_request* pending_request, bool* has_connect_headers)
{
    size_t processed_bytes = offset;

    while (processed_bytes < length) {
        wtf_frame_info frame;
        size_t payload_offset = processed_bytes;
        if (!wtf_varint_decode(length, data, &payload_offset, &frame.type)) {
            break;
        }

        uint64_t error = wtf_http3_check_frame_type(stream, frame.type);
        if (error != WTF_H3_NO_ERROR) {
            WTF_LOG_ERROR(stream->connection->context, "http3",
                          "Unexpected frame type %llu on stream %llu (error 0x%llx)",
                          (unsigned long long)frame.type, (unsigned long long)stream->id,
                          (unsigned long long)error);
            wtf_http3_shutdown_connection(stream->connection, error);
            return WTF_FRAME_RESULT_PROTOCOL_ERROR;
        }

        if (!wtf_varint_decode(length, data, &payload_offset, &frame.length)
            || frame.length > length - payload_offset) {
            break;
        }

        wtf_frame_result_t result = wtf_http3_process_single_frame(
            stream, &frame, data + payload_offset, pending_request, has_connect_headers);
        if (result != WTF_FRAME_RESULT_SUCCESS) {
            return result;
        }

        processed_bytes = payload_offset + (size_t)frame.length;
    }

    if (processed_bytes < length
        && !wtf_http3_stream_buffer_replace(stream, data + processed_bytes,
                                            length - processed_bytes)) {
        return WTF_FRAME_RESULT_PROTOCOL_ERROR;
    }
    return WTF_FRAME_RESULT_SUCCESS;
}

static int wtf_http3_qpack_static_status_index(uint16_t status_code)
{
    switch (status_code) {
        case 200:
            return LSQPACK_TNV_STATUS_200;
        case 400:
            return LSQPACK_TNV_STATUS_400;
        case 403:
            return LSQPACK_TNV_STATUS_403;
        case 500:
            return LSQPACK_TNV_STATUS_500;
        case 503:
            return LSQPACK_TNV_STATUS_503;
        default:
            return -1;
    }
}

static bool wtf_http3_qpack_encode_header_field(
    wtf_connection* conn, const char* name, const char* value, uint8_t* enc_stream_buf,
    size_t enc_stream_capacity, size_t* enc_stream_total, uint8_t* header_block,
    size_t header_block_capacity, size_t qpack_prefix_len, size_t* header_payload_len)
{
    if (!conn || !name || !value || !enc_stream_buf || !enc_stream_total || !header_block
        || !header_payload_len) {
        return false;
    }

    size_t name_len = strlen(name);
    size_t value_len = strlen(value);
    if (name_len > UINT16_MAX || value_len > UINT16_MAX || name_len > SIZE_MAX - value_len) {
        return false;
    }

    size_t storage_len = name_len + value_len;
    char stack_storage[1024];
    char* header_storage = stack_storage;
    bool heap_storage = false;

    if (storage_len > sizeof(stack_storage)) {
        header_storage = malloc(storage_len);
        if (!header_storage) {
            return false;
        }
        heap_storage = true;
    }

    memcpy(header_storage, name, name_len);
    memcpy(header_storage + name_len, value, value_len);

    struct lsxpack_header header;
    memset(&header, 0, sizeof(header));
    header.buf = header_storage;
    header.name_offset = 0;
    header.name_len = (lsxpack_strlen_t)name_len;
    header.val_offset = (lsxpack_strlen_t)name_len;
    header.val_len = (lsxpack_strlen_t)value_len;

    if (*enc_stream_total > enc_stream_capacity
        || qpack_prefix_len > header_block_capacity
        || *header_payload_len > header_block_capacity - qpack_prefix_len) {
        if (heap_storage) {
            free(header_storage);
        }
        return false;
    }

    size_t enc_stream_size = enc_stream_capacity - *enc_stream_total;
    size_t block_size = header_block_capacity - qpack_prefix_len - *header_payload_len;
    enum lsqpack_enc_status status = lsqpack_enc_encode(
        &conn->qpack.encoder, enc_stream_buf + *enc_stream_total, &enc_stream_size,
        header_block + qpack_prefix_len + *header_payload_len, &block_size, &header,
        (enum lsqpack_enc_flags)0);

    if (heap_storage) {
        free(header_storage);
    }

    if (status != LQES_OK) {
        return false;
    }

    *enc_stream_total += enc_stream_size;
    *header_payload_len += block_size;
    return true;
}

static void wtf_http3_client_fail_session(wtf_http3_stream* stream, wtf_result_t result,
                                          const char* reason,
                                          const wtf_connect_response* response)
{
    if (!stream) {
        return;
    }

    mtx_lock(&stream->mutex);
    wtf_session* session = stream->webtransport_session;
    if (session) {
        wtf_session_add_ref(session);
    }
    mtx_unlock(&stream->mutex);

    if (!session) {
        return;
    }

    wtf_session_shutdown_with_response(session, (uint32_t)result, reason, response);
    wtf_session_release(session);
}

static wtf_result_t wtf_http3_encode_connect_request(wtf_http3_stream* stream,
                                                     uint8_t** request_data,
                                                     uint32_t* request_length)
{
    if (!stream || !stream->connection || !stream->connection->client || !request_data
        || !request_length) {
        return WTF_ERROR_INVALID_PARAMETER;
    }

    wtf_connection* conn = stream->connection;
    wtf_client* client = conn->client;
    const wtf_client_config_t* config = &client->config;

    for (size_t i = 0; i < config->header_count; i++) {
        if (!config->headers[i].name || !config->headers[i].value
            || config->headers[i].name[0] == ':') {
            return WTF_ERROR_INVALID_PARAMETER;
        }
    }

    uint8_t header_block[4096];
    uint32_t header_block_len = 0;

    mtx_lock(&conn->qpack.mutex);
    if (conn->qpack.encoder_state != WTF_QPACK_ENCODER_READY
        || lsqpack_enc_start_header(&conn->qpack.encoder, 0, stream->id) != 0) {
        mtx_unlock(&conn->qpack.mutex);
        return WTF_ERROR_INVALID_STATE;
    }

    uint8_t enc_stream_buf[512];
    size_t enc_stream_total = 0;
    size_t qpack_prefix_len = 2;
    size_t header_payload_len = 0;
    bool encode_ok = true;

    encode_ok = wtf_http3_qpack_encode_header_field(
        conn, ":method", WTF_CONNECT_METHOD, enc_stream_buf, sizeof(enc_stream_buf),
        &enc_stream_total, header_block, sizeof(header_block), qpack_prefix_len,
        &header_payload_len);
    const char* protocol = wtf_http3_protocol_for_draft(conn->selected_webtransport_draft);
    encode_ok = encode_ok && wtf_http3_qpack_encode_header_field(
        conn, ":protocol", protocol, enc_stream_buf, sizeof(enc_stream_buf), &enc_stream_total,
        header_block, sizeof(header_block), qpack_prefix_len, &header_payload_len);
    encode_ok = encode_ok && wtf_http3_qpack_encode_header_field(
        conn, ":scheme", WTF_HTTPS_SCHEME, enc_stream_buf, sizeof(enc_stream_buf),
        &enc_stream_total, header_block, sizeof(header_block), qpack_prefix_len,
        &header_payload_len);
    encode_ok = encode_ok && wtf_http3_qpack_encode_header_field(
        conn, ":authority", client->authority, enc_stream_buf, sizeof(enc_stream_buf),
        &enc_stream_total, header_block, sizeof(header_block), qpack_prefix_len,
        &header_payload_len);
    encode_ok = encode_ok && wtf_http3_qpack_encode_header_field(
        conn, ":path", client->path, enc_stream_buf, sizeof(enc_stream_buf),
        &enc_stream_total, header_block, sizeof(header_block), qpack_prefix_len,
        &header_payload_len);

    if (encode_ok && config->origin) {
        encode_ok = wtf_http3_qpack_encode_header_field(
            conn, "origin", config->origin, enc_stream_buf, sizeof(enc_stream_buf),
            &enc_stream_total, header_block, sizeof(header_block), qpack_prefix_len,
            &header_payload_len);
    }

    if (encode_ok && conn->selected_webtransport_draft == WTF_WEBTRANSPORT_DRAFT_02) {
        encode_ok = wtf_http3_qpack_encode_header_field(
            conn, WTF_WEBTRANSPORT_DRAFT02_REQUEST_HEADER,
            WTF_WEBTRANSPORT_DRAFT02_REQUEST_VALUE, enc_stream_buf, sizeof(enc_stream_buf),
            &enc_stream_total, header_block, sizeof(header_block), qpack_prefix_len,
            &header_payload_len);
    }

    for (size_t i = 0; encode_ok && i < config->header_count; i++) {
        encode_ok = wtf_http3_qpack_encode_header_field(
            conn, config->headers[i].name, config->headers[i].value, enc_stream_buf,
            sizeof(enc_stream_buf), &enc_stream_total, header_block, sizeof(header_block),
            qpack_prefix_len, &header_payload_len);
    }

    if (encode_ok) {
        enum lsqpack_enc_header_flags hflags;
        ssize_t pref_sz = lsqpack_enc_end_header(&conn->qpack.encoder, header_block,
                                                qpack_prefix_len, &hflags);
        if (pref_sz >= 0) {
            header_block_len = (uint32_t)(pref_sz + header_payload_len);
            if (enc_stream_total > 0 && enc_stream_total <= sizeof(enc_stream_buf)
                && conn->qpack.tsu_buf_sz + enc_stream_total <= sizeof(conn->qpack.tsu_buf)) {
                memcpy(conn->qpack.tsu_buf + conn->qpack.tsu_buf_sz, enc_stream_buf,
                       enc_stream_total);
                conn->qpack.tsu_buf_sz += enc_stream_total;
            } else if (enc_stream_total > 0) {
                encode_ok = false;
            }
        } else {
            encode_ok = false;
        }
    }

    mtx_unlock(&conn->qpack.mutex);

    if (!encode_ok || header_block_len == 0) {
        return WTF_ERROR_INTERNAL;
    }

    wtf_result_t flush_result = wtf_http3_flush_qpack_encoder_stream(conn);
    if (flush_result != WTF_SUCCESS) {
        return flush_result;
    }

    size_t frame_len = wtf_varint_size(WTF_FRAME_HEADERS) + wtf_varint_size(header_block_len)
        + header_block_len;
    uint8_t* data = malloc(frame_len);
    if (!data) {
        return WTF_ERROR_OUT_OF_MEMORY;
    }

    uint8_t* current = data;
    current = wtf_varint_encode(WTF_FRAME_HEADERS, current);
    current = wtf_varint_encode(header_block_len, current);
    memcpy(current, header_block, header_block_len);
    current += header_block_len;

    *request_data = data;
    *request_length = (uint32_t)(current - data);
    return WTF_SUCCESS;
}

static bool wtf_http3_client_create_session_for_stream(wtf_http3_stream* stream)
{
    if (!stream || !stream->connection || !stream->connection->client) {
        return false;
    }

    wtf_connection* conn = stream->connection;
    mtx_lock(&stream->mutex);
    wtf_session* session = stream->webtransport_session;
    mtx_unlock(&stream->mutex);

    if (!session) {
        session = wtf_session_create(conn, stream);
        if (!session) {
            return false;
        }

        session->callback = conn->session_callback;
        session->user_context = conn->user_context;
        mtx_lock(&stream->mutex);
        stream->webtransport_session = session;
        wtf_session_add_ref(session);
        mtx_unlock(&stream->mutex);
    }

    if (stream->id == UINT64_MAX) {
        return false;
    }

    mtx_lock(&session->streams_mutex);
    session->id = stream->id;
    session->connect_stream = stream;
    mtx_unlock(&session->streams_mutex);

    mtx_lock(&conn->sessions_mutex);
    session_map_itr existing = session_map_get(&conn->sessions, stream->id);
    if (!session_map_is_end(existing)) {
        mtx_unlock(&conn->sessions_mutex);
        return existing.data->val == session;
    }

    session_map_itr itr = session_map_insert(&conn->sessions, stream->id, session);
    if (session_map_is_end(itr)) {
        mtx_unlock(&conn->sessions_mutex);
        return false;
    }
    mtx_unlock(&conn->sessions_mutex);
    return true;
}

static uint32_t wtf_http3_session_limit(const wtf_connection* conn)
{
    if (conn->selected_webtransport_draft == WTF_WEBTRANSPORT_DRAFT_15
        && conn->flow_control != WTF_FLOW_CONTROL_ENABLED) {
        return 1;
    }
    if (conn->selected_webtransport_draft == WTF_WEBTRANSPORT_DRAFT_07
        && conn->role == WTF_ENDPOINT_CLIENT) {
        return min(conn->max_sessions, conn->peer_settings.webtransport_max_sessions);
    }
    return conn->max_sessions;
}

wtf_result_t wtf_http3_client_open_session(wtf_client* client, wtf_session** out_session)
{
    if (!client || !out_session) {
        return WTF_ERROR_INVALID_PARAMETER;
    }

    *out_session = NULL;

    mtx_lock(&client->mutex);
    wtf_connection* conn = client->connection;
    if (!conn || client->state == WTF_CLIENT_CLOSING || client->state == WTF_CLIENT_CLOSED) {
        mtx_unlock(&client->mutex);
        return WTF_ERROR_INVALID_STATE;
    }
    if (!client->config.allow_pooling && client->opened_session_count > 0) {
        mtx_unlock(&client->mutex);
        return WTF_ERROR_INVALID_STATE;
    }
    if (client->opened_session_count >= conn->max_sessions) {
        mtx_unlock(&client->mutex);
        return WTF_ERROR_INVALID_STATE;
    }
    if (client->transport_state == WTF_CLIENT_TRANSPORT_READY
        && client->started_session_count >= wtf_http3_session_limit(conn)) {
        mtx_unlock(&client->mutex);
        return WTF_ERROR_REJECTED;
    }
    client->opened_session_count++;
    mtx_unlock(&client->mutex);

    wtf_http3_stream* stream = wtf_http3_stream_create(conn, NULL, UINT64_MAX);
    if (!stream) {
        mtx_lock(&client->mutex);
        if (client->opened_session_count > 0) {
            client->opened_session_count--;
        }
        mtx_unlock(&client->mutex);
        return WTF_ERROR_OUT_OF_MEMORY;
    }
    stream->mode = WTF_HTTP3_STREAM_MODE_CLIENT_CONNECT;

    wtf_session* session = wtf_session_create(conn, stream);
    if (!session) {
        wtf_http3_stream_destroy(stream);
        mtx_lock(&client->mutex);
        if (client->opened_session_count > 0) {
            client->opened_session_count--;
        }
        mtx_unlock(&client->mutex);
        return WTF_ERROR_OUT_OF_MEMORY;
    }

    session->callback = conn->session_callback;
    session->user_context = conn->user_context;
    stream->webtransport_session = session;
    wtf_session_add_ref(session);
    // A callback can retire a queued session before wtf_client_open returns.
    wtf_session_add_ref(session);

    mtx_lock(&client->mutex);
    bool ready = client->transport_state == WTF_CLIENT_TRANSPORT_READY;
    bool closing = client->state == WTF_CLIENT_CLOSING || client->state == WTF_CLIENT_CLOSED;
    if (!ready && !closing) {
        stream->next_client_pending_connect = NULL;
        if (client->pending_connect_tail) {
            client->pending_connect_tail->next_client_pending_connect = stream;
        } else {
            client->pending_connect_head = stream;
        }
        client->pending_connect_tail = stream;
        client->pending_connect_count++;
    }
    mtx_unlock(&client->mutex);

    if (ready || closing) {
        wtf_result_t result = wtf_http3_client_start_connect_stream(stream);
        if (result != WTF_SUCCESS) {
            wtf_http3_stream_destroy(stream);
            wtf_session_release(session);
            return result;
        }
    }

    *out_session = session;
    return WTF_SUCCESS;
}

static wtf_result_t wtf_http3_client_send_connect_request(wtf_http3_stream* stream)
{
    if (!stream || !stream->connection || !stream->quic_stream) {
        return WTF_ERROR_INVALID_PARAMETER;
    }

    if (!wtf_http3_client_create_session_for_stream(stream)) {
        return WTF_ERROR_OUT_OF_MEMORY;
    }

    uint8_t* request_data = NULL;
    uint32_t request_length = 0;
    wtf_result_t encode_result = wtf_http3_encode_connect_request(
        stream, &request_data, &request_length);
    if (encode_result != WTF_SUCCESS) {
        return encode_result;
    }

    wtf_internal_send_context* send_ctx = NULL;
    wtf_result_t context_result = wtf_internal_send_context_take_buffer(
        request_data, request_length, &send_ctx);
    if (context_result != WTF_SUCCESS) {
        return context_result;
    }

    HQUIC handle = NULL;
    const QUIC_API_TABLE* api = NULL;
    if (!wtf_http3_stream_pin_handle(stream, &handle, &api)) {
        wtf_internal_send_context_destroy(send_ctx);
        return WTF_ERROR_INVALID_STATE;
    }

    QUIC_STATUS quic_status = api->StreamSend(
        handle, (QUIC_BUFFER*)send_ctx->buffers, 1, QUIC_SEND_FLAG_NONE, send_ctx);
    wtf_http3_stream_unpin_handle(stream);
    if (QUIC_FAILED(quic_status)) {
        wtf_internal_send_context_destroy(send_ctx);
        return wtf_quic_status_to_result(quic_status);
    }

    stream->mode = WTF_HTTP3_STREAM_MODE_CLIENT_CONNECT_SENT;
    WTF_LOG_INFO(stream->connection->context, "connect",
                 "Client CONNECT sent on stream %llu using draft-%02u",
                 (unsigned long long)stream->id,
                 (unsigned)stream->connection->selected_webtransport_draft);
    return WTF_SUCCESS;
}

static wtf_result_t wtf_http3_client_start_connect_stream(wtf_http3_stream* stream)
{
    wtf_connection* conn = stream->connection;
    wtf_client* client = conn->client;
    enum {
        WTF_START_CONNECT_OK,
        WTF_START_CONNECT_CLOSING,
        WTF_START_CONNECT_LIMIT
    } decision = WTF_START_CONNECT_OK;

    mtx_lock(&client->mutex);
    if (client->state == WTF_CLIENT_CLOSING || client->state == WTF_CLIENT_CLOSED) {
        decision = WTF_START_CONNECT_CLOSING;
    } else if (client->started_session_count >= wtf_http3_session_limit(conn)) {
        decision = WTF_START_CONNECT_LIMIT;
    } else if (stream->webtransport_session
               && stream->webtransport_session->membership == WTF_SESSION_MEMBERSHIP_ACTIVE) {
        client->started_session_count++;
        stream->webtransport_session->membership = WTF_SESSION_MEMBERSHIP_CLIENT_STARTED;
    } else {
        decision = WTF_START_CONNECT_CLOSING;
    }
    mtx_unlock(&client->mutex);

    if (decision == WTF_START_CONNECT_CLOSING) {
        wtf_http3_client_fail_session(stream, WTF_ERROR_CONNECTION_ABORTED,
                                      "Connection shutdown", NULL);
        return WTF_ERROR_CONNECTION_ABORTED;
    }
    if (decision == WTF_START_CONNECT_LIMIT) {
        wtf_http3_client_fail_session(stream, WTF_ERROR_REJECTED,
                                      "WebTransport session limit reached", NULL);
        return WTF_ERROR_REJECTED;
    }

    HQUIC quic_connection = NULL;
    const QUIC_API_TABLE* api = NULL;
    bool conn_pinned = false;
    if (!wtf_connection_pin_transport(conn, &quic_connection, &api, &conn_pinned)) {
        wtf_http3_client_fail_session(stream, WTF_ERROR_CONNECTION_ABORTED,
                                      "Connection shutdown", NULL);
        return WTF_ERROR_CONNECTION_ABORTED;
    }

    HQUIC quic_stream = NULL;
    QUIC_STATUS status = api->StreamOpen(
        quic_connection, QUIC_STREAM_OPEN_FLAG_NONE, wtf_http3_stream_callback, stream,
        &quic_stream);
    wtf_connection_unpin_transport(conn, api->ConnectionClose, conn_pinned);
    if (QUIC_FAILED(status)) {
        wtf_result_t result = wtf_quic_status_to_result(status);
        WTF_LOG_ERROR(conn->context, "connect", "Client CONNECT StreamOpen failed: 0x%x", status);
        wtf_http3_client_fail_session(stream, result, "CONNECT StreamOpen failed", NULL);
        return result;
    }

    mtx_lock(&stream->mutex);
    stream->quic_stream = quic_stream;
    mtx_unlock(&stream->mutex);

    status = api->StreamStart(quic_stream, QUIC_STREAM_START_FLAG_NONE);
    if (QUIC_FAILED(status) && status != QUIC_STATUS_PENDING) {
        wtf_result_t result = wtf_quic_status_to_result(status);
        WTF_LOG_ERROR(conn->context, "connect", "Client CONNECT StreamStart failed: 0x%x",
                      status);
        wtf_http3_client_fail_session(stream, result, "CONNECT StreamStart failed", NULL);
        return result;
    }

    return WTF_SUCCESS;
}

bool wtf_http3_client_drain_pending_connects(wtf_connection* conn)
{
    if (!conn || !conn->client) {
        return false;
    }

    wtf_client* client = conn->client;
    wtf_http3_stream* head = NULL;

    mtx_lock(&client->mutex);
    head = client->pending_connect_head;
    client->pending_connect_head = NULL;
    client->pending_connect_tail = NULL;
    client->pending_connect_count = 0;
    mtx_unlock(&client->mutex);

    while (head) {
        wtf_http3_stream* next = head->next_client_pending_connect;
        head->next_client_pending_connect = NULL;
        if (wtf_http3_client_start_connect_stream(head) != WTF_SUCCESS) {
            wtf_http3_stream_destroy(head);
        }
        head = next;
    }

    return true;
}

static bool wtf_http3_process_connect_response(wtf_http3_stream* stream,
                                               wtf_connect_response* response)
{
    if (!stream || !stream->connection || !stream->connection->client || !response) {
        return false;
    }

    mtx_lock(&stream->mutex);
    wtf_session* session = stream->webtransport_session;
    if (session) {
        wtf_session_add_ref(session);
    }
    mtx_unlock(&stream->mutex);

    if (!session) {
        return false;
    }

    mtx_lock(&session->streams_mutex);
    wtf_session_state_t session_state = session->state;
    mtx_unlock(&session->streams_mutex);
    wtf_session_release(session);

    if (session_state != WTF_SESSION_HANDSHAKING) {
        return false;
    }

    wtf_connection* conn = stream->connection;
    if (response->validity != WTF_HEADERS_VALID || response->status_code == 101) {
        wtf_http3_client_fail_session(stream, WTF_ERROR_PROTOCOL_VIOLATION,
                                      "Invalid CONNECT response", response);
        return false;
    }

    if (response->status_code < 200) {
        return true;
    }

    if (response->status_code > 299) {
        WTF_LOG_WARN(conn->context, "connect", "WebTransport CONNECT rejected: HTTP %u",
                     response->status_code);
        wtf_http3_client_fail_session(stream, WTF_ERROR_REJECTED, "CONNECT rejected", response);
        return true;
    }

    stream->mode = WTF_HTTP3_STREAM_MODE_CLIENT_CONNECT_ESTABLISHED;
    if (conn->selected_webtransport_draft == WTF_WEBTRANSPORT_DRAFT_02
        && (!response->draft_header
            || strcmp(response->draft_header, WTF_WEBTRANSPORT_DRAFT02_RESPONSE_VALUE) != 0)) {
        WTF_LOG_ERROR(conn->context, "connect",
                      "Draft-02 CONNECT response missing selected draft header");
        wtf_http3_client_fail_session(stream, WTF_ERROR_PROTOCOL_VIOLATION,
                                      "Invalid draft-02 CONNECT response", response);
        return true;
    }

    if (wtf_session_establish(stream, response) != WTF_SUCCESS) {
        wtf_http3_client_fail_session(stream, WTF_ERROR_INTERNAL, "Failed to establish session",
                                      response);
        return false;
    }

    return true;
}

static wtf_result_t wtf_http3_encode_response(wtf_http3_stream* stream, uint16_t status_code,
                                              const wtf_connection_response_t* response,
                                              uint8_t** response_data, uint32_t* response_length)
{
    if (!stream || !stream->connection || !response_data || !response_length || status_code < 100
        || status_code > 599) {
        return WTF_ERROR_INVALID_PARAMETER;
    }

    wtf_connection* conn = stream->connection;
    uint32_t max_response_size = WTF_MAX_CONNECT_RESPONSE_HEADER_BYTES + 1024;
    uint8_t* data = malloc(max_response_size);
    if (!data) {
        return WTF_ERROR_OUT_OF_MEMORY;
    }

    uint8_t* current_pos = data;
    current_pos = wtf_varint_encode(WTF_FRAME_HEADERS, current_pos);

    uint8_t header_data[WTF_MAX_CONNECT_RESPONSE_HEADER_BYTES + 512];
    uint32_t header_data_len = 0;
    bool encode_ok = false;

    mtx_lock(&conn->qpack.mutex);
    if (conn->qpack.encoder_state == WTF_QPACK_ENCODER_READY) {
        char status_value[4];
        snprintf(status_value, sizeof(status_value), "%u", status_code);

        typedef struct {
            const char* name;
            const char* value;
        } wtf_response_header;
        wtf_response_header response_headers[2 + WTF_MAX_CONNECT_RESPONSE_HEADERS] = {
            {":status", status_value},
        };
        size_t response_header_count = 1;

        if (conn->selected_webtransport_draft == WTF_WEBTRANSPORT_DRAFT_02) {
            response_headers[response_header_count++] = (wtf_response_header){
                WTF_WEBTRANSPORT_DRAFT02_RESPONSE_HEADER,
                WTF_WEBTRANSPORT_DRAFT02_RESPONSE_VALUE,
            };
        }

        bool headers_valid = true;
        if (response) {
            for (size_t i = 0; i < response->header_count; i++) {
                if (!response->headers[i].name || !response->headers[i].value
                    || response->headers[i].name[0] == ':'
                    || response_header_count >= ARRAYSIZE(response_headers)) {
                    headers_valid = false;
                    break;
                }
                response_headers[response_header_count++] = (wtf_response_header){
                    response->headers[i].name,
                    response->headers[i].value,
                };
            }
        }

        if (headers_valid && lsqpack_enc_start_header(&conn->qpack.encoder, 0, stream->id) == 0) {
            uint8_t enc_stream_buf[WTF_MAX_CONNECT_RESPONSE_HEADER_BYTES];
            size_t enc_stream_total = 0;
            size_t qpack_prefix_len = 2;
            size_t header_block_len = 0;
            encode_ok = true;

            for (size_t i = 0; i < response_header_count; i++) {
                const char* name = response_headers[i].name;
                const char* value = response_headers[i].value;
                size_t name_len = strlen(name);
                size_t value_len = strlen(value);
                char header_buf[1024];

                if (name_len + value_len > sizeof(header_buf)) {
                    encode_ok = false;
                    break;
                }

                struct lsxpack_header header;
                memset(&header, 0, sizeof(header));
                header.buf = header_buf;
                header.name_offset = 0;
                header.name_len = (lsxpack_strlen_t)name_len;
                header.val_offset = (lsxpack_strlen_t)name_len;
                header.val_len = (lsxpack_strlen_t)value_len;
                memcpy(header.buf, name, name_len);
                memcpy(header.buf + name_len, value, value_len);
                if (strcmp(name, ":status") == 0) {
                    int static_index = wtf_http3_qpack_static_status_index(status_code);
                    if (static_index >= 0) {
                        header.qpack_index = (uint8_t)static_index;
                        header.flags = (enum lsxpack_flag)(
                            header.flags | LSXPACK_QPACK_IDX | LSXPACK_VAL_MATCHED);
                    }
                }

                size_t enc_stream_size = sizeof(enc_stream_buf) - enc_stream_total;
                size_t header_len = sizeof(header_data) - qpack_prefix_len - header_block_len;
                if (lsqpack_enc_encode(&conn->qpack.encoder, enc_stream_buf + enc_stream_total,
                                       &enc_stream_size,
                                       header_data + qpack_prefix_len + header_block_len,
                                       &header_len, &header, (enum lsqpack_enc_flags)0)
                    != LQES_OK) {
                    encode_ok = false;
                    break;
                }

                enc_stream_total += enc_stream_size;
                header_block_len += header_len;
            }

            if (encode_ok) {
                enum lsqpack_enc_header_flags hflags;
                ssize_t pref_sz = lsqpack_enc_end_header(&conn->qpack.encoder, header_data,
                                                        qpack_prefix_len, &hflags);
                if (pref_sz >= 0) {
                    header_data_len = (uint32_t)(pref_sz + header_block_len);
                    if (enc_stream_total > 0 && enc_stream_total <= sizeof(enc_stream_buf)) {
                        if (conn->qpack.tsu_buf_sz + enc_stream_total
                            <= sizeof(conn->qpack.tsu_buf)) {
                            memcpy(conn->qpack.tsu_buf + conn->qpack.tsu_buf_sz, enc_stream_buf,
                                   enc_stream_total);
                            conn->qpack.tsu_buf_sz += enc_stream_total;
                        } else {
                            encode_ok = false;
                        }
                    }
                } else {
                    encode_ok = false;
                }
            }
        }
    }
    mtx_unlock(&conn->qpack.mutex);

    if (!encode_ok || header_data_len == 0) {
        free(data);
        return WTF_ERROR_INTERNAL;
    }

    wtf_result_t flush_result = wtf_http3_flush_qpack_encoder_stream(conn);
    if (flush_result != WTF_SUCCESS) {
        free(data);
        return flush_result;
    }

    current_pos = wtf_varint_encode(header_data_len, current_pos);

    if (current_pos - data + header_data_len > max_response_size) {
        free(data);
        return WTF_ERROR_BUFFER_TOO_SMALL;
    }

    memcpy(current_pos, header_data, header_data_len);
    current_pos += header_data_len;

    *response_data = data;
    *response_length = (uint32_t)(current_pos - data);
    return WTF_SUCCESS;
}

static wtf_result_t wtf_http3_send_response(wtf_http3_stream* stream, uint16_t status_code,
                                            const wtf_connection_response_t* response)
{
    if (!stream || !stream->connection) {
        return WTF_ERROR_INVALID_PARAMETER;
    }

    uint8_t* response_data = NULL;
    uint32_t response_length = 0;

    wtf_result_t encode_result = wtf_http3_encode_response(
        stream, status_code, response, &response_data, &response_length);
    if (encode_result != WTF_SUCCESS) {
        WTF_LOG_ERROR(stream->connection->context, "connect",
                      "Failed to encode status code %u", status_code);
        return encode_result;
    }

    wtf_internal_send_context* send_ctx = NULL;
    wtf_result_t context_result = wtf_internal_send_context_take_buffer(
        response_data, response_length, &send_ctx);
    if (context_result != WTF_SUCCESS) {
        return context_result;
    }

    HQUIC handle = NULL;
    const QUIC_API_TABLE* api = NULL;
    if (!wtf_http3_stream_pin_handle(stream, &handle, &api)) {
        wtf_internal_send_context_destroy(send_ctx);
        return WTF_ERROR_INVALID_STATE;
    }

    QUIC_STATUS quic_status = api->StreamSend(
        handle, (QUIC_BUFFER*)send_ctx->buffers, 1, QUIC_SEND_FLAG_NONE, send_ctx);
    wtf_http3_stream_unpin_handle(stream);

    if (QUIC_FAILED(quic_status)) {
        WTF_LOG_ERROR(stream->connection->context, "connect", "StreamSend failed: 0x%x",
                      quic_status);
        wtf_internal_send_context_destroy(send_ctx);
        return wtf_quic_status_to_result(quic_status);
    }

    return WTF_SUCCESS;
}

static wtf_result_t wtf_session_establish(wtf_http3_stream* stream,
                                          const wtf_connect_response* response)
{
    if (!stream) {
        return WTF_ERROR_INVALID_STATE;
    }

    mtx_lock(&stream->mutex);
    wtf_session* session = stream->webtransport_session;
    if (session) {
        wtf_session_add_ref(session);
    }
    mtx_unlock(&stream->mutex);

    if (!session) {
        return WTF_ERROR_INVALID_STATE;
    }

    wtf_connection* conn = stream->connection;
    if (conn->role == WTF_ENDPOINT_CLIENT && wtf_connection_uses_original_draft02(conn)) {
        uint8_t body[8];
        uint8_t* end = wtf_varint_encode(WTF_DRAFT02_DATAGRAM_FORMAT, body);
        wtf_result_t result = wtf_session_send_capsule(
            session, WTF_DRAFT02_REGISTER_DATAGRAM, body, (size_t)(end - body));
        if (result != WTF_SUCCESS) {
            wtf_session_release(session);
            return result;
        }
        atomic_store_explicit(&session->draft02_datagrams, WTF_DRAFT02_DATAGRAMS_REGISTERED,
                              memory_order_release);
    }

    wtf_session_callback_t callback = NULL;
    void* user_context = NULL;
    mtx_lock(&session->streams_mutex);
    if (atomic_load_explicit(&session->lifecycle, memory_order_acquire) != WTF_LIFECYCLE_LIVE
        || session->state != WTF_SESSION_HANDSHAKING) {
        mtx_unlock(&session->streams_mutex);
        wtf_session_release(session);
        return WTF_ERROR_INVALID_STATE;
    }
    session->remote_max_streams_bidi = conn->peer_settings.wt_initial_max_streams_bidi;
    session->remote_max_streams_uni = conn->peer_settings.wt_initial_max_streams_uni;
    session->remote_max_data = conn->peer_settings.wt_initial_max_data;
    session->id = stream->id;
    session->state = WTF_SESSION_CONNECTED;
    callback = session->callback;
    user_context = session->user_context;
    mtx_unlock(&session->streams_mutex);

    WTF_LOG_INFO(conn->context, "webtransport",
                 "WebTransport session %llu established on CONNECT stream %llu",
                 (unsigned long long)stream->id, (unsigned long long)stream->id);

    if (callback) {
        wtf_session_event_t event = {
            .type = WTF_SESSION_EVENT_CONNECTED,
            .session = (wtf_session_t*)session,
            .user_context = user_context,
            .connected = {
                .status_code = response ? response->status_code : 0,
                .headers = response ? response->headers : NULL,
                .header_count = response ? response->header_count : 0,
            },
        };
        callback(&event);
    }

    wtf_session_release(session);
    return WTF_SUCCESS;
}

static wtf_result_t wtf_http3_finish_connect_request(
    wtf_http3_stream* stream, wtf_connection_decision_t decision,
    const wtf_connection_response_t* response)
{
    if (!stream || !stream->connection || decision == WTF_CONNECTION_DEFER) {
        return WTF_ERROR_INVALID_PARAMETER;
    }

    wtf_connection* conn = stream->connection;
    if (!wtf_http3_conn_is_live(conn) || wtf_http3_conn_failed(conn)) {
        return WTF_ERROR_INVALID_STATE;
    }

    mtx_lock(&stream->mutex);
    bool stream_open = stream->quic_stream != NULL
        && !wtf_http3_stream_is_terminated_state(stream->state)
        && stream->webtransport_session == NULL;
    mtx_unlock(&stream->mutex);
    if (!stream_open) {
        return WTF_ERROR_INVALID_STATE;
    }

    if (decision == WTF_CONNECTION_REJECT) {
        WTF_LOG_INFO(conn->context, "connect", "Connection rejected by validator");
        return wtf_http3_send_response(stream, 403, response);
    }
    if (decision != WTF_CONNECTION_ACCEPT) {
        return WTF_ERROR_INVALID_PARAMETER;
    }

    wtf_session* session = wtf_session_create(conn, stream);
    if (!session) {
        WTF_LOG_ERROR(conn->context, "connect", "Failed to allocate session");
        return wtf_http3_send_response(stream, 500, NULL);
    }

    session->id = stream->id;
    session->callback = conn->session_callback;
    session->user_context = conn->user_context;

    mtx_lock(&conn->sessions_mutex);
    if (session_map_size(&conn->sessions) >= wtf_http3_session_limit(conn)) {
        mtx_unlock(&conn->sessions_mutex);
        wtf_session_destroy(session);
        wtf_http3_abort_stream(stream, WTF_H3_REQUEST_REJECTED);
        return WTF_ERROR_REJECTED;
    }
    session_map_itr itr = session_map_insert(&conn->sessions, session->id, session);
    if (session_map_is_end(itr)) {
        mtx_unlock(&conn->sessions_mutex);
        WTF_LOG_ERROR(conn->context, "connect", "Failed to add session to map");
        wtf_session_destroy(session);
        return wtf_http3_send_response(stream, 500, NULL);
    }
    atomic_store_explicit(&session->draft02_datagrams, (int)stream->draft02_datagrams,
                          memory_order_release);
    mtx_unlock(&conn->sessions_mutex);

    mtx_lock(&stream->mutex);
    bool attached = stream->quic_stream != NULL
        && !wtf_http3_stream_is_terminated_state(stream->state)
        && stream->webtransport_session == NULL;
    if (attached) {
        stream->webtransport_session = session;
        wtf_session_add_ref(session);
    }
    mtx_unlock(&stream->mutex);

    if (!attached) {
        mtx_lock(&conn->sessions_mutex);
        session_map_erase(&conn->sessions, session->id);
        session->membership = WTF_SESSION_MEMBERSHIP_RETIRED;
        mtx_unlock(&conn->sessions_mutex);
        wtf_session_destroy(session);
        return WTF_ERROR_INVALID_STATE;
    }

    wtf_result_t response_result = wtf_http3_send_response(stream, 200, response);
    if (response_result != WTF_SUCCESS) {
        WTF_LOG_ERROR(conn->context, "connect", "Failed to send CONNECT response");
        mtx_lock(&conn->sessions_mutex);
        session_map_erase(&conn->sessions, session->id);
        session->membership = WTF_SESSION_MEMBERSHIP_RETIRED;
        mtx_unlock(&conn->sessions_mutex);

        bool release_stream_ref = false;
        mtx_lock(&stream->mutex);
        if (stream->webtransport_session == session) {
            stream->webtransport_session = NULL;
            release_stream_ref = true;
        }
        mtx_unlock(&stream->mutex);
        if (release_stream_ref) {
            wtf_session_release(session);
        }
        wtf_session_destroy(session);
        return response_result;
    }

    wtf_result_t establish_result = wtf_session_establish(stream, NULL);
    if (establish_result == WTF_SUCCESS) {
        WTF_LOG_INFO(conn->context, "connect", "WebTransport session established");
    }
    return establish_result;
}

static bool wtf_http3_process_complete_connect_request(wtf_http3_stream* stream,
                                                       wtf_connect_request* request)
{
    if (!stream || !request) {
        return false;
    }

    wtf_connection* conn = stream->connection;
    bool success = false;

    WTF_LOG_INFO(conn->context, "connect",
                 "Processing complete CONNECT request on stream %llu",
                 (unsigned long long)stream->id);

    if (!wtf_http3_connect_processing_ready(conn)) {
        WTF_LOG_ERROR(conn->context, "connect",
                      "CONNECT request processed before WebTransport negotiation completed");
        wtf_http3_send_response(stream, 503, NULL);
        goto cleanup;
    }

    if (request->validity != WTF_HEADERS_VALID) {
        WTF_LOG_ERROR(conn->context, "connect", "Invalid CONNECT request");
        wtf_http3_send_response(stream, 400, NULL);
        goto cleanup;
    }

    const char* protocol = wtf_http3_protocol_for_draft(conn->selected_webtransport_draft);
    if (!request->method || strcmp(request->method, WTF_CONNECT_METHOD) != 0
        || !protocol || !request->protocol || strcmp(request->protocol, protocol) != 0
        || !request->scheme
        || strcmp(request->scheme, WTF_HTTPS_SCHEME) != 0 || !request->authority
        || request->authority[0] == '\0' || !request->path || request->path[0] == '\0') {
        WTF_LOG_ERROR(conn->context, "connect", "Invalid CONNECT request");
        wtf_http3_send_response(stream, 400, NULL);
        goto cleanup;
    }

    if (conn->selected_webtransport_draft == WTF_WEBTRANSPORT_DRAFT_02 && !request->origin) {
        WTF_LOG_ERROR(conn->context, "connect",
                      "Draft-02 WebTransport CONNECT request missing Origin");
        wtf_http3_send_response(stream, 400, NULL);
        goto cleanup;
    }

    mtx_lock(&conn->sessions_mutex);
    bool at_limit = session_map_size(&conn->sessions) >= wtf_http3_session_limit(conn);
    mtx_unlock(&conn->sessions_mutex);
    if (at_limit) {
        wtf_http3_abort_stream(stream, WTF_H3_REQUEST_REJECTED);
        goto cleanup;
    }

    WTF_LOG_INFO(conn->context, "connect",
                 "Valid WebTransport CONNECT request received using :protocol=%s",
                 request->protocol);

    wtf_connection_request_handle* handle = wtf_connection_request_handle_create(stream);
    if (!handle) {
        WTF_LOG_ERROR(conn->context, "connect", "Failed to allocate validation handle");
        wtf_http3_send_response(stream, 500, NULL);
        goto cleanup;
    }

    wtf_connection_decision_t decision = WTF_CONNECTION_ACCEPT;
    if (request->origin && !conn->connection_validator) {
        WTF_LOG_ERROR(conn->context, "connect",
                      "Origin present but no connection validator is configured");
        decision = WTF_CONNECTION_REJECT;
    } else if (conn->connection_validator) {
        wtf_connection_request_t conn_request = {
            .origin = request->origin,
            .path = request->path,
            .authority = request->authority,
            .headers = request->headers,
            .header_count = request->header_count,
            .peer_address = &conn->peer_address,
            .address_length = sizeof(conn->peer_address),
            .handle = handle};

        decision = conn->connection_validator(&conn_request, &handle->response,
                                              conn->user_context);
    }

    if (decision == WTF_CONNECTION_DEFER) {
        success = true;
        goto cleanup;
    }

    wtf_result_t finish_result = wtf_http3_finish_connect_request(
        stream, decision, &handle->response);
    wtf_connection_request_unref(handle);
    if (finish_result == WTF_SUCCESS) {
        success = true;
    }

cleanup:
    wtf_connect_request_cleanup(request);

    return success;
}

static bool wtf_http3_parse_uni_stream_type(wtf_http3_stream* stream, const uint8_t* data,
                                            size_t length, uint32_t* offset)
{
    if (stream->type != UINT64_MAX) {
        return true;
    }

    wtf_varint_t stream_type;
    size_t type_offset = *offset;

    if (!wtf_varint_decode(length, data, &type_offset, &stream_type)) {
        if (!wtf_http3_stream_buffer_replace(stream, data, length)) {
            return false;
        }
        *offset = (uint32_t)length;
        return true;
    }

    wtf_connection* conn = stream->connection;
    if (wtf_http3_is_critical_stream_type(stream_type)) {
        uint8_t bit = (uint8_t)(1u << stream_type);
        if (conn->peer_critical_stream_types & bit) {
            WTF_LOG_ERROR(conn->context, "http3", "Duplicate critical stream type %llu",
                          (unsigned long long)stream_type);
            wtf_http3_shutdown_connection(conn, WTF_H3_STREAM_CREATION_ERROR);
            return false;
        }
        conn->peer_critical_stream_types |= bit;
    }

    stream->type = stream_type;
    *offset = type_offset;
    stream->mode = stream_type == WTF_STREAM_TYPE_UNI_WEBTRANSPORT_STREAM
        ? WTF_HTTP3_STREAM_MODE_WEBTRANSPORT_PENDING
        : WTF_HTTP3_STREAM_MODE_HTTP3;
    WTF_LOG_DEBUG(conn->context, "http3", "Peer unidirectional stream %llu has type %llu",
                  (unsigned long long)stream->id, (unsigned long long)stream_type);
    return true;
}

static bool wtf_http3_use_buffered_stream_data(wtf_http3_stream* stream, const uint8_t** data,
                                               uint32_t* length)
{
    if (stream->buffered_data_length == 0) {
        return true;
    }

    if (stream->buffered_data_length > SIZE_MAX - *length) {
        return false;
    }

    size_t combined_length = stream->buffered_data_length + *length;
    if (combined_length > UINT32_MAX) {
        return false;
    }

    if (!wtf_http3_stream_buffer_append(stream, *data, *length)) {
        return false;
    }

    *data = stream->buffered_data;
    *length = (uint32_t)combined_length;
    stream->buffered_data_length = 0;
    return true;
}

static wtf_frame_result_t wtf_http3_read_webtransport_prefix(
    wtf_http3_stream* stream, const uint8_t* data, uint32_t length, uint32_t* offset)
{
    size_t end = *offset;
    bool read_signal = stream->mode == WTF_HTTP3_STREAM_MODE_UNDECIDED;
    if (read_signal) {
        wtf_varint_t signal;
        if (!wtf_varint_decode(length, data, &end, &signal)) {
            return WTF_FRAME_RESULT_NEED_MORE_DATA;
        }
        if (signal != WTF_FRAME_BIDIR_WEBTRANSPORT_STREAM) {
            stream->mode = WTF_HTTP3_STREAM_MODE_HTTP3;
            return WTF_FRAME_RESULT_SUCCESS;
        }
    }

    wtf_varint_t session_id;
    if (!wtf_varint_decode(length, data, &end, &session_id)) {
        return WTF_FRAME_RESULT_NEED_MORE_DATA;
    }
    if (!wtf_http3_validate_session_id_or_shutdown(
            stream->connection, session_id,
            read_signal ? "bidirectional stream header" : "unidirectional stream header")) {
        return WTF_FRAME_RESULT_PROTOCOL_ERROR;
    }

    stream->mode = WTF_HTTP3_STREAM_MODE_WEBTRANSPORT_PENDING;
    *offset = (uint32_t)end;

    wtf_session* session = wtf_connection_find_session(stream->connection, session_id);
    if (!session) {
        WTF_LOG_WARN(stream->connection->context, "webtransport",
                     "Rejecting WebTransport stream %llu for unknown session %llu",
                     (unsigned long long)stream->id, (unsigned long long)session_id);
        wtf_http3_abort_stream(stream, WTF_WEBTRANSPORT_BUFFERED_STREAM_REJECTED);
        return WTF_FRAME_RESULT_SUCCESS;
    }

    if (!wtf_connection_associate_stream_with_session(stream->connection, stream, session)) {
        wtf_session_release(session);
        return WTF_FRAME_RESULT_PROTOCOL_ERROR;
    }

    mtx_lock(&stream->mutex);
    stream->webtransport_session = session;
    mtx_unlock(&stream->mutex);
    return WTF_FRAME_RESULT_SUCCESS;
}

static void wtf_http3_deliver_webtransport_data(wtf_http3_stream* stream, const uint8_t* data,
                                               uint32_t length, bool fin)
{
    if (length == 0 && !fin) {
        return;
    }

    wtf_stream* wt_stream = wtf_session_find_stream_by_id(stream->webtransport_session, stream->id);
    if (wt_stream) {
        wtf_buffer_t buffer = {.length = length, .data = data};
        wtf_stream_deliver_received(wt_stream, length > 0 ? &buffer : NULL,
                                    length > 0 ? 1 : 0, length, fin);
        wtf_stream_release(wt_stream);
    }
}

static bool wtf_http3_process_qpack_data(wtf_http3_stream* stream, const uint8_t* data,
                                         uint32_t length, uint32_t offset)
{
    wtf_context* context = stream->connection->context;
    wtf_qpack_context* qpack_context = &stream->connection->qpack;

    if (stream->type == WTF_STREAM_TYPE_QPACK_ENCODER && offset < length) {
        return wtf_qpack_process_encoder(context, qpack_context, data + offset, length - offset);
    } else if (stream->type == WTF_STREAM_TYPE_QPACK_DECODER && offset < length) {
        return wtf_qpack_process_decoder(context, qpack_context, data + offset, length - offset);
    }

    return true;
}

static bool wtf_http3_process_stream_receive(wtf_http3_stream* stream, const QUIC_BUFFER* buffer,
                                             bool fin)
{
    const uint8_t* data = buffer->Buffer;
    uint32_t length = buffer->Length;
    uint32_t offset = 0;

    if (!data || length == 0) {
        if (fin && wtf_http3_stream_is_webtransport(stream->mode)) {
            wtf_http3_deliver_webtransport_data(stream, NULL, 0, true);
        }
        return true;
    }

    // Continue parsing from the stream's reusable fragment buffer when prior data was incomplete.
    if (!wtf_http3_use_buffered_stream_data(stream, &data, &length)) {
        return false;
    }

    bool unidirectional = WTF_STREAM_IS_UNIDIRECTIONAL(stream->id);
    if (unidirectional) {
        if (!wtf_http3_parse_uni_stream_type(stream, data, length, &offset)
            || !wtf_http3_process_qpack_data(stream, data, length, offset)) {
            return false;
        }
    }

    bool peer_initiated = WTF_STREAM_IS_CLIENT_INITIATED(stream->id)
        == (stream->connection->role == WTF_ENDPOINT_SERVER);
    bool read_bidi_prefix = !unidirectional && peer_initiated
        && stream->mode == WTF_HTTP3_STREAM_MODE_UNDECIDED;
    if (read_bidi_prefix
        || (stream->mode == WTF_HTTP3_STREAM_MODE_WEBTRANSPORT_PENDING
            && !stream->webtransport_session)) {
        wtf_frame_result_t result = wtf_http3_read_webtransport_prefix(stream, data, length, &offset);
        if (result == WTF_FRAME_RESULT_NEED_MORE_DATA) {
            return wtf_http3_stream_buffer_replace(stream, data + offset, length - offset);
        }
        if (result != WTF_FRAME_RESULT_SUCCESS) {
            return false;
        }
    }

    if (wtf_http3_stream_is_webtransport(stream->mode)) {
        wtf_http3_deliver_webtransport_data(stream, data + offset, length - offset, fin);
        return true;
    }

    if (unidirectional && stream->type != WTF_STREAM_TYPE_CONTROL) {
        return true;
    }

    wtf_connect_request pending_connect_request = {0};
    bool has_connect_headers = false;

    wtf_frame_result_t frame_result = wtf_http3_process_frames(
        stream, data, length, offset, &pending_connect_request, &has_connect_headers);

    if (frame_result != WTF_FRAME_RESULT_SUCCESS || wtf_http3_conn_failed(stream->connection)) {
        // Clean up pending request on error
        wtf_connect_request_cleanup(&pending_connect_request);
        return false;
    }

    // Process complete CONNECT requests (creates user-visible sessions)
    if (has_connect_headers) {
        return wtf_http3_process_complete_connect_request(stream, &pending_connect_request);
    }

    wtf_connect_request_cleanup(&pending_connect_request);
    return true;
}

static QUIC_STATUS wtf_handle_stream_start_complete(wtf_http3_stream* stream,
                                                    QUIC_STREAM_EVENT* Event)
{
    wtf_connection* conn = stream->connection;
    bool critical = wtf_http3_is_critical_stream_type(stream->type);

    WTF_LOG_DEBUG(conn->context, "stream", "Stream start complete, status=0x%x",
                  Event->START_COMPLETE.Status);

    if (QUIC_FAILED(Event->START_COMPLETE.Status)) {
        WTF_LOG_ERROR(conn->context, "stream", "Stream start failed: 0x%x",
                      Event->START_COMPLETE.Status);
        if (critical) {
            wtf_http3_shutdown_connection(conn, WTF_H3_INTERNAL_ERROR);
        } else if (wtf_http3_stream_is_client_connect(stream->mode)) {
            wtf_http3_client_fail_session(
                stream, wtf_quic_status_to_result(Event->START_COMPLETE.Status),
                "CONNECT stream start failed", NULL);
        }
        return QUIC_STATUS_SUCCESS;
    }

    stream->id = Event->START_COMPLETE.ID;
    mtx_lock(&stream->mutex);
    if (stream->state == WTF_INTERNAL_STREAM_STATE_IDLE) {
        stream->state = WTF_INTERNAL_STREAM_STATE_OPEN;
    }
    mtx_unlock(&stream->mutex);

    // Add to connection stream map
    mtx_lock(&conn->streams_mutex);
    http3_stream_map_itr itr = http3_stream_map_insert(&conn->streams, stream->id, stream);
    if (http3_stream_map_is_end(itr)) {
        WTF_LOG_ERROR(conn->context, "stream",
                      "Failed to add stream to map after START_COMPLETE");
    } else {
        wtf_http3_stream_add_ref(stream);
    }
    mtx_unlock(&conn->streams_mutex);

    WTF_LOG_INFO(conn->context, "stream", "Stream ID ready: %llu, type: %llu",
                 (unsigned long long)stream->id, (unsigned long long)stream->type);

    if (stream->mode == WTF_HTTP3_STREAM_MODE_CLIENT_CONNECT) {
        wtf_result_t result = wtf_http3_client_send_connect_request(stream);
        if (result != WTF_SUCCESS) {
            WTF_LOG_ERROR(conn->context, "connect", "Failed to send client CONNECT: %s",
                          wtf_result_to_string(result));
            wtf_http3_client_fail_session(stream, result, "Failed to send CONNECT", NULL);
            wtf_http3_abort_stream(stream, WTF_H3_INTERNAL_ERROR);
        }
        return QUIC_STATUS_SUCCESS;
    }

    if (!critical || wtf_http3_conn_failed(conn)) {
        return QUIC_STATUS_SUCCESS;
    }

    // The three critical stream types all fit in a one-byte QUIC varint.
    uint8_t type = (uint8_t)stream->type;
    wtf_internal_send_context* send_ctx = NULL;
    if (wtf_internal_send_context_create_copy(&type, sizeof(type), &send_ctx) != WTF_SUCCESS) {
        wtf_http3_shutdown_connection(conn, WTF_H3_INTERNAL_ERROR);
        return QUIC_STATUS_SUCCESS;
    }

    QUIC_STATUS status = conn->context->quic_api->StreamSend(
        stream->quic_stream, (QUIC_BUFFER*)send_ctx->buffers, 1, QUIC_SEND_FLAG_NONE, send_ctx);
    if (QUIC_FAILED(status)) {
        WTF_LOG_ERROR(conn->context, "stream", "Failed to send critical stream type: 0x%x", status);
        wtf_internal_send_context_destroy(send_ctx);
        wtf_http3_shutdown_connection(conn, WTF_H3_INTERNAL_ERROR);
        return QUIC_STATUS_SUCCESS;
    }

    if (stream->type == WTF_STREAM_TYPE_CONTROL
        && conn->local_settings.state != WTF_SETTINGS_EXCHANGED) {
        if (!wtf_settings_send(conn)) {
            wtf_http3_shutdown_connection(conn, WTF_H3_INTERNAL_ERROR);
        }
    } else if (stream->type == WTF_STREAM_TYPE_QPACK_ENCODER) {
        wtf_result_t result = wtf_http3_flush_qpack_encoder_stream(conn);
        if (result != WTF_SUCCESS) {
            WTF_LOG_ERROR(conn->context, "qpack", "Failed to flush QPACK encoder stream: %s",
                          wtf_result_to_string(result));
            wtf_http3_shutdown_connection(conn, WTF_H3_INTERNAL_ERROR);
        }
    }

    return QUIC_STATUS_SUCCESS;
}

static void wtf_http3_close_critical_stream(wtf_http3_stream* stream, bool fin)
{
    uint64_t error = WTF_H3_CLOSED_CRITICAL_STREAM;
    if (fin && stream->type == WTF_STREAM_TYPE_CONTROL && stream->buffered_data_length > 0) {
        error = WTF_H3_FRAME_ERROR;
    }
    wtf_http3_shutdown_connection(stream->connection, error);
}

static bool wtf_http3_terminate_connect_session(wtf_http3_stream* stream, bool rejected)
{
    mtx_lock(&stream->mutex);
    wtf_session* session = stream->webtransport_session;
    if (session) {
        wtf_session_add_ref(session);
    }
    mtx_unlock(&stream->mutex);

    if (!session) {
        return false;
    }

    mtx_lock(&session->streams_mutex);
    bool is_connect = session->connect_stream == stream;
    bool is_handshaking = session->state == WTF_SESSION_HANDSHAKING;
    mtx_unlock(&session->streams_mutex);

    if (is_connect) {
        if (rejected && wtf_http3_stream_is_client_connect(stream->mode) && is_handshaking) {
            wtf_http3_client_fail_session(stream, WTF_ERROR_REJECTED, "CONNECT stream rejected",
                                          NULL);
        } else {
            wtf_session_shutdown(session, 0, "CONNECT stream closed");
        }
    }

    wtf_session_release(session);
    return is_connect;
}

static void wtf_http3_send_connect_fin(wtf_http3_stream* stream)
{
    HQUIC handle = NULL;
    const QUIC_API_TABLE* api = NULL;
    if (!wtf_http3_stream_pin_handle(stream, &handle, &api)) {
        return;
    }

    if (QUIC_SUCCEEDED(api->StreamSend(handle, NULL, 0, QUIC_SEND_FLAG_FIN, NULL))) {
        mtx_lock(&stream->mutex);
        if (stream->state == WTF_INTERNAL_STREAM_STATE_HALF_CLOSED_REMOTE) {
            stream->state = WTF_INTERNAL_STREAM_STATE_CLOSED;
        }
        mtx_unlock(&stream->mutex);
    }
    wtf_http3_stream_unpin_handle(stream);
}

static QUIC_STATUS wtf_handle_stream_receive(wtf_http3_stream* stream, HQUIC Stream,
                                             QUIC_STREAM_EVENT* Event)
{
    wtf_connection* conn = stream->connection;
    if (wtf_http3_conn_failed(conn) || stream->state == WTF_INTERNAL_STREAM_STATE_RESET) {
        return QUIC_STATUS_SUCCESS;
    }

    uint64_t stream_id = stream->id;
    if (stream_id == UINT64_MAX) {
        uint32_t stream_id_size = sizeof(stream_id);
        QUIC_STATUS status = conn->context->quic_api->GetParam(
            Stream, QUIC_PARAM_STREAM_ID, &stream_id_size, &stream_id);
        if (QUIC_FAILED(status)) {
            WTF_LOG_ERROR(conn->context, "stream", "Failed to get stream ID for receive: 0x%x",
                          status);
            wtf_http3_shutdown_connection(conn, WTF_H3_INTERNAL_ERROR);
            return QUIC_STATUS_SUCCESS;
        }

        stream->id = stream_id;

        mtx_lock(&conn->streams_mutex);
        http3_stream_map_itr itr = http3_stream_map_insert(&conn->streams, stream_id, stream);
        if (http3_stream_map_is_end(itr)) {
            mtx_unlock(&conn->streams_mutex);
            WTF_LOG_ERROR(conn->context, "stream",
                          "Failed to add peer stream to map with stream ID %llu",
                          (unsigned long long)stream_id);
            wtf_http3_shutdown_connection(conn, WTF_H3_INTERNAL_ERROR);
            return QUIC_STATUS_SUCCESS;
        }
        wtf_http3_stream_add_ref(stream);
        mtx_unlock(&conn->streams_mutex);

        WTF_LOG_DEBUG(conn->context, "stream", "Updated peer stream with ID %llu",
                      (unsigned long long)stream_id);
    }

    bool is_fin = (Event->RECEIVE.Flags & QUIC_RECEIVE_FLAG_FIN) != 0;

    for (uint32_t i = 0; i < Event->RECEIVE.BufferCount; i++) {
        bool buffer_has_fin = is_fin && i + 1 == Event->RECEIVE.BufferCount;
        bool processed = wtf_http3_process_stream_receive(
            stream, &Event->RECEIVE.Buffers[i], buffer_has_fin);
        if (wtf_http3_conn_failed(conn) || stream->state == WTF_INTERNAL_STREAM_STATE_RESET) {
            break;
        }
        if (!processed) {
            WTF_LOG_ERROR(conn->context, "stream",
                          "Failed to process stream data on stream %llu",
                          (unsigned long long)stream_id);

            switch (stream->type) {
                case WTF_STREAM_TYPE_CONTROL:
                    wtf_http3_shutdown_connection(conn, WTF_H3_INTERNAL_ERROR);
                    break;
                case WTF_STREAM_TYPE_QPACK_ENCODER:
                    wtf_http3_shutdown_connection(conn, WTF_QPACK_ENCODER_STREAM_ERROR);
                    break;
                case WTF_STREAM_TYPE_QPACK_DECODER:
                    wtf_http3_shutdown_connection(conn, WTF_QPACK_DECODER_STREAM_ERROR);
                    break;
                default:
                    wtf_http3_abort_stream(stream, WTF_STREAM_IS_UNIDIRECTIONAL(stream_id)
                            ? WTF_H3_FRAME_ERROR : WTF_H3_MESSAGE_ERROR);
                    break;
            }

            break;
        }
    }

    if (stream->mode == WTF_HTTP3_STREAM_MODE_WEBTRANSPORT_TRANSFERRED) {
        wtf_http3_stream_retire_transferred(stream);
        return QUIC_STATUS_SUCCESS;
    }

    if (is_fin && !wtf_http3_conn_failed(conn)) {
        if (wtf_http3_is_critical_stream_type(stream->type)) {
            wtf_http3_close_critical_stream(stream, true);
            return QUIC_STATUS_SUCCESS;
        }

        mtx_lock(&stream->mutex);
        wtf_internal_stream_state_t new_state = stream->state;
        if (stream->state != WTF_INTERNAL_STREAM_STATE_RESET
            && stream->state != WTF_INTERNAL_STREAM_STATE_DESTROYED) {
            if (stream->state == WTF_INTERNAL_STREAM_STATE_HALF_CLOSED_LOCAL) {
                stream->state = WTF_INTERNAL_STREAM_STATE_CLOSED;
            } else {
                stream->state = WTF_INTERNAL_STREAM_STATE_HALF_CLOSED_REMOTE;
            }
            new_state = stream->state;
        }
        mtx_unlock(&stream->mutex);

        if (new_state != WTF_INTERNAL_STREAM_STATE_RESET
            && new_state != WTF_INTERNAL_STREAM_STATE_DESTROYED
            && wtf_http3_terminate_connect_session(stream, false)
            && new_state == WTF_INTERNAL_STREAM_STATE_HALF_CLOSED_REMOTE) {
            wtf_http3_send_connect_fin(stream);
        }
    }
    return QUIC_STATUS_SUCCESS;
}

static QUIC_STATUS wtf_handle_stream_shutdown_events(wtf_http3_stream* stream,
                                                     QUIC_STREAM_EVENT* Event)
{
    wtf_connection* conn = stream->connection;
    bool complete = Event->Type == QUIC_STREAM_EVENT_SHUTDOWN_COMPLETE;
    if (wtf_http3_is_critical_stream_type(stream->type)
        && (!complete || !Event->SHUTDOWN_COMPLETE.ConnectionShutdown)) {
        wtf_http3_close_critical_stream(stream, Event->Type == QUIC_STREAM_EVENT_PEER_SEND_SHUTDOWN);
    }

    mtx_lock(&stream->mutex);
    wtf_internal_stream_state_t new_state = stream->state;
    if (stream->state != WTF_INTERNAL_STREAM_STATE_DESTROYED) {
        if (Event->Type == QUIC_STREAM_EVENT_PEER_SEND_SHUTDOWN) {
            if (stream->state != WTF_INTERNAL_STREAM_STATE_RESET) {
                stream->state = stream->state == WTF_INTERNAL_STREAM_STATE_HALF_CLOSED_LOCAL
                    ? WTF_INTERNAL_STREAM_STATE_CLOSED
                    : WTF_INTERNAL_STREAM_STATE_HALF_CLOSED_REMOTE;
            }
        } else if (Event->Type == QUIC_STREAM_EVENT_PEER_SEND_ABORTED
                   || Event->Type == QUIC_STREAM_EVENT_PEER_RECEIVE_ABORTED) {
            stream->state = WTF_INTERNAL_STREAM_STATE_RESET;
        } else if (complete && stream->state != WTF_INTERNAL_STREAM_STATE_RESET) {
            stream->state = WTF_INTERNAL_STREAM_STATE_CLOSED;
        }
        new_state = stream->state;
    }
    mtx_unlock(&stream->mutex);

    bool rejected = (Event->Type == QUIC_STREAM_EVENT_PEER_SEND_ABORTED
                     && Event->PEER_SEND_ABORTED.ErrorCode == WTF_H3_REQUEST_REJECTED)
        || (Event->Type == QUIC_STREAM_EVENT_PEER_RECEIVE_ABORTED
            && Event->PEER_RECEIVE_ABORTED.ErrorCode == WTF_H3_REQUEST_REJECTED);

    if (wtf_http3_terminate_connect_session(stream, rejected) && !complete) {
        if (Event->Type == QUIC_STREAM_EVENT_PEER_SEND_SHUTDOWN
            && new_state == WTF_INTERNAL_STREAM_STATE_HALF_CLOSED_REMOTE) {
            wtf_http3_send_connect_fin(stream);
        } else if (Event->Type == QUIC_STREAM_EVENT_PEER_SEND_ABORTED
                   || Event->Type == QUIC_STREAM_EVENT_PEER_RECEIVE_ABORTED) {
            wtf_http3_abort_stream(stream, WTF_H3_NO_ERROR);
        }
    }

    if (!complete) {
        return QUIC_STATUS_SUCCESS;
    }

    /* A placeholder can finish without a RECEIVE or a readable stream ID. */
    bool release_map_ref = false;
    mtx_lock(&conn->streams_mutex);
    if (wtf_http3_conn_is_live(conn) && stream->id != UINT64_MAX) {
        http3_stream_map_itr itr = http3_stream_map_get(&conn->streams, stream->id);
        if (!http3_stream_map_is_end(itr) && itr.data->val == stream) {
            http3_stream_map_erase(&conn->streams, stream->id);
            release_map_ref = true;
        }
    }
    if (stream == conn->control_stream) {
        conn->control_stream = NULL;
    }
    if (stream == conn->qpack_encoder_stream) {
        conn->qpack_encoder_stream = NULL;
    }
    if (stream == conn->qpack_decoder_stream) {
        conn->qpack_decoder_stream = NULL;
    }
    mtx_unlock(&conn->streams_mutex);

    if (release_map_ref) {
        wtf_http3_stream_release(stream);
    }
    wtf_http3_stream_destroy(stream);
    return QUIC_STATUS_SUCCESS;
}

QUIC_STATUS QUIC_API wtf_http3_stream_callback(HQUIC Stream, void* Context,
                                               QUIC_STREAM_EVENT* Event)
{
    wtf_http3_stream* stream = (wtf_http3_stream*)Context;

    if (!stream || !stream->connection || !stream->connection->context) {
        return QUIC_STATUS_INTERNAL_ERROR;
    }

    switch (Event->Type) {
        case QUIC_STREAM_EVENT_START_COMPLETE:
            return wtf_handle_stream_start_complete(stream, Event);

        case QUIC_STREAM_EVENT_RECEIVE:
            return wtf_handle_stream_receive(stream, Stream, Event);

        case QUIC_STREAM_EVENT_SEND_COMPLETE:
            if (Event->SEND_COMPLETE.ClientContext) {
                wtf_internal_send_context_destroy(
                    (wtf_internal_send_context*)Event->SEND_COMPLETE.ClientContext);
            }
            return QUIC_STATUS_SUCCESS;

        case QUIC_STREAM_EVENT_PEER_SEND_SHUTDOWN:
        case QUIC_STREAM_EVENT_PEER_SEND_ABORTED:
        case QUIC_STREAM_EVENT_PEER_RECEIVE_ABORTED:
        case QUIC_STREAM_EVENT_SHUTDOWN_COMPLETE:
            return wtf_handle_stream_shutdown_events(stream, Event);

        case QUIC_STREAM_EVENT_SEND_SHUTDOWN_COMPLETE:
            WTF_LOG_DEBUG(stream->connection->context, "stream",
                          "Send shutdown complete on stream %llu", (unsigned long long)stream->id);
            return QUIC_STATUS_SUCCESS;

        default:
            WTF_LOG_DEBUG(stream->connection->context, "stream",
                          "Unhandled stream event %d on stream %llu", Event->Type,
                          (unsigned long long)stream->id);
            return QUIC_STATUS_SUCCESS;
    }
}
