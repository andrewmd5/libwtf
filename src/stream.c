#include "stream.h"

#include "conn.h"

#include "log.h"
#include "session.h"
#include "utils.h"
#include "varint.h"

wtf_stream* wtf_stream_create(wtf_session* session, uint64_t stream_id, wtf_stream_type_t type)
{
    if (!session) {
        return NULL;
    }

    wtf_stream* stream = malloc(sizeof(wtf_stream));
    if (!stream) {
        return NULL;
    }

    memset(stream, 0, sizeof(*stream));
    stream->stream_id = stream_id;
    stream->session = session;
    stream->type = type;
    stream->state = WTF_INTERNAL_STREAM_STATE_IDLE;
    stream->receive_state = WTF_STREAM_RECEIVE_ENABLED;
    stream->registration = WTF_STREAM_REG_NONE;
    stream->priority = 0;
    atomic_init(&stream->ref_count, 1);

    if (mtx_init(&stream->mutex, mtx_plain) != thrd_success) {
        free(stream);
        return NULL;
    }

    wtf_session_add_ref(session);
    return stream;
}

void wtf_stream_add_ref(wtf_stream* stream)
{
    if (!stream) {
        return;
    }
    atomic_fetch_add_explicit(&stream->ref_count, 1, memory_order_relaxed);
}

static bool wtf_stream_pin_handle_locked(wtf_stream* stream, HQUIC* handle,
                                         const QUIC_API_TABLE** api, bool require_live_parents)
{
    if (!stream || !handle || !api) {
        return false;
    }
    if (stream->state == WTF_INTERNAL_STREAM_STATE_DESTROYED || !stream->quic_stream
        || !stream->session || !stream->session->connection
        || !stream->session->connection->context
        || !stream->session->connection->context->quic_api) {
        return false;
    }
    if (require_live_parents
        && (atomic_load_explicit(&stream->session->lifecycle, memory_order_acquire)
                != WTF_LIFECYCLE_LIVE
            || atomic_load_explicit(&stream->session->connection->lifecycle, memory_order_acquire)
                != WTF_LIFECYCLE_LIVE)) {
        return false;
    }

    *handle = stream->quic_stream;
    *api = stream->session->connection->context->quic_api;
    stream->transport_users++;
    wtf_stream_add_ref(stream);
    return true;
}

static void wtf_stream_unpin_handle(wtf_stream* stream)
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
    wtf_stream_release(stream);
}

static void wtf_stream_dispose(wtf_stream* stream)
{
    if (!stream) {
        return;
    }

    HQUIC handle = NULL;
    QUIC_STREAM_CLOSE_FN close_fn = NULL;

    mtx_lock(&stream->mutex);
    if (stream->state == WTF_INTERNAL_STREAM_STATE_DESTROYED) {
        mtx_unlock(&stream->mutex);
        return;
    }
    stream->state = WTF_INTERNAL_STREAM_STATE_DESTROYED;
    handle = stream->quic_stream;
    stream->quic_stream = NULL;
    if (handle && stream->session && stream->session->connection
        && stream->session->connection->context
        && stream->session->connection->context->quic_api) {
        close_fn = stream->session->connection->context->quic_api->StreamClose;
        if (stream->transport_users > 0) {
            stream->deferred_handle_close = handle;
            stream->deferred_close_fn = close_fn;
            handle = NULL;
        }
    } else {
        handle = NULL;
    }
    mtx_unlock(&stream->mutex);

    if (handle && close_fn) {
        close_fn(handle);
    }
}

void wtf_stream_abort_internal(wtf_stream* stream, uint64_t h3_error_code)
{
    if (!stream) {
        return;
    }

    HQUIC handle = NULL;
    const QUIC_API_TABLE* api = NULL;
    bool pinned = false;

    mtx_lock(&stream->mutex);
    if (stream->state != WTF_INTERNAL_STREAM_STATE_DESTROYED) {
        stream->state = WTF_INTERNAL_STREAM_STATE_RESET;
        pinned = wtf_stream_pin_handle_locked(stream, &handle, &api, false);
    }
    mtx_unlock(&stream->mutex);

    if (pinned) {
        api->StreamShutdown(
            handle,
            QUIC_STREAM_SHUTDOWN_FLAG_ABORT_SEND | QUIC_STREAM_SHUTDOWN_FLAG_ABORT_RECEIVE,
            h3_error_code);
        wtf_stream_unpin_handle(stream);
    }
}

void wtf_stream_release(wtf_stream* stream)
{
    if (!stream) {
        return;
    }

    if (atomic_fetch_sub_explicit(&stream->ref_count, 1, memory_order_acq_rel) != 1) {
        return;
    }

    wtf_stream_dispose(stream);
    wtf_session* session = stream->session;
    stream->session = NULL;
    mtx_destroy(&stream->mutex);
    free(stream);
    wtf_session_release(session);
}

void wtf_stream_destroy(wtf_stream* stream)
{
    if (!stream) {
        return;
    }

    wtf_stream_dispose(stream);
    wtf_stream_release(stream);
}

void wtf_stream_ref(wtf_stream_t* stream)
{
    wtf_stream_add_ref((wtf_stream*)stream);
}

void wtf_stream_unref(wtf_stream_t* stream)
{
    wtf_stream_release((wtf_stream*)stream);
}

static wtf_result_t wtf_stream_encode_header(wtf_stream* stream, uint8_t* header,
                                             size_t header_size, size_t* header_length)
{
    uint8_t* current_pos = header;
    uint8_t* header_end = header + header_size;

    if (stream->type == WTF_STREAM_UNIDIRECTIONAL) {
        current_pos = wtf_varint_encode(WTF_STREAM_TYPE_UNI_WEBTRANSPORT_STREAM, current_pos);
        if (current_pos > header_end) {
            return WTF_ERROR_BUFFER_TOO_SMALL;
        }
        current_pos = wtf_varint_encode(stream->session->id, current_pos);
        if (current_pos > header_end) {
            return WTF_ERROR_BUFFER_TOO_SMALL;
        }
    } else {
        current_pos = wtf_varint_encode(WTF_FRAME_BIDIR_WEBTRANSPORT_STREAM, current_pos);
        if (current_pos > header_end) {
            return WTF_ERROR_BUFFER_TOO_SMALL;
        }
        current_pos = wtf_varint_encode(stream->session->id, current_pos);
        if (current_pos > header_end) {
            return WTF_ERROR_BUFFER_TOO_SMALL;
        }
    }

    *header_length = current_pos - header;
    return WTF_SUCCESS;
}

static wtf_result_t wtf_stream_send_header(wtf_stream* stream, QUIC_SEND_FLAGS flags, bool* started)
{
    if (started) {
        *started = false;
    }

    uint8_t header[32];
    size_t header_length = 0;

    wtf_result_t encode_result = wtf_stream_encode_header(
        stream, header, sizeof(header), &header_length);
    if (encode_result != WTF_SUCCESS) {
        return encode_result;
    }

    if (header_length == 0) {
        return WTF_SUCCESS;
    }

    wtf_internal_send_context* send_ctx = calloc(1, sizeof(wtf_internal_send_context));
    if (!send_ctx) {
        return WTF_ERROR_OUT_OF_MEMORY;
    }

    memcpy(send_ctx->inline_data, header, header_length);

    send_ctx->buffers = send_ctx->inline_buffers;
    send_ctx->count = 1;
    send_ctx->session = stream->session;
    send_ctx->origin = WTF_SEND_ORIGIN_INTERNAL;
    send_ctx->flags = WTF_SEND_FLAG_NONE;
    send_ctx->app_buffer_offset = 0;
    send_ctx->operation_context = NULL;
    send_ctx->inline_buffers[0].data = send_ctx->inline_data;
    send_ctx->inline_buffers[0].length = (uint32_t)header_length;

    HQUIC handle = NULL;
    const QUIC_API_TABLE* api = NULL;
    mtx_lock(&stream->mutex);
    bool pinned = wtf_stream_pin_handle_locked(stream, &handle, &api, true);
    mtx_unlock(&stream->mutex);
    if (!pinned) {
        free(send_ctx);
        return WTF_ERROR_INVALID_STATE;
    }

    wtf_connection* conn = stream->session->connection;
    QUIC_STATUS status = api->StreamSend(
        handle, (QUIC_BUFFER*)send_ctx->inline_buffers, 1, flags, send_ctx);

    if (QUIC_SUCCEEDED(status)) {
        if (started) {
            *started = true;
        }
#ifdef QUIC_API_ENABLE_PREVIEW_FEATURES
        if (conn->reliable_reset == WTF_RELIABLE_RESET_NEGOTIATED) {
            const uint64_t reliable_offset = header_length;
            status = api->SetParam(
                handle, QUIC_PARAM_STREAM_RELIABLE_OFFSET,
                sizeof(reliable_offset), &reliable_offset);
            if (QUIC_FAILED(status)) {
                WTF_LOG_ERROR(conn->context, "webtransport",
                              "Failed to protect WebTransport header: 0x%x", status);
                wtf_stream_unpin_handle(stream);
                return wtf_quic_status_to_result(status);
            }
        }
#endif
        wtf_stream_unpin_handle(stream);
        WTF_LOG_TRACE(conn->context, "webtransport", "WebTransport stream header sent");
        return WTF_SUCCESS;
    }

    wtf_stream_unpin_handle(stream);
    WTF_LOG_ERROR(conn->context, "webtransport",
                  "Failed to send WebTransport stream header: 0x%x", status);

    free(send_ctx);
    return wtf_quic_status_to_result(status);
}

wtf_result_t wtf_stream_start(wtf_stream* stream, bool* started)
{
    if (started) {
        *started = false;
    }
    if (!stream || !stream->session || !stream->session->connection) {
        return WTF_ERROR_INVALID_PARAMETER;
    }

    return wtf_stream_send_header(stream, QUIC_SEND_FLAG_START, started);
}

static void wtf_stream_handle_reset(wtf_stream* stream, QUIC_UINT62 error_code)
{
    if (!stream) {
        return;
    }

    mtx_lock(&stream->mutex);
    stream->state = WTF_INTERNAL_STREAM_STATE_RESET;
    wtf_stream_callback_t callback = stream->callback;
    void* user_context = stream->user_context;
    mtx_unlock(&stream->mutex);

    if (callback) {
        uint32_t app_error = wtf_map_h3_error_to_webtransport(error_code);
        if (app_error > UINT8_MAX && wtf_connection_uses_original_draft02(stream->session->connection)) {
            app_error = 0;
        }
        wtf_stream_event_t event = {
            .type = WTF_STREAM_EVENT_ABORTED,
            .stream = (wtf_stream_t*)stream,
            .user_context = user_context,
            .aborted = {.error_code = app_error}};
        callback(&event);
    }
}

static bool wtf_stream_should_receive(wtf_stream* stream)
{
    mtx_lock(&stream->mutex);
    bool should_receive = stream->receive_state == WTF_STREAM_RECEIVE_ENABLED
        && (stream->state == WTF_INTERNAL_STREAM_STATE_IDLE
            || stream->state == WTF_INTERNAL_STREAM_STATE_OPEN
            || stream->state == WTF_INTERNAL_STREAM_STATE_HALF_CLOSED_LOCAL);
    mtx_unlock(&stream->mutex);
    return should_receive;
}

void wtf_stream_deliver_peer_closed(wtf_stream* stream)
{
    if (!stream) {
        return;
    }

    wtf_stream_callback_t callback = NULL;
    void* user_context = NULL;

    mtx_lock(&stream->mutex);
    if (stream->state == WTF_INTERNAL_STREAM_STATE_HALF_CLOSED_LOCAL) {
        stream->state = WTF_INTERNAL_STREAM_STATE_CLOSED;
        callback = stream->callback;
        user_context = stream->user_context;
    } else if (stream->state == WTF_INTERNAL_STREAM_STATE_IDLE
               || stream->state == WTF_INTERNAL_STREAM_STATE_OPEN) {
        stream->state = WTF_INTERNAL_STREAM_STATE_HALF_CLOSED_REMOTE;
        callback = stream->callback;
        user_context = stream->user_context;
    }
    mtx_unlock(&stream->mutex);

    if (callback) {
        wtf_stream_event_t event = {.type = WTF_STREAM_EVENT_PEER_CLOSED,
                                    .stream = (wtf_stream_t*)stream,
                                    .user_context = user_context};
        callback(&event);
    }
}

bool wtf_stream_deliver_received(wtf_stream* stream, const wtf_buffer_t* buffers,
                                 uint32_t buffer_count, uint64_t total_length, bool peer_fin)
{
    if (!stream) {
        return false;
    }

    if (total_length > 0) {
        if (!buffers || buffer_count == 0) {
            return false;
        }

        if (!wtf_stream_should_receive(stream)) {
            if (peer_fin) {
                wtf_stream_deliver_peer_closed(stream);
            }
            return true;
        }

        if (!wtf_session_accept_incoming_data(stream->session, total_length)) {
            wtf_session_fail_flow_control(stream->session);
            return true;
        }

        mtx_lock(&stream->mutex);
        wtf_stream_callback_t callback = stream->callback;
        void* user_context = stream->user_context;
        mtx_unlock(&stream->mutex);

        if (callback) {
            wtf_stream_event_t event = {
                .type = WTF_STREAM_EVENT_DATA_RECEIVED,
                .stream = (wtf_stream_t*)stream,
                .user_context = user_context,
                .data_received = {.buffers = buffers, .buffer_count = buffer_count}};
            callback(&event);
        }
    }

    if (peer_fin) {
        wtf_stream_deliver_peer_closed(stream);
    }

    return true;
}

static void wtf_stream_cleanup_send_context(wtf_stream* stream, wtf_internal_send_context* send_ctx,
                                            bool cancelled)
{
    if (!send_ctx) {
        return;
    }

    if (send_ctx->flow_control_length > 0) {
        wtf_session_release_outgoing_data(send_ctx->session, send_ctx->flow_control_length);
        send_ctx->flow_control_length = 0;
    }

    uint32_t app_offset = send_ctx->app_buffer_offset;
    if (app_offset > send_ctx->count) {
        app_offset = send_ctx->count;
    }

    if (send_ctx->origin == WTF_SEND_ORIGIN_APP) {
        mtx_lock(&stream->mutex);
        wtf_stream_callback_t callback = stream->callback;
        void* user_context = stream->user_context;
        mtx_unlock(&stream->mutex);

        if (callback) {
            wtf_stream_event_t event = {
                .type = WTF_STREAM_EVENT_SEND_COMPLETE,
                .stream = (wtf_stream_t*)stream,
                .user_context = user_context,
                .send_complete = {.buffers = send_ctx->buffers + app_offset,
                                  .buffer_count = send_ctx->count - app_offset,
                                  .cancelled = cancelled,
                                  .operation_context = send_ctx->operation_context}};
            callback(&event);
        }
    }

    wtf_internal_send_context_destroy(send_ctx);
}

static QUIC_STATUS wtf_handle_stream_start_complete(wtf_stream* stream,
                                                    QUIC_STREAM_EVENT* Event)
{
    wtf_session* session = stream->session;
    wtf_connection* conn = session->connection;

    WTF_LOG_DEBUG(conn->context, "webtransport",
                  "WebTransport stream start complete, status=0x%x", Event->START_COMPLETE.Status);

    if (QUIC_FAILED(Event->START_COMPLETE.Status)) {
        WTF_LOG_ERROR(conn->context, "webtransport",
                      "WebTransport stream start failed: 0x%x", Event->START_COMPLETE.Status);
        mtx_lock(&session->streams_mutex);
        bool unlinked = wtf_session_unlink_pending_stream_locked(session, stream, true);
        mtx_unlock(&session->streams_mutex);

        mtx_lock(&stream->mutex);
        if (stream->state != WTF_INTERNAL_STREAM_STATE_DESTROYED) {
            stream->state = WTF_INTERNAL_STREAM_STATE_RESET;
        }
        mtx_unlock(&stream->mutex);

        if (unlinked) {
            wtf_stream_release(stream);
        }
        return QUIC_STATUS_SUCCESS;
    }

    uint64_t stream_id = Event->START_COMPLETE.ID;
    enum {
        WTF_START_SESSION_CLOSED,
        WTF_START_INSERT_FAILED,
        WTF_START_ACTIVE
    } outcome = WTF_START_SESSION_CLOSED;
    bool unlinked = false;
    wtf_session_callback_t session_callback = NULL;
    void* session_user_context = NULL;

    mtx_lock(&session->streams_mutex);
    unlinked = wtf_session_unlink_pending_stream_locked(session, stream, false);
    if (unlinked
        && atomic_load_explicit(&session->lifecycle, memory_order_acquire) == WTF_LIFECYCLE_LIVE
        && session->state != WTF_SESSION_CLOSED) {
        stream_map_itr itr = stream_map_insert(&session->streams, stream_id, stream);
        if (!stream_map_is_end(itr)) {
            stream->registration = WTF_STREAM_REG_ACTIVE;
            wtf_stream_add_ref(stream);
            session_callback = session->callback;
            session_user_context = session->user_context;
            outcome = WTF_START_ACTIVE;
        } else {
            outcome = WTF_START_INSERT_FAILED;
        }
    }
    mtx_unlock(&session->streams_mutex);

    bool already_terminated = false;
    mtx_lock(&stream->mutex);
    stream->stream_id = stream_id;
    already_terminated = stream->state == WTF_INTERNAL_STREAM_STATE_RESET
        || stream->state == WTF_INTERNAL_STREAM_STATE_DESTROYED;
    if (outcome != WTF_START_ACTIVE) {
        if (stream->state != WTF_INTERNAL_STREAM_STATE_DESTROYED) {
            stream->state = WTF_INTERNAL_STREAM_STATE_RESET;
        }
    } else if (stream->state == WTF_INTERNAL_STREAM_STATE_IDLE) {
        stream->state = WTF_INTERNAL_STREAM_STATE_OPEN;
    }
    mtx_unlock(&stream->mutex);

    if (unlinked) {
        wtf_stream_release(stream);
    }

    if (outcome == WTF_START_SESSION_CLOSED) {
        if (!already_terminated) {
            wtf_stream_abort_internal(stream, WTF_WEBTRANSPORT_SESSION_GONE);
        }
        return QUIC_STATUS_SUCCESS;
    }

    if (outcome == WTF_START_INSERT_FAILED) {
        WTF_LOG_ERROR(conn->context, "webtransport",
                      "Failed to add WebTransport stream to session map");
        wtf_stream_abort_internal(stream, WTF_H3_INTERNAL_ERROR);
        return QUIC_STATUS_SUCCESS;
    }

    WTF_LOG_DEBUG(conn->context, "webtransport", "WebTransport stream %llu (%s) ready",
                  (unsigned long long)stream_id,
                  stream->type == WTF_STREAM_BIDIRECTIONAL ? "bidirectional" : "unidirectional");

    if (session_callback) {
        wtf_session_event_t event = {
            .type = WTF_SESSION_EVENT_STREAM_OPENED,
            .session = session,
            .user_context = session_user_context,
            .stream_opened = {.stream = (wtf_stream_t*)stream, .stream_type = stream->type}};
        session_callback(&event);
    }
    return QUIC_STATUS_SUCCESS;
}

static QUIC_STATUS wtf_handle_stream_receive(wtf_stream* stream, QUIC_STREAM_EVENT* Event)
{
    wtf_connection* conn = stream->session->connection;

    WTF_LOG_DEBUG(conn->context, "webtransport",
                  "WebTransport stream data received on stream %llu",
                  (unsigned long long)stream->stream_id);

    bool fin = (Event->RECEIVE.Flags & QUIC_RECEIVE_FLAG_FIN) != 0;

    uint64_t total_length = 0;
    for (uint32_t i = 0; i < Event->RECEIVE.BufferCount; i++) {
        if (total_length > UINT64_MAX - Event->RECEIVE.Buffers[i].Length) {
            wtf_session_fail_flow_control(stream->session);
            return QUIC_STATUS_SUCCESS;
        }
        total_length += Event->RECEIVE.Buffers[i].Length;
    }

    wtf_stream_deliver_received(stream, (const wtf_buffer_t*)Event->RECEIVE.Buffers,
                                Event->RECEIVE.BufferCount, total_length, fin);

    return QUIC_STATUS_SUCCESS;
}

static QUIC_STATUS wtf_handle_stream_send_complete(wtf_stream* stream, QUIC_STREAM_EVENT* Event)
{
    WTF_LOG_DEBUG(stream->session->connection->context, "webtransport",
                  "WebTransport stream send complete on stream %llu",
                  (unsigned long long)stream->stream_id);

    wtf_internal_send_context* send_ctx
        = (wtf_internal_send_context*)Event->SEND_COMPLETE.ClientContext;
    if (send_ctx) {
        wtf_stream_cleanup_send_context(stream, send_ctx, Event->SEND_COMPLETE.Canceled);
    }

    return QUIC_STATUS_SUCCESS;
}

static QUIC_STATUS wtf_handle_stream_peer_shutdown(wtf_stream* stream)
{
    WTF_LOG_DEBUG(stream->session->connection->context, "webtransport",
                  "WebTransport stream peer send shutdown on stream %llu",
                  (unsigned long long)stream->stream_id);

    wtf_stream_deliver_peer_closed(stream);

    return QUIC_STATUS_SUCCESS;
}

static QUIC_STATUS wtf_handle_stream_peer_aborted(wtf_stream* stream, QUIC_STREAM_EVENT* Event)
{
    QUIC_UINT62 error_code = Event->PEER_SEND_ABORTED.ErrorCode;

    WTF_LOG_DEBUG(stream->session->connection->context, "webtransport",
                  "WebTransport stream peer send aborted on stream %llu: 0x%x",
                  (unsigned long long)stream->stream_id, error_code);

    wtf_stream_handle_reset(stream, error_code);
    return QUIC_STATUS_SUCCESS;
}

static QUIC_STATUS wtf_handle_stream_shutdown_complete(wtf_stream* stream)
{
    mtx_lock(&stream->mutex);
    uint64_t stream_id = stream->stream_id;
    wtf_stream_callback_t callback = stream->callback;
    void* user_context = stream->user_context;
    if (stream->state != WTF_INTERNAL_STREAM_STATE_RESET
        && stream->state != WTF_INTERNAL_STREAM_STATE_DESTROYED) {
        stream->state = WTF_INTERNAL_STREAM_STATE_CLOSED;
    }
    mtx_unlock(&stream->mutex);

    WTF_LOG_DEBUG(stream->session->connection->context, "webtransport",
                  "WebTransport stream shutdown complete on stream %llu",
                  (unsigned long long)stream_id);

    if (callback) {
        wtf_stream_event_t event = {.type = WTF_STREAM_EVENT_CLOSED,
                                    .stream = (wtf_stream_t*)stream,
                                    .user_context = user_context};
        callback(&event);
    }

    wtf_session* session = stream->session;
    bool peer_initiated_stream = stream_id != UINT64_MAX
        && (session->connection->role == WTF_ENDPOINT_SERVER
                ? WTF_STREAM_IS_CLIENT_INITIATED(stream_id)
                : !WTF_STREAM_IS_CLIENT_INITIATED(stream_id));
    wtf_stream_type_t stream_type = stream->type;
    wtf_stream_registration_t released_reg = WTF_STREAM_REG_NONE;

    mtx_lock(&session->streams_mutex);
    if (wtf_session_unlink_pending_stream_locked(session, stream, true)) {
        released_reg = WTF_STREAM_REG_PENDING;
    } else if (atomic_load_explicit(&session->lifecycle, memory_order_acquire) == WTF_LIFECYCLE_LIVE
               && stream->registration == WTF_STREAM_REG_ACTIVE) {
        stream_map_itr itr = stream_map_get(&session->streams, stream_id);
        if (!stream_map_is_end(itr) && itr.data->val == stream) {
            stream_map_erase(&session->streams, stream_id);
            released_reg = WTF_STREAM_REG_ACTIVE;
        }
        stream->registration = WTF_STREAM_REG_NONE;
    }
    mtx_unlock(&session->streams_mutex);

    if (released_reg == WTF_STREAM_REG_ACTIVE && peer_initiated_stream) {
        wtf_session_replenish_local_stream_credit(session, stream_type);
    }

    if (released_reg != WTF_STREAM_REG_NONE) {
        wtf_stream_release(stream);
    }
    wtf_stream_destroy(stream);
    return QUIC_STATUS_SUCCESS;
}

QUIC_STATUS QUIC_API wtf_upgraded_stream_callback(HQUIC Stream, void* Context,
                                                  QUIC_STREAM_EVENT* Event)
{
    (void)Stream;
    wtf_stream* wt_stream = (wtf_stream*)Context;

    if (!wt_stream || !wt_stream->session || !wt_stream->session->connection
        || !wt_stream->session->connection->context) {
        return QUIC_STATUS_INTERNAL_ERROR;
    }

    switch (Event->Type) {
        case QUIC_STREAM_EVENT_START_COMPLETE:
            return wtf_handle_stream_start_complete(wt_stream, Event);

        case QUIC_STREAM_EVENT_RECEIVE:
            return wtf_handle_stream_receive(wt_stream, Event);

        case QUIC_STREAM_EVENT_SEND_COMPLETE:
            return wtf_handle_stream_send_complete(wt_stream, Event);

        case QUIC_STREAM_EVENT_PEER_SEND_SHUTDOWN:
            return wtf_handle_stream_peer_shutdown(wt_stream);

        case QUIC_STREAM_EVENT_PEER_SEND_ABORTED:
            return wtf_handle_stream_peer_aborted(wt_stream, Event);

        case QUIC_STREAM_EVENT_SEND_SHUTDOWN_COMPLETE:
            WTF_LOG_DEBUG(wt_stream->session->connection->context, "webtransport",
                          "WebTransport stream send shutdown complete on stream %llu",
                          (unsigned long long)wt_stream->stream_id);
            return QUIC_STATUS_SUCCESS;

        case QUIC_STREAM_EVENT_SHUTDOWN_COMPLETE:
            return wtf_handle_stream_shutdown_complete(wt_stream);

        default:
            WTF_LOG_DEBUG(wt_stream->session->connection->context, "webtransport",
                          "Unhandled WebTransport stream event: %d", Event->Type);
            return QUIC_STATUS_SUCCESS;
    }
}

void wtf_stream_set_context(wtf_stream_t* stream, void* user_context)
{
    if (!stream) {
        return;
    }

    wtf_stream* strm = (wtf_stream*)stream;
    mtx_lock(&strm->mutex);
    if (strm->state != WTF_INTERNAL_STREAM_STATE_DESTROYED) {
        strm->user_context = user_context;
    }
    mtx_unlock(&strm->mutex);
}

void* wtf_stream_get_context(wtf_stream_t* stream)
{
    if (!stream) {
        return NULL;
    }

    wtf_stream* strm = (wtf_stream*)stream;
    void* user_context = NULL;
    mtx_lock(&strm->mutex);
    if (strm->state != WTF_INTERNAL_STREAM_STATE_DESTROYED) {
        user_context = strm->user_context;
    }
    mtx_unlock(&strm->mutex);
    return user_context;
}

void wtf_stream_set_callback(wtf_stream_t* stream, wtf_stream_callback_t callback)
{
    if (!stream) {
        return;
    }

    wtf_stream* strm = (wtf_stream*)stream;
    mtx_lock(&strm->mutex);
    if (strm->state != WTF_INTERNAL_STREAM_STATE_DESTROYED) {
        strm->callback = callback;
    }
    mtx_unlock(&strm->mutex);
}

wtf_result_t wtf_stream_set_priority(wtf_stream_t* stream, uint16_t priority)
{
    if (!stream) {
        return WTF_ERROR_INVALID_PARAMETER;
    }

    wtf_stream* strm = (wtf_stream*)stream;
    HQUIC handle = NULL;
    const QUIC_API_TABLE* api = NULL;

    mtx_lock(&strm->mutex);
    bool pinned = wtf_stream_pin_handle_locked(strm, &handle, &api, true);
    if (pinned) {
        strm->priority = priority;
    }
    mtx_unlock(&strm->mutex);

    if (!pinned) {
        return WTF_ERROR_INVALID_STATE;
    }

    QUIC_STATUS status = api->SetParam(
        handle, QUIC_PARAM_STREAM_PRIORITY, sizeof(priority), &priority);
    wtf_stream_unpin_handle(strm);
    if (QUIC_FAILED(status)) {
        WTF_LOG_ERROR(strm->session->connection->context, "stream",
                      "SetParam failed for WebTransport stream: 0x%x", status);
        return wtf_quic_status_to_result(status);
    }

    return WTF_SUCCESS;
}

wtf_result_t wtf_stream_set_receive_enabled(wtf_stream_t* stream, bool enabled)
{
    if (!stream) {
        return WTF_ERROR_INVALID_PARAMETER;
    }

    wtf_stream* strm = (wtf_stream*)stream;
    HQUIC handle = NULL;
    const QUIC_API_TABLE* api = NULL;

    mtx_lock(&strm->mutex);
    if (strm->state == WTF_INTERNAL_STREAM_STATE_DESTROYED || !strm->session
        || atomic_load_explicit(&strm->session->lifecycle, memory_order_acquire)
            != WTF_LIFECYCLE_LIVE
        || !strm->session->connection
        || atomic_load_explicit(&strm->session->connection->lifecycle, memory_order_acquire)
            != WTF_LIFECYCLE_LIVE) {
        mtx_unlock(&strm->mutex);
        return WTF_ERROR_INVALID_STATE;
    }
    strm->receive_state = enabled ? WTF_STREAM_RECEIVE_ENABLED : WTF_STREAM_RECEIVE_PAUSED;
    bool pinned = wtf_stream_pin_handle_locked(strm, &handle, &api, true);
    mtx_unlock(&strm->mutex);

    if (pinned) {
        api->StreamReceiveSetEnabled(handle, enabled ? TRUE : FALSE);
        wtf_stream_unpin_handle(strm);
    }

    return WTF_SUCCESS;
}

static bool wtf_stream_state_allows_send(wtf_internal_stream_state_t state)
{
    return state == WTF_INTERNAL_STREAM_STATE_IDLE
        || state == WTF_INTERNAL_STREAM_STATE_OPEN
        || state == WTF_INTERNAL_STREAM_STATE_HALF_CLOSED_REMOTE;
}

static wtf_result_t wtf_stream_validate_send_params(wtf_stream* stream, const wtf_buffer_t* buffers,
                                                    uint32_t buffer_count)
{
    if (!stream || !buffers || buffer_count == 0) {
        return WTF_ERROR_INVALID_PARAMETER;
    }

    if (buffer_count > WTF_MAX_SEND_BUFFERS) {
        return WTF_ERROR_INVALID_PARAMETER;
    }

    for (uint32_t i = 0; i < buffer_count; i++) {
        if (!buffers[i].data && buffers[i].length > 0) {
            return WTF_ERROR_INVALID_PARAMETER;
        }
    }

    mtx_lock(&stream->mutex);
    bool valid = stream->quic_stream != NULL && stream->session != NULL
        && atomic_load_explicit(&stream->session->lifecycle, memory_order_acquire)
            == WTF_LIFECYCLE_LIVE
        && stream->session->connection != NULL
        && atomic_load_explicit(&stream->session->connection->lifecycle, memory_order_acquire)
            == WTF_LIFECYCLE_LIVE
        && wtf_stream_state_allows_send(stream->state);
    mtx_unlock(&stream->mutex);

    if (!valid) {
        return WTF_ERROR_INVALID_STATE;
    }

    return WTF_SUCCESS;
}

static void wtf_stream_free_prepared_buffers(wtf_internal_send_context* send_ctx,
                                             uint32_t buffer_count, bool owns_buffer_data)
{
    if (!send_ctx || !send_ctx->buffers) {
        return;
    }

    if (owns_buffer_data) {
        for (uint32_t i = 0; i < buffer_count; i++) {
            free((void*)send_ctx->buffers[i].data);
        }
    }
    if (send_ctx->buffers != send_ctx->inline_buffers) {
        free(send_ctx->buffers);
    }
    send_ctx->buffers = NULL;
    send_ctx->count = 0;
}

static wtf_result_t wtf_stream_prepare_send_buffers(const wtf_buffer_t* buffers,
                                                    uint32_t buffer_count, bool copy_payload,
                                                    wtf_internal_send_context* send_ctx,
                                                    uint64_t* total_length)
{
    if (buffer_count <= WTF_INLINE_SEND_BUFFERS) {
        send_ctx->buffers = send_ctx->inline_buffers;
        memset(send_ctx->inline_buffers, 0, sizeof(send_ctx->inline_buffers));
    } else {
        send_ctx->buffers = calloc(buffer_count, sizeof(wtf_buffer_t));
        if (!send_ctx->buffers) {
            return WTF_ERROR_OUT_OF_MEMORY;
        }
    }

    uint64_t total = 0;
    for (uint32_t i = 0; i < buffer_count; i++) {
        if (total > UINT64_MAX - buffers[i].length) {
            wtf_stream_free_prepared_buffers(send_ctx, buffer_count, copy_payload);
            return WTF_ERROR_INVALID_PARAMETER;
        }
        total += buffers[i].length;

        send_ctx->buffers[i].length = buffers[i].length;
        if (buffers[i].length == 0) {
            send_ctx->buffers[i].data = copy_payload ? NULL : buffers[i].data;
            continue;
        }

        if (!copy_payload) {
            send_ctx->buffers[i].data = buffers[i].data;
            continue;
        }

        uint8_t* data_copy = malloc(buffers[i].length);
        if (!data_copy) {
            wtf_stream_free_prepared_buffers(send_ctx, buffer_count, true);
            return WTF_ERROR_OUT_OF_MEMORY;
        }

        memcpy(data_copy, buffers[i].data, buffers[i].length);
        send_ctx->buffers[i].data = data_copy;
    }

    *total_length = total;
    return WTF_SUCCESS;
}

static wtf_result_t wtf_stream_send_internal(wtf_stream* stream, const wtf_buffer_t* buffers,
                                             uint32_t buffer_count, bool fin,
                                             void* operation_context, bool copy_payload)
{
    wtf_result_t validation_result = wtf_stream_validate_send_params(stream, buffers, buffer_count);
    if (validation_result != WTF_SUCCESS) {
        return validation_result;
    }

    wtf_internal_send_context* send_ctx = calloc(1, sizeof(wtf_internal_send_context));
    if (!send_ctx) {
        return WTF_ERROR_OUT_OF_MEMORY;
    }

    uint64_t total_length = 0;
    wtf_result_t prepare_result = wtf_stream_prepare_send_buffers(
        buffers, buffer_count, copy_payload, send_ctx, &total_length);
    if (prepare_result != WTF_SUCCESS) {
        free(send_ctx);
        return prepare_result;
    }

    send_ctx->count = buffer_count;
    send_ctx->session = stream->session;
    send_ctx->origin = WTF_SEND_ORIGIN_APP;
    send_ctx->flags = copy_payload ? WTF_SEND_FLAG_OWNS_DATA : WTF_SEND_FLAG_NONE;
    send_ctx->app_buffer_offset = 0;
    send_ctx->operation_context = operation_context;

    QUIC_SEND_FLAGS flags = QUIC_SEND_FLAG_NONE;
    if (fin) {
        flags |= QUIC_SEND_FLAG_FIN;
    }

    if (!wtf_session_reserve_outgoing_data(stream->session, total_length)) {
        wtf_stream_free_prepared_buffers(send_ctx, buffer_count, copy_payload);
        free(send_ctx);
        return WTF_ERROR_FLOW_CONTROL;
    }
    send_ctx->flow_control_length = total_length;

    HQUIC handle = NULL;
    const QUIC_API_TABLE* api = NULL;
    wtf_internal_stream_state_t prev_state = WTF_INTERNAL_STREAM_STATE_IDLE;
    wtf_internal_stream_state_t next_state = WTF_INTERNAL_STREAM_STATE_IDLE;
    bool pinned = false;

    mtx_lock(&stream->mutex);
    if (wtf_stream_state_allows_send(stream->state)) {
        pinned = wtf_stream_pin_handle_locked(stream, &handle, &api, true);
        if (pinned && fin) {
            prev_state = stream->state;
            next_state = prev_state == WTF_INTERNAL_STREAM_STATE_HALF_CLOSED_REMOTE
                ? WTF_INTERNAL_STREAM_STATE_CLOSED
                : WTF_INTERNAL_STREAM_STATE_HALF_CLOSED_LOCAL;
            stream->state = next_state;
        }
    }
    mtx_unlock(&stream->mutex);

    if (!pinned) {
        wtf_stream_free_prepared_buffers(send_ctx, buffer_count, copy_payload);
        free(send_ctx);
        wtf_session_release_outgoing_data(stream->session, total_length);
        return WTF_ERROR_INVALID_STATE;
    }

    QUIC_STATUS status = api->StreamSend(
        handle, (QUIC_BUFFER*)send_ctx->buffers, buffer_count, flags, send_ctx);

    if (QUIC_SUCCEEDED(status)) {
        wtf_stream_unpin_handle(stream);
        return WTF_SUCCESS;
    }

    if (fin) {
        mtx_lock(&stream->mutex);
        if (stream->state == next_state) {
            stream->state = (prev_state == WTF_INTERNAL_STREAM_STATE_IDLE
                             && stream->stream_id != UINT64_MAX)
                ? WTF_INTERNAL_STREAM_STATE_OPEN
                : prev_state;
        }
        mtx_unlock(&stream->mutex);
    }

    wtf_stream_unpin_handle(stream);
    wtf_stream_free_prepared_buffers(send_ctx, buffer_count, copy_payload);
    free(send_ctx);
    wtf_session_release_outgoing_data(stream->session, total_length);
    return wtf_quic_status_to_result(status);
}

wtf_result_t wtf_stream_send(wtf_stream* stream, const wtf_buffer_t* buffers, uint32_t buffer_count,
                             bool fin, void* operation_context)
{
    return wtf_stream_send_internal(stream, buffers, buffer_count, fin, operation_context, false);
}

wtf_result_t wtf_stream_send_copy(wtf_stream_t* stream, const void* data, size_t length, bool fin)
{
    if (!stream || (!data && length > 0)) {
        return WTF_ERROR_INVALID_PARAMETER;
    }

    if (length > UINT32_MAX) {
        return WTF_ERROR_INVALID_PARAMETER;
    }

    if (length == 0) {
        if (fin) {
            return wtf_stream_close(stream);
        }
        return WTF_ERROR_INVALID_PARAMETER;
    }

    wtf_buffer_t buffer = {.length = (uint32_t)length, .data = (const uint8_t*)data};
    return wtf_stream_send_internal((wtf_stream*)stream, &buffer, 1, fin, NULL, true);
}

wtf_result_t wtf_stream_abort(wtf_stream_t* stream, uint32_t error_code)
{
    if (!stream) {
        return WTF_ERROR_INVALID_PARAMETER;
    }

    wtf_stream* strm = (wtf_stream*)stream;
    HQUIC handle = NULL;
    const QUIC_API_TABLE* api = NULL;
    wtf_stream_callback_t callback = NULL;
    void* user_context = NULL;
    uint64_t stream_id = UINT64_MAX;
    bool pinned = false;

    mtx_lock(&strm->mutex);
    if (strm->state == WTF_INTERNAL_STREAM_STATE_DESTROYED || !strm->session
        || atomic_load_explicit(&strm->session->lifecycle, memory_order_acquire)
            != WTF_LIFECYCLE_LIVE
        || !strm->session->connection
        || atomic_load_explicit(&strm->session->connection->lifecycle, memory_order_acquire)
            != WTF_LIFECYCLE_LIVE) {
        mtx_unlock(&strm->mutex);
        return WTF_ERROR_INVALID_STATE;
    }

    if (error_code > UINT8_MAX && wtf_connection_uses_original_draft02(strm->session->connection)) {
        mtx_unlock(&strm->mutex);
        return WTF_ERROR_INVALID_PARAMETER;
    }

    strm->state = WTF_INTERNAL_STREAM_STATE_RESET;
    stream_id = strm->stream_id;
    callback = strm->callback;
    user_context = strm->user_context;
    pinned = wtf_stream_pin_handle_locked(strm, &handle, &api, true);
    mtx_unlock(&strm->mutex);

    WTF_LOG_DEBUG(strm->session->connection->context, "stream",
                  "Aborting stream %llu with error %u", (unsigned long long)stream_id,
                  error_code);

    if (pinned) {
        api->StreamShutdown(
            handle,
            QUIC_STREAM_SHUTDOWN_FLAG_ABORT_SEND | QUIC_STREAM_SHUTDOWN_FLAG_ABORT_RECEIVE,
            wtf_map_webtransport_error_to_h3(error_code));
        wtf_stream_unpin_handle(strm);
    }

    if (callback) {
        wtf_stream_event_t event = {.type = WTF_STREAM_EVENT_ABORTED,
                                    .stream = stream,
                                    .user_context = user_context,
                                    .aborted = {.error_code = error_code}};
        callback(&event);
    }

    return WTF_SUCCESS;
}

wtf_result_t wtf_stream_close(wtf_stream_t* stream)
{
    if (!stream) {
        return WTF_ERROR_INVALID_PARAMETER;
    }

    wtf_stream* strm = (wtf_stream*)stream;
    HQUIC handle = NULL;
    const QUIC_API_TABLE* api = NULL;
    wtf_internal_stream_state_t prev_state = WTF_INTERNAL_STREAM_STATE_IDLE;
    wtf_internal_stream_state_t next_state = WTF_INTERNAL_STREAM_STATE_HALF_CLOSED_LOCAL;
    bool pinned = false;

    mtx_lock(&strm->mutex);
    if (wtf_stream_state_allows_send(strm->state)) {
        pinned = wtf_stream_pin_handle_locked(strm, &handle, &api, true);
        if (pinned) {
            prev_state = strm->state;
            next_state = prev_state == WTF_INTERNAL_STREAM_STATE_HALF_CLOSED_REMOTE
                ? WTF_INTERNAL_STREAM_STATE_CLOSED
                : WTF_INTERNAL_STREAM_STATE_HALF_CLOSED_LOCAL;
            strm->state = next_state;
        }
    }
    mtx_unlock(&strm->mutex);

    if (!pinned) {
        return WTF_ERROR_INVALID_STATE;
    }

    QUIC_STATUS status = api->StreamSend(handle, NULL, 0, QUIC_SEND_FLAG_FIN, NULL);

    if (QUIC_FAILED(status)) {
        mtx_lock(&strm->mutex);
        if (strm->state == next_state) {
            strm->state = (prev_state == WTF_INTERNAL_STREAM_STATE_IDLE
                           && strm->stream_id != UINT64_MAX)
                ? WTF_INTERNAL_STREAM_STATE_OPEN
                : prev_state;
        }
        mtx_unlock(&strm->mutex);
        wtf_stream_unpin_handle(strm);
        return wtf_quic_status_to_result(status);
    }

    wtf_stream_unpin_handle(strm);
    return WTF_SUCCESS;
}

wtf_result_t wtf_stream_get_id(wtf_stream_t* stream, uint64_t* stream_id)
{
    if (!stream || !stream_id) {
        return WTF_ERROR_INVALID_PARAMETER;
    }

    wtf_stream* strm = (wtf_stream*)stream;
    mtx_lock(&strm->mutex);
    if (strm->state == WTF_INTERNAL_STREAM_STATE_DESTROYED) {
        mtx_unlock(&strm->mutex);
        return WTF_ERROR_INVALID_STATE;
    }

    *stream_id = strm->stream_id;
    mtx_unlock(&strm->mutex);
    return WTF_SUCCESS;
}

wtf_stream_type_t wtf_stream_get_type(wtf_stream_t* stream)
{
    if (!stream)
        return WTF_STREAM_BIDIRECTIONAL;

    wtf_stream* strm = (wtf_stream*)stream;
    mtx_lock(&strm->mutex);
    if (strm->state == WTF_INTERNAL_STREAM_STATE_DESTROYED) {
        mtx_unlock(&strm->mutex);
        return WTF_STREAM_BIDIRECTIONAL;
    }
    wtf_stream_type_t type = strm->type;
    mtx_unlock(&strm->mutex);
    return type;
}

wtf_stream_state_t wtf_stream_get_state(wtf_stream_t* stream)
{
    if (!stream)
        return WTF_STREAM_CLOSED;

    wtf_stream* strm = (wtf_stream*)stream;
    mtx_lock(&strm->mutex);
    wtf_internal_stream_state_t internal_state = strm->state;
    mtx_unlock(&strm->mutex);

    switch (internal_state) {
        case WTF_INTERNAL_STREAM_STATE_IDLE:
        case WTF_INTERNAL_STREAM_STATE_OPEN:
        case WTF_INTERNAL_STREAM_STATE_HALF_CLOSED_REMOTE:
            return WTF_STREAM_OPEN;
        case WTF_INTERNAL_STREAM_STATE_HALF_CLOSED_LOCAL:
            return WTF_STREAM_CLOSING;
        case WTF_INTERNAL_STREAM_STATE_CLOSED:
        case WTF_INTERNAL_STREAM_STATE_RESET:
        case WTF_INTERNAL_STREAM_STATE_DESTROYED:
        default:
            return WTF_STREAM_CLOSED;
    }
}
