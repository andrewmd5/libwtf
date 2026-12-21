#include "session.h"

#include "client.h"
#include "conn.h"
#include "http3.h"
#include "log.h"
#include "stream.h"
#include "utils.h"
#include "varint.h"

#define WTF_MAX_FLOW_CONTROL_VALUE (1ULL << 60)

static bool wtf_session_is_live(const wtf_session* session)
{
    return session
        && atomic_load_explicit(&session->lifecycle, memory_order_acquire) == WTF_LIFECYCLE_LIVE;
}

static bool wtf_connection_is_live(const wtf_connection* conn)
{
    return conn
        && atomic_load_explicit(&conn->lifecycle, memory_order_acquire) == WTF_LIFECYCLE_LIVE;
}

static void wtf_session_abort_and_retire(wtf_session* session, uint32_t error_code,
                                         const char* reason, uint64_t stream_abort_code,
                                         const wtf_connect_response* response);

bool wtf_session_unlink_pending_stream_locked(wtf_session* session, wtf_stream* stream,
                                              bool release_fc_credit)
{
    if (!session || !stream
        || (stream->registration != WTF_STREAM_REG_PENDING
            && stream->registration != WTF_STREAM_REG_PENDING_FLOW_CONTROL)) {
        return false;
    }

    if (stream->pending_prev) {
        stream->pending_prev->pending_next = stream->pending_next;
    } else {
        session->pending_streams_head = stream->pending_next;
    }
    if (stream->pending_next) {
        stream->pending_next->pending_prev = stream->pending_prev;
    } else {
        session->pending_streams_tail = stream->pending_prev;
    }
    stream->pending_prev = NULL;
    stream->pending_next = NULL;

    if (session->pending_stream_count > 0) {
        session->pending_stream_count--;
    }
    if (release_fc_credit && stream->registration == WTF_STREAM_REG_PENDING_FLOW_CONTROL) {
        uint64_t* count = stream->type == WTF_STREAM_BIDIRECTIONAL
            ? &session->outgoing_streams_bidi
            : &session->outgoing_streams_uni;
        if (*count > 0) {
            (*count)--;
        }
    }
    stream->registration = WTF_STREAM_REG_NONE;
    return true;
}

bool wtf_session_process_datagram(wtf_session* session, const uint8_t* data, size_t length)
{
    if (!session || (!data && length > 0))
        return false;

    mtx_lock(&session->streams_mutex);
    if (!wtf_session_is_live(session) || session->state == WTF_SESSION_CLOSED) {
        mtx_unlock(&session->streams_mutex);
        return false;
    }
    wtf_session_callback_t callback = session->callback;
    void* user_context = session->user_context;
    mtx_unlock(&session->streams_mutex);

    if (wtf_connection_uses_original_draft02(session->connection)
        && atomic_load_explicit(&session->draft02_datagrams, memory_order_acquire)
            != WTF_DRAFT02_DATAGRAMS_REGISTERED) {
        return true; // QUIC DATAGRAM can arrive before its registration capsule.
    }

    if (length > UINT32_MAX) {
        return false;
    }

    if (callback) {
        wtf_session_event_t event = {
            .type = WTF_SESSION_EVENT_DATAGRAM_RECEIVED,
            .session = (wtf_session_t*)session,
            .user_context = user_context,
            .datagram_received = {.length = (uint32_t)length, .data = (const uint8_t*)data}};
        callback(&event);
    }
    return true;
}

void wtf_session_retire(wtf_session* session)
{
    if (!session || !session->connection) {
        return;
    }

    wtf_connection* conn = session->connection;
    bool release_owner = false;
    mtx_lock(&conn->sessions_mutex);
    if (session->membership != WTF_SESSION_MEMBERSHIP_RETIRED) {
        session_map_erase(&conn->sessions, session->id);
        if (conn->role == WTF_ENDPOINT_CLIENT && conn->client) {
            wtf_client_note_session_closed(conn->client, session);
        } else {
            session->membership = WTF_SESSION_MEMBERSHIP_RETIRED;
        }
        release_owner = true;
    }
    mtx_unlock(&conn->sessions_mutex);
    if (release_owner) {
        wtf_session_release(session);
    }
}

static void wtf_session_abort_streams(wtf_session* session, uint64_t error_code)
{
    if (!session) {
        return;
    }

    wtf_stream* inline_streams[64];
    wtf_stream** streams = inline_streams;
    size_t stream_count = 0;

    mtx_lock(&session->streams_mutex);
    size_t total_count = stream_map_size(&session->streams) + session->pending_stream_count;
    if (total_count > ARRAYSIZE(inline_streams)) {
        streams = malloc(sizeof(wtf_stream*) * total_count);
    }

    if (streams) {
        for (stream_map_itr itr = stream_map_first(&session->streams);
             !stream_map_is_end(itr) && stream_count < total_count;
             itr = stream_map_next(itr)) {
            wtf_stream* stream = itr.data->val;
            wtf_stream_add_ref(stream);
            streams[stream_count++] = stream;
        }
        while (session->pending_streams_head && stream_count < total_count) {
            wtf_stream* stream = session->pending_streams_head;
            wtf_session_unlink_pending_stream_locked(session, stream, false);
            streams[stream_count++] = stream; // Transfers pending-list ref.
        }
    }
    mtx_unlock(&session->streams_mutex);

    if (streams) {
        for (size_t i = 0; i < stream_count; i++) {
            wtf_stream_abort_internal(streams[i], error_code);
            wtf_stream_release(streams[i]);
        }
        if (streams != inline_streams) {
            free(streams);
        }
        return;
    }

    // Allocation fallback: drain pending streams without holding streams_mutex across aborts.
    for (;;) {
        mtx_lock(&session->streams_mutex);
        wtf_stream* pending = session->pending_streams_head;
        if (pending) {
            wtf_session_unlink_pending_stream_locked(session, pending, false);
        }
        mtx_unlock(&session->streams_mutex);
        if (!pending) {
            break;
        }
        wtf_stream_abort_internal(pending, error_code);
        wtf_stream_release(pending);
    }

    mtx_lock(&session->streams_mutex);
    for (stream_map_itr itr = stream_map_first(&session->streams); !stream_map_is_end(itr);
         itr = stream_map_next(itr)) {
        wtf_stream_abort_internal(itr.data->val, error_code);
    }
    mtx_unlock(&session->streams_mutex);
}

static void wtf_session_abort_and_retire(wtf_session* session, uint32_t error_code,
                                         const char* reason, uint64_t stream_abort_code,
                                         const wtf_connect_response* response)
{
    /* Keep the callback's borrowed handle alive after releasing the map owner. */
    wtf_session_add_ref(session);

    mtx_lock(&session->streams_mutex);
    wtf_session_callback_t callback = session->callback;
    void* user_context = session->user_context;
    mtx_unlock(&session->streams_mutex);

    wtf_session_abort_streams(session, stream_abort_code);
    wtf_session_retire(session);

    if (callback) {
        wtf_session_event_t event = {
            .type = WTF_SESSION_EVENT_DISCONNECTED,
            .session = (wtf_session_t*)session,
            .user_context = user_context,
            .disconnected = {
                .error_code = error_code,
                .reason = reason,
                .status_code = response ? response->status_code : 0,
                .headers = response ? response->headers : NULL,
                .header_count = response ? response->header_count : 0,
            },
        };
        callback(&event);
    }

    wtf_session_release(session);
}

static void wtf_session_terminate(wtf_session* session, uint32_t error_code, const char* reason,
                                  bool take_reason_ownership, uint64_t stream_abort_code,
                                  const wtf_connect_response* response)
{
    if (!session) {
        if (take_reason_ownership) {
            free((char*)reason);
        }
        return;
    }

    mtx_lock(&session->streams_mutex);
    if (!wtf_session_is_live(session) || session->state == WTF_SESSION_CLOSED) {
        mtx_unlock(&session->streams_mutex);
        if (take_reason_ownership) {
            free((char*)reason);
        }
        return;
    }
    session->state = WTF_SESSION_CLOSED;
    session->close_error_code = error_code;
    if (take_reason_ownership) {
        free(session->close_reason);
        session->close_reason = (char*)reason;
    }
    mtx_unlock(&session->streams_mutex);

    wtf_session_abort_and_retire(session, error_code, reason, stream_abort_code, response);
}

void wtf_session_shutdown(wtf_session* session, uint32_t error_code, const char* reason)
{
    wtf_session_terminate(session, error_code, reason, false, WTF_WEBTRANSPORT_SESSION_GONE, NULL);
}

void wtf_session_shutdown_with_response(wtf_session* session, uint32_t error_code,
                                        const char* reason, const wtf_connect_response* response)
{
    wtf_session_terminate(session, error_code, reason, false, WTF_WEBTRANSPORT_SESSION_GONE,
                          response);
}

static bool wtf_session_uses_flow_control(const wtf_session* session)
{
    return session && wtf_connection_uses_webtransport_flow_control(session->connection);
}

static bool wtf_session_decode_flow_control_value(wtf_session* session,
                                                  const wtf_capsule* capsule, uint64_t* value)
{
    if (!session || !capsule || !value || !capsule->data || capsule->length == 0) {
        return false;
    }

    size_t offset = 0;
    if (!wtf_varint_decode((size_t)capsule->length, capsule->data, &offset, value)
        || offset != capsule->length || *value > WTF_MAX_FLOW_CONTROL_VALUE) {
        WTF_LOG_ERROR(session->connection->context, "flow",
                      "Invalid flow-control capsule value for session %llu",
                      (unsigned long long)session->id);
        return false;
    }

    return true;
}

static wtf_result_t wtf_session_send_flow_control_capsule(wtf_session* session, uint64_t type,
                                                          uint64_t value)
{
    uint8_t payload[8];
    uint8_t* end = wtf_varint_encode(value, payload);
    if (!end) {
        return WTF_ERROR_INTERNAL;
    }
    return wtf_session_send_capsule(session, type, payload, (size_t)(end - payload));
}

void wtf_session_fail_flow_control(wtf_session* session)
{
    if (!wtf_session_is_live(session)) {
        return;
    }

    WTF_LOG_ERROR(session->connection->context, "flow",
                  "Closing session %llu due to WebTransport flow-control violation",
                  (unsigned long long)session->id);

    wtf_session_terminate(session, 0, "flow control error", false,
                          WTF_WEBTRANSPORT_FLOW_CONTROL_ERROR, NULL);
}

bool wtf_session_accept_incoming_data(wtf_session* session, uint64_t length)
{
    if (!session) {
        return false;
    }

    if (!wtf_session_uses_flow_control(session) || length == 0) {
        return true;
    }

    bool accepted = false;
    bool should_send_update = false;
    uint64_t update_limit = 0;
    uint64_t blocked_limit = 0;
    uint64_t window = session->connection ? session->connection->local_settings.wt_initial_max_data
                                          : 0;
    mtx_lock(&session->streams_mutex);
    if (length <= session->local_max_data
        && session->received_data <= session->local_max_data - length) {
        session->received_data += length;
        accepted = true;
        if (window > 0 && session->local_max_data >= session->received_data) {
            uint64_t remaining = session->local_max_data - session->received_data;
            uint64_t threshold = window / 2;
            if (threshold == 0) {
                threshold = 1;
            }

            if (remaining <= threshold) {
                if (session->received_data > WTF_MAX_FLOW_CONTROL_VALUE - window) {
                    update_limit = WTF_MAX_FLOW_CONTROL_VALUE;
                } else {
                    update_limit = session->received_data + window;
                }

                if (update_limit > session->local_max_data) {
                    session->local_max_data = update_limit;
                    should_send_update = true;
                }
            }
        }
    } else {
        blocked_limit = session->local_max_data;
    }
    mtx_unlock(&session->streams_mutex);

    if (!accepted) {
        wtf_session_send_flow_control_capsule(session, WTF_CAPSULE_WT_DATA_BLOCKED, blocked_limit);
    } else if (should_send_update) {
        wtf_session_send_flow_control_capsule(session, WTF_CAPSULE_WT_MAX_DATA, update_limit);
    }

    return accepted;
}

typedef enum {
    WTF_RESERVE_OK,
    WTF_RESERVE_INVALID_STATE,
    WTF_RESERVE_LOCAL_LIMIT,
    WTF_RESERVE_PEER_LIMIT
} wtf_stream_reserve_result_t;

static wtf_stream_reserve_result_t wtf_session_reserve_outgoing_stream(
    wtf_session* session, wtf_stream_type_t type, wtf_stream_registration_t* registration)
{
    if (!session || !registration) {
        return WTF_RESERVE_INVALID_STATE;
    }
    *registration = WTF_STREAM_REG_NONE;

    wtf_stream_reserve_result_t result = WTF_RESERVE_LOCAL_LIMIT;
    uint64_t blocked_limit = 0;

    mtx_lock(&session->streams_mutex);
    if (!wtf_session_is_live(session) || session->state != WTF_SESSION_CONNECTED
        || !wtf_connection_is_live(session->connection)) {
        mtx_unlock(&session->streams_mutex);
        return WTF_RESERVE_INVALID_STATE;
    }

    size_t active_streams = stream_map_size(&session->streams) + session->pending_stream_count;
    if (active_streams >= session->max_streams) {
        result = WTF_RESERVE_LOCAL_LIMIT;
    } else if (wtf_session_uses_flow_control(session)) {
        uint64_t* count = type == WTF_STREAM_BIDIRECTIONAL ? &session->outgoing_streams_bidi
                                                           : &session->outgoing_streams_uni;
        uint64_t limit = type == WTF_STREAM_BIDIRECTIONAL ? session->remote_max_streams_bidi
                                                          : session->remote_max_streams_uni;
        if (*count < limit) {
            (*count)++;
            session->pending_stream_count++;
            *registration = WTF_STREAM_REG_PENDING_FLOW_CONTROL;
            result = WTF_RESERVE_OK;
        } else {
            blocked_limit = limit;
            result = WTF_RESERVE_PEER_LIMIT;
        }
    } else {
        session->pending_stream_count++;
        *registration = WTF_STREAM_REG_PENDING;
        result = WTF_RESERVE_OK;
    }
    mtx_unlock(&session->streams_mutex);

    if (result == WTF_RESERVE_PEER_LIMIT) {
        wtf_session_send_flow_control_capsule(
            session,
            type == WTF_STREAM_BIDIRECTIONAL ? WTF_CAPSULE_WT_STREAMS_BLOCKED_BIDI
                                             : WTF_CAPSULE_WT_STREAMS_BLOCKED_UNI,
            blocked_limit);
    }

    return result;
}

static void wtf_session_release_uncommitted_stream_locked(wtf_session* session,
                                                          wtf_stream_type_t type,
                                                          wtf_stream_registration_t registration)
{
    if (!session
        || (registration != WTF_STREAM_REG_PENDING
            && registration != WTF_STREAM_REG_PENDING_FLOW_CONTROL)) {
        return;
    }

    if (session->pending_stream_count > 0) {
        session->pending_stream_count--;
    }
    if (registration == WTF_STREAM_REG_PENDING_FLOW_CONTROL) {
        uint64_t* count = type == WTF_STREAM_BIDIRECTIONAL ? &session->outgoing_streams_bidi
                                                           : &session->outgoing_streams_uni;
        if (*count > 0) {
            (*count)--;
        }
    }
}

static void wtf_session_release_uncommitted_stream(wtf_session* session, wtf_stream_type_t type,
                                                   wtf_stream_registration_t registration)
{
    if (!session) {
        return;
    }
    mtx_lock(&session->streams_mutex);
    wtf_session_release_uncommitted_stream_locked(session, type, registration);
    mtx_unlock(&session->streams_mutex);
}

void wtf_session_replenish_local_stream_credit(wtf_session* session, wtf_stream_type_t type)
{
    if (!session || !wtf_session_uses_flow_control(session)) {
        return;
    }

    uint64_t new_limit = 0;
    uint64_t capsule_type = type == WTF_STREAM_BIDIRECTIONAL ? WTF_CAPSULE_WT_MAX_STREAMS_BIDI
                                                             : WTF_CAPSULE_WT_MAX_STREAMS_UNI;
    bool should_send_update = false;

    mtx_lock(&session->streams_mutex);
    size_t active_streams = stream_map_size(&session->streams) + session->pending_stream_count;
    if (active_streams < session->max_streams) {
        uint64_t available = session->max_streams - active_streams;
        uint64_t incoming_count = type == WTF_STREAM_BIDIRECTIONAL
            ? session->incoming_streams_bidi
            : session->incoming_streams_uni;
        uint64_t* limit = type == WTF_STREAM_BIDIRECTIONAL ? &session->local_max_streams_bidi
                                                           : &session->local_max_streams_uni;

        if (incoming_count > WTF_MAX_FLOW_CONTROL_VALUE - available) {
            new_limit = WTF_MAX_FLOW_CONTROL_VALUE;
        } else {
            new_limit = incoming_count + available;
        }

        if (new_limit > *limit) {
            *limit = new_limit;
            should_send_update = true;
        }
    }
    mtx_unlock(&session->streams_mutex);

    if (should_send_update) {
        wtf_session_send_flow_control_capsule(session, capsule_type, new_limit);
    }
}

bool wtf_session_reserve_outgoing_data(wtf_session* session, uint64_t length)
{
    if (!session) {
        return false;
    }

    if (!wtf_session_uses_flow_control(session) || length == 0) {
        return true;
    }

    bool reserved = false;
    uint64_t blocked_limit = 0;
    mtx_lock(&session->streams_mutex);
    if (length <= session->remote_max_data && session->sent_data <= session->remote_max_data - length) {
        session->sent_data += length;
        reserved = true;
    } else {
        blocked_limit = session->remote_max_data;
    }
    mtx_unlock(&session->streams_mutex);

    if (!reserved) {
        wtf_session_send_flow_control_capsule(session, WTF_CAPSULE_WT_DATA_BLOCKED, blocked_limit);
    }

    return reserved;
}

void wtf_session_release_outgoing_data(wtf_session* session, uint64_t length)
{
    if (!session || !wtf_session_uses_flow_control(session) || length == 0) {
        return;
    }

    mtx_lock(&session->streams_mutex);
    if (session->sent_data >= length) {
        session->sent_data -= length;
    } else {
        session->sent_data = 0;
    }
    mtx_unlock(&session->streams_mutex);
}

void wtf_session_add_ref(wtf_session* session)
{
    if (!session) {
        return;
    }
    atomic_fetch_add_explicit(&session->ref_count, 1, memory_order_relaxed);
}

static void wtf_session_dispose(wtf_session* session)
{
    if (!session) {
        return;
    }

    if (atomic_exchange_explicit(&session->lifecycle, WTF_LIFECYCLE_DISPOSED, memory_order_acq_rel)
        != WTF_LIFECYCLE_LIVE) {
        return;
    }

    for (;;) {
        wtf_stream* stream = NULL;
        mtx_lock(&session->streams_mutex);
        if (session->pending_streams_head) {
            stream = session->pending_streams_head;
            wtf_session_unlink_pending_stream_locked(session, stream, false);
        } else {
            stream_map_itr itr = stream_map_first(&session->streams);
            if (!stream_map_is_end(itr)) {
                stream = itr.data->val;
                stream->registration = WTF_STREAM_REG_NONE;
                stream_map_erase(&session->streams, itr.data->key);
            }
        }
        if (!stream) {
            stream_map_cleanup(&session->streams);
            mtx_unlock(&session->streams_mutex);
            break;
        }
        mtx_unlock(&session->streams_mutex);
        wtf_stream_destroy(stream);
    }
}

void wtf_session_release(wtf_session* session)
{
    if (!session) {
        return;
    }

    if (atomic_fetch_sub_explicit(&session->ref_count, 1, memory_order_acq_rel) != 1) {
        return;
    }

    wtf_session_dispose(session);

    if (session->close_reason) {
        free(session->close_reason);
    }

    wtf_connection* conn = session->connection;
    session->connection = NULL;
    stat_map_cleanup(&session->app_stats);
    mtx_destroy(&session->streams_mutex);
    free(session);
    wtf_connection_release(conn);
}

void wtf_session_destroy(wtf_session* session)
{
    if (!session) {
        return;
    }

    wtf_session_dispose(session);
    wtf_session_release(session);
}

void wtf_session_ref(wtf_session_t* session)
{
    wtf_session_add_ref((wtf_session*)session);
}

void wtf_session_unref(wtf_session_t* session)
{
    wtf_session_release((wtf_session*)session);
}

wtf_result_t wtf_session_send_capsule(wtf_session* session, uint64_t type, const uint8_t* data,
                                      size_t length)
{
    if (!wtf_session_is_live(session) || !wtf_connection_is_live(session->connection)) {
        return WTF_ERROR_INVALID_PARAMETER;
    }

    mtx_lock(&session->streams_mutex);
    wtf_http3_stream* connect_stream = session->connect_stream;
    if (connect_stream) {
        wtf_http3_stream_add_ref(connect_stream);
    }
    mtx_unlock(&session->streams_mutex);

    if (!connect_stream) {
        return WTF_ERROR_INVALID_PARAMETER;
    }

    HQUIC handle = NULL;
    const QUIC_API_TABLE* api = NULL;
    if (!wtf_http3_stream_pin_handle(connect_stream, &handle, &api)) {
        wtf_http3_stream_release(connect_stream);
        return WTF_ERROR_INVALID_PARAMETER;
    }

    size_t type_size = wtf_varint_size(type);
    size_t length_size = wtf_varint_size(length);
    size_t capsule_size = type_size + length_size + length;
    size_t total_size = wtf_varint_size(WTF_FRAME_DATA) + wtf_varint_size(capsule_size)
        + capsule_size;

    wtf_internal_send_context* send_ctx = NULL;
    uint8_t* capsule_data = NULL;
    wtf_result_t context_result = wtf_internal_send_context_create(total_size, &send_ctx,
                                                                   &capsule_data);
    if (context_result != WTF_SUCCESS) {
        wtf_http3_stream_unpin_handle(connect_stream);
        wtf_http3_stream_release(connect_stream);
        return context_result;
    }

    uint8_t* current_pos = capsule_data;
    uint8_t* buffer_end = capsule_data + total_size;

    current_pos = wtf_varint_encode(WTF_FRAME_DATA, current_pos);
    current_pos = wtf_varint_encode(capsule_size, current_pos);
    current_pos = wtf_varint_encode(type, current_pos);
    if (current_pos > buffer_end) {
        wtf_internal_send_context_destroy(send_ctx);
        wtf_http3_stream_unpin_handle(connect_stream);
        wtf_http3_stream_release(connect_stream);
        return WTF_ERROR_INTERNAL;
    }

    current_pos = wtf_varint_encode(length, current_pos);
    if (current_pos > buffer_end) {
        wtf_internal_send_context_destroy(send_ctx);
        wtf_http3_stream_unpin_handle(connect_stream);
        wtf_http3_stream_release(connect_stream);
        return WTF_ERROR_INTERNAL;
    }

    if (data && length > 0) {
        memcpy(current_pos, data, length);
    }

    QUIC_STATUS status = api->StreamSend(
        handle, (QUIC_BUFFER*)send_ctx->buffers, 1, QUIC_SEND_FLAG_NONE, send_ctx);

    wtf_http3_stream_unpin_handle(connect_stream);
    wtf_http3_stream_release(connect_stream);

    if (QUIC_FAILED(status)) {
        wtf_internal_send_context_destroy(send_ctx);
        return wtf_quic_status_to_result(status);
    }

    return WTF_SUCCESS;
}

bool wtf_session_process_capsule(wtf_session* session, const wtf_capsule* capsule)
{
    if (!session || !capsule)
        return false;

    if (!wtf_session_is_live(session)) {
        return false;
    }

    WTF_LOG_TRACE(session->connection->context, "capsule",
                  "Processing capsule type %llu, length %llu for session %llu",
                  (unsigned long long)capsule->type, (unsigned long long)capsule->length,
                  (unsigned long long)session->id);

    switch (capsule->type) {
        case WTF_DRAFT02_DATAGRAM_CAPSULE:
            if (wtf_connection_uses_original_draft02(session->connection)) {
                return wtf_session_process_datagram(session, capsule->data, (size_t)capsule->length);
            }
            return true;

        case WTF_CAPSULE_DATAGRAM: {
            return true;
        }

        case WTF_CAPSULE_WT_MAX_DATA: {
            if (!wtf_session_uses_flow_control(session)) {
                return true;
            }
            uint64_t max_data = 0;
            if (!wtf_session_decode_flow_control_value(session, capsule, &max_data)) {
                wtf_session_fail_flow_control(session);
                return false;
            }

            bool valid = true;
            mtx_lock(&session->streams_mutex);
            if (max_data < session->remote_max_data) {
                valid = false;
            } else {
                session->remote_max_data = max_data;
            }
            mtx_unlock(&session->streams_mutex);

            if (!valid) {
                WTF_LOG_ERROR(session->connection->context, "flow",
                              "WT_MAX_DATA decreased for session %llu",
                              (unsigned long long)session->id);
                wtf_session_fail_flow_control(session);
                return false;
            }
            return true;
        }

        case WTF_CAPSULE_WT_MAX_STREAMS_BIDI:
        case WTF_CAPSULE_WT_MAX_STREAMS_UNI: {
            if (!wtf_session_uses_flow_control(session)) {
                return true;
            }
            uint64_t max_streams = 0;
            if (!wtf_session_decode_flow_control_value(session, capsule, &max_streams)) {
                wtf_session_fail_flow_control(session);
                return false;
            }

            bool is_bidi = capsule->type == WTF_CAPSULE_WT_MAX_STREAMS_BIDI;
            bool valid = true;
            mtx_lock(&session->streams_mutex);
            uint64_t* limit = is_bidi ? &session->remote_max_streams_bidi
                                      : &session->remote_max_streams_uni;
            if (max_streams < *limit) {
                valid = false;
            } else {
                *limit = max_streams;
            }
            mtx_unlock(&session->streams_mutex);

            if (!valid) {
                WTF_LOG_ERROR(session->connection->context, "flow",
                              "WT_MAX_STREAMS decreased for session %llu",
                              (unsigned long long)session->id);
                wtf_session_fail_flow_control(session);
                return false;
            }
            return true;
        }

        case WTF_CAPSULE_WT_DATA_BLOCKED:
        case WTF_CAPSULE_WT_STREAMS_BLOCKED_BIDI:
        case WTF_CAPSULE_WT_STREAMS_BLOCKED_UNI: {
            if (!wtf_session_uses_flow_control(session)) {
                return true;
            }
            uint64_t blocked_at = 0;
            if (!wtf_session_decode_flow_control_value(session, capsule, &blocked_at)) {
                wtf_session_fail_flow_control(session);
                return false;
            }
            WTF_LOG_DEBUG(session->connection->context, "flow",
                          "Peer blocked on capsule type %llu at limit %llu for session %llu",
                          (unsigned long long)capsule->type, (unsigned long long)blocked_at,
                          (unsigned long long)session->id);
            return true;
        }

        case WTF_CAPSULE_DRAIN_WEBTRANSPORT_SESSION: {
            WTF_LOG_INFO(session->connection->context, "session",
                         "Session %llu received DRAIN capsule", (unsigned long long)session->id);

            wtf_session_callback_t callback = NULL;
            void* user_context = NULL;
            wtf_session_state_t prev_state = WTF_SESSION_CLOSED;

            mtx_lock(&session->streams_mutex);
            prev_state = session->state;
            if (prev_state == WTF_SESSION_CONNECTED) {
                session->state = WTF_SESSION_DRAINING;
                callback = session->callback;
                user_context = session->user_context;
            }
            mtx_unlock(&session->streams_mutex);

            if (prev_state == WTF_SESSION_CONNECTED) {
                if (callback) {
                    wtf_session_event_t event = {.type = WTF_SESSION_EVENT_DRAINING,
                                                 .session = (wtf_session_t*)session,
                                                 .user_context = user_context};
                    callback(&event);
                }
            } else {
                WTF_LOG_TRACE(session->connection->context, "session",
                              "Ignoring DRAIN capsule - session %llu is in state %d",
                              (unsigned long long)session->id, prev_state);
            }

            return true;
        }

        case WTF_CAPSULE_CLOSE_WEBTRANSPORT_SESSION: {
            if (capsule->length < WTF_CLOSE_ERROR_CODE_LENGTH) {
                WTF_LOG_ERROR(session->connection->context, "capsule",
                              "CLOSE capsule too short: %llu bytes",
                              (unsigned long long)capsule->length);
                return false;
            }

            uint32_t error_code = 0;
            if (capsule->data && capsule->length >= 4) {
                error_code = (uint32_t)(((uint32_t)capsule->data[0] << 24)
                                        | ((uint32_t)capsule->data[1] << 16)
                                        | ((uint32_t)capsule->data[2] << 8)
                                        | (uint32_t)capsule->data[3]);
            }

            char* reason = NULL;
            size_t reason_len = (size_t)capsule->length - WTF_CLOSE_ERROR_CODE_LENGTH;
            if (reason_len > 0 && capsule->data) {
                if (reason_len > WTF_MAX_CLOSE_REASON_LENGTH) {
                    reason_len = WTF_MAX_CLOSE_REASON_LENGTH;
                }
                reason = wtf_strndup(
                    (const char*)(capsule->data + WTF_CLOSE_ERROR_CODE_LENGTH), reason_len);
                if (!reason) {
                    WTF_LOG_ERROR(session->connection->context, "session",
                                  "Failed to allocate CLOSE capsule reason");
                    return false;
                }
            }

            WTF_LOG_INFO(session->connection->context, "session",
                         "Session %llu received CLOSE capsule: error=%u, reason='%s'",
                         (unsigned long long)session->id, error_code, reason ? reason : "");

            wtf_session_terminate(session, error_code, reason, true, WTF_WEBTRANSPORT_SESSION_GONE,
                                  NULL);

            return true;
        }

        default:

            WTF_LOG_DEBUG(session->connection->context, "capsule",
                          "Ignoring unknown capsule type %llu", (unsigned long long)capsule->type);
            return true;
    }
}

wtf_session* wtf_session_create(wtf_connection* conn, wtf_http3_stream* connect_stream)
{
    if (!conn || !connect_stream)
        return NULL;

    wtf_session* session = malloc(sizeof(wtf_session));
    if (!session) {
        return NULL;
    }

    memset(session, 0, sizeof(*session));
    atomic_init(&session->ref_count, 1);
    atomic_init(&session->lifecycle, WTF_LIFECYCLE_LIVE);
    atomic_init(&session->draft02_datagrams, WTF_DRAFT02_DATAGRAMS_UNREGISTERED);
    session->connection = conn;
    session->connect_stream = connect_stream;
    session->state = WTF_SESSION_HANDSHAKING;
    session->membership = WTF_SESSION_MEMBERSHIP_ACTIVE;
    session->id = connect_stream->id;
    session->max_streams = conn->max_streams_per_session;
    if (session->max_streams == 0) {
        session->max_streams = WTF_DEFAULT_MAX_STREAMS_PER_SESSION;
    }
    session->local_max_streams_bidi = conn->local_settings.wt_initial_max_streams_bidi;
    session->local_max_streams_uni = conn->local_settings.wt_initial_max_streams_uni;
    session->local_max_data = conn->local_settings.wt_initial_max_data;

    stream_map_init(&session->streams);

    if (mtx_init(&session->streams_mutex, mtx_plain) != thrd_success) {
        stream_map_cleanup(&session->streams);
        free(session);
        return NULL;
    }
    stat_map_init(&session->app_stats);

    wtf_connection_add_ref(conn);
    return session;
}

wtf_result_t wtf_session_close(wtf_session_t* session, uint32_t error_code, const char* reason)
{
    if (!session) {
        return WTF_ERROR_INVALID_PARAMETER;
    }

    wtf_session* sess = (wtf_session*)session;
    if (!wtf_session_is_live(sess) || !wtf_connection_is_live(sess->connection)) {
        return WTF_ERROR_INVALID_STATE;
    }

    size_t reason_len = 0;
    char* close_reason = NULL;
    if (reason) {
        reason_len = strlen(reason);
        if (reason_len > WTF_MAX_CLOSE_REASON_LENGTH) {
            WTF_LOG_WARN(sess->connection->context, "session",
                         "Close reason truncated from %zu to %zu bytes", reason_len,
                         (size_t)WTF_MAX_CLOSE_REASON_LENGTH);
            reason_len = WTF_MAX_CLOSE_REASON_LENGTH;
        }

        close_reason = wtf_strndup(reason, reason_len);
        if (!close_reason) {
            return WTF_ERROR_OUT_OF_MEMORY;
        }
    }

    mtx_lock(&sess->streams_mutex);
    if (!wtf_session_is_live(sess) || !wtf_connection_is_live(sess->connection)
        || sess->state == WTF_SESSION_CLOSED) {
        mtx_unlock(&sess->streams_mutex);
        free(close_reason);
        return WTF_ERROR_INVALID_STATE;
    }
    sess->state = WTF_SESSION_CLOSED;
    sess->close_error_code = error_code;
    free(sess->close_reason);
    sess->close_reason = close_reason;
    uint64_t session_id = sess->id;
    mtx_unlock(&sess->streams_mutex);

    WTF_LOG_INFO(sess->connection->context, "session",
                 "Closing session %llu with error %u: %s", (unsigned long long)session_id,
                 error_code, close_reason ? close_reason : "");

    wtf_session_add_ref(sess);

    uint8_t close_data[WTF_CLOSE_ERROR_CODE_LENGTH + WTF_MAX_CLOSE_REASON_LENGTH];
    uint32_t close_len = WTF_CLOSE_ERROR_CODE_LENGTH;

    close_data[0] = (uint8_t)(error_code >> 24);
    close_data[1] = (uint8_t)(error_code >> 16);
    close_data[2] = (uint8_t)(error_code >> 8);
    close_data[3] = (uint8_t)(error_code);

    if (reason_len > 0) {
        memcpy(close_data + WTF_CLOSE_ERROR_CODE_LENGTH, close_reason, reason_len);
        close_len += (uint32_t)reason_len;
    }

    wtf_result_t result = wtf_session_send_capsule(sess, WTF_CAPSULE_CLOSE_WEBTRANSPORT_SESSION,
                                                   close_data, close_len);

    if (result == WTF_SUCCESS) {
        mtx_lock(&sess->streams_mutex);
        wtf_http3_stream* connect_stream = sess->connect_stream;
        if (connect_stream) {
            wtf_http3_stream_add_ref(connect_stream);
        }
        mtx_unlock(&sess->streams_mutex);

        if (connect_stream) {
            HQUIC handle = NULL;
            const QUIC_API_TABLE* api = NULL;
            if (wtf_http3_stream_pin_handle(connect_stream, &handle, &api)) {
                WTF_LOG_DEBUG(sess->connection->context, "session",
                              "Sending FIN on CONNECT stream after CLOSE_WEBTRANSPORT_SESSION");
                QUIC_STATUS status = api->StreamSend(handle, NULL, 0, QUIC_SEND_FLAG_FIN, NULL);
                if (QUIC_FAILED(status)) {
                    WTF_LOG_WARN(sess->connection->context, "session",
                                 "Failed to send FIN after CLOSE capsule: 0x%x", status);
                }
                wtf_http3_stream_unpin_handle(connect_stream);
            }
            wtf_http3_stream_release(connect_stream);
        }
    }

    wtf_session_abort_and_retire(sess, error_code, close_reason, WTF_WEBTRANSPORT_SESSION_GONE,
                                 NULL);
    wtf_session_release(sess);

    return result;
}

void wtf_session_cleanup_datagram_send_context(wtf_internal_send_context* send_ctx)
{
    wtf_session* session = NULL;
    if (send_ctx && (send_ctx->flags & WTF_SEND_FLAG_OWNS_SESSION_REF) != 0) {
        session = send_ctx->session;
        send_ctx->flags &= ~WTF_SEND_FLAG_OWNS_SESSION_REF;
        send_ctx->session = NULL;
    }

    wtf_internal_send_context_destroy(send_ctx);

    if (session) {
        wtf_session_release(session);
    }
}

static wtf_result_t wtf_session_send_datagram_internal(wtf_session* session,
                                                       const wtf_buffer_t* data,
                                                       uint32_t buffer_count,
                                                       void* operation_context,
                                                       bool copy_payload)
{
    wtf_result_t result = WTF_SUCCESS;
    wtf_internal_send_context* send_ctx = NULL;
    wtf_connection* conn = NULL;

    if (!session || !data || buffer_count == 0) {
        result = WTF_ERROR_INVALID_PARAMETER;
        goto cleanup;
    }

    if (buffer_count > WTF_MAX_SEND_BUFFERS) {
        result = WTF_ERROR_INVALID_PARAMETER;
        goto cleanup;
    }

    size_t total_data_size = 0;
    for (uint32_t i = 0; i < buffer_count; i++) {
        if (data[i].data == NULL && data[i].length > 0) {
            result = WTF_ERROR_INVALID_PARAMETER;
            goto cleanup;
        }
        if (total_data_size > SIZE_MAX - data[i].length) {
            result = WTF_ERROR_INVALID_PARAMETER;
            goto cleanup;
        }
        total_data_size += data[i].length;
    }

    uint64_t session_id = 0;
    mtx_lock(&session->streams_mutex);
    if (!wtf_session_is_live(session) || !wtf_connection_is_live(session->connection)
        || session->state != WTF_SESSION_CONNECTED) {
        mtx_unlock(&session->streams_mutex);
        result = WTF_ERROR_INVALID_STATE;
        goto cleanup;
    }
    conn = session->connection;
    session_id = session->id;
    mtx_unlock(&session->streams_mutex);

    if (wtf_connection_uses_original_draft02(conn)
        && atomic_load_explicit(&session->draft02_datagrams, memory_order_acquire)
            != WTF_DRAFT02_DATAGRAMS_REGISTERED) {
        result = WTF_ERROR_INVALID_STATE;
        goto cleanup;
    }
    if (!wtf_settings_has_capability(&conn->peer_settings, WTF_CAP_H3_DATAGRAM_ANY)) {
        result = WTF_ERROR_PROTOCOL_VIOLATION;
        goto cleanup;
    }

    if (atomic_load_explicit(&conn->datagram_send_state, memory_order_acquire)
        != WTF_DATAGRAM_AVAILABLE) {
        result = WTF_ERROR_PROTOCOL_VIOLATION;
        goto cleanup;
    }

    uint64_t quarter_stream_id = session_id / 4;
    size_t header_size = wtf_varint_size(quarter_stream_id);
    if (header_size > SIZE_MAX - total_data_size) {
        result = WTF_ERROR_INVALID_PARAMETER;
        goto cleanup;
    }
    size_t total_size = header_size + total_data_size;

    uint32_t max_datagram_size = atomic_load_explicit(&conn->max_datagram_size,
                                                      memory_order_acquire);
    if (max_datagram_size == 0 || total_size > max_datagram_size) {
        result = WTF_ERROR_BUFFER_TOO_SMALL;
        goto cleanup;
    }

    if (header_size > WTF_INLINE_SEND_STORAGE) {
        result = WTF_ERROR_BUFFER_TOO_SMALL;
        goto cleanup;
    }

    send_ctx = calloc(1, sizeof(wtf_internal_send_context));
    if (!send_ctx) {
        result = WTF_ERROR_OUT_OF_MEMORY;
        goto cleanup;
    }

    uint32_t total_buffer_count = buffer_count + 1;
    if (total_buffer_count <= WTF_INLINE_SEND_BUFFERS) {
        send_ctx->buffers = send_ctx->inline_buffers;
        memset(send_ctx->inline_buffers, 0, sizeof(send_ctx->inline_buffers));
    } else {
        send_ctx->buffers = calloc(total_buffer_count, sizeof(wtf_buffer_t));
        if (!send_ctx->buffers) {
            result = WTF_ERROR_OUT_OF_MEMORY;
            goto cleanup;
        }
    }

    uint8_t* header_buffer = send_ctx->inline_data;

    send_ctx->session = session;
    wtf_session_add_ref(session);
    send_ctx->origin = WTF_SEND_ORIGIN_APP;
    send_ctx->flags = WTF_SEND_FLAG_OWNS_SESSION_REF
        | (copy_payload ? WTF_SEND_FLAG_OWNS_DATA : WTF_SEND_FLAG_NONE);
    send_ctx->app_buffer_offset = 1;
    send_ctx->operation_context = operation_context;
    send_ctx->count = total_buffer_count;

    send_ctx->buffers[0].data = header_buffer;
    send_ctx->buffers[0].length = (uint32_t)header_size;

    // Encode quarter stream ID into header buffer
    uint8_t* end_pos = wtf_varint_encode(quarter_stream_id, header_buffer);
    if ((size_t)(end_pos - header_buffer) != header_size) {
        result = WTF_ERROR_INTERNAL;
        goto cleanup;
    }

    for (uint32_t i = 0; i < buffer_count; i++) {
        send_ctx->buffers[i + 1].length = data[i].length;

        if (data[i].length == 0) {
            send_ctx->buffers[i + 1].data = copy_payload ? NULL : data[i].data;
            continue;
        }

        if (!copy_payload) {
            send_ctx->buffers[i + 1].data = data[i].data;
            continue;
        }

        uint8_t* payload_copy = malloc(data[i].length);
        if (!payload_copy) {
            result = WTF_ERROR_OUT_OF_MEMORY;
            goto cleanup;
        }
        memcpy(payload_copy, data[i].data, data[i].length);
        send_ctx->buffers[i + 1].data = payload_copy;
    }

    HQUIC quic_connection = NULL;
    const QUIC_API_TABLE* api = NULL;
    bool conn_pinned = false;
    if (!wtf_connection_pin_transport(conn, &quic_connection, &api, &conn_pinned)) {
        result = WTF_ERROR_INVALID_STATE;
        goto cleanup;
    }

    QUIC_STATUS status = api->DatagramSend(
        quic_connection, (QUIC_BUFFER*)send_ctx->buffers, total_buffer_count, QUIC_SEND_FLAG_NONE,
        send_ctx);
    wtf_connection_unpin_transport(conn, api->ConnectionClose, conn_pinned);

    if (QUIC_SUCCEEDED(status)) {
        return WTF_SUCCESS;
    }

    result = wtf_quic_status_to_result(status);
    goto cleanup;

cleanup:
    if (send_ctx) {
        wtf_session_cleanup_datagram_send_context(send_ctx);
    }
    return result;
}

wtf_result_t wtf_session_send_datagram(wtf_session_t* session, const wtf_buffer_t* data,
                                       uint32_t buffer_count, void* operation_context)
{
    return wtf_session_send_datagram_internal((wtf_session*)session, data, buffer_count,
                                             operation_context, false);
}

wtf_result_t wtf_session_send_datagram_copy(wtf_session_t* session, const void* data,
                                            size_t length)
{
    if (!session || (!data && length > 0)) {
        return WTF_ERROR_INVALID_PARAMETER;
    }

    if (length > UINT32_MAX) {
        return WTF_ERROR_INVALID_PARAMETER;
    }

    wtf_buffer_t buffer = {.length = (uint32_t)length, .data = (const uint8_t*)data};
    return wtf_session_send_datagram_internal((wtf_session*)session, &buffer, 1, NULL, true);
}

wtf_result_t wtf_session_create_stream(wtf_session_t* session, wtf_stream_type_t type,
                                       wtf_stream_callback_t callback, void* user_context,
                                       wtf_stream_t** stream)
{
    if (!session || !stream) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    *stream = NULL;

    wtf_session* sess = (wtf_session*)session;
    wtf_stream_registration_t reserved_reg = WTF_STREAM_REG_NONE;
    wtf_stream_reserve_result_t reserve_result = wtf_session_reserve_outgoing_stream(
        sess, type, &reserved_reg);
    if (reserve_result == WTF_RESERVE_INVALID_STATE) {
        return WTF_ERROR_INVALID_STATE;
    }
    if (reserve_result != WTF_RESERVE_OK) {
        WTF_LOG_WARN(sess->connection->context, "stream",
                     "Session %llu has reached stream limit %u", (unsigned long long)sess->id,
                     sess->max_streams);
        return WTF_ERROR_FLOW_CONTROL;
    }

    WTF_LOG_DEBUG(sess->connection->context, "stream",
                  "Creating %s WebTransport stream on session %llu",
                  type == WTF_STREAM_BIDIRECTIONAL ? "bidirectional" : "unidirectional",
                  (unsigned long long)sess->id);

    wtf_stream* wt_stream = wtf_stream_create(sess, UINT64_MAX, type);
    if (!wt_stream) {
        wtf_session_release_uncommitted_stream(sess, type, reserved_reg);
        return WTF_ERROR_OUT_OF_MEMORY;
    }
    wt_stream->callback = callback;
    wt_stream->user_context = user_context;

    wtf_connection* conn = sess->connection;

    uint32_t stream_open_flags = QUIC_STREAM_OPEN_FLAG_NONE;
    if (type == WTF_STREAM_UNIDIRECTIONAL) {
        stream_open_flags = QUIC_STREAM_OPEN_FLAG_UNIDIRECTIONAL;
    }

    HQUIC quic_connection = NULL;
    const QUIC_API_TABLE* api = NULL;
    bool conn_pinned = false;
    if (!wtf_connection_pin_transport(conn, &quic_connection, &api, &conn_pinned)) {
        wtf_session_release_uncommitted_stream(sess, type, reserved_reg);
        wtf_stream_destroy(wt_stream);
        return WTF_ERROR_INVALID_STATE;
    }

    HQUIC quic_stream = NULL;
    QUIC_STATUS status = api->StreamOpen(
        quic_connection, stream_open_flags, wtf_upgraded_stream_callback, wt_stream, &quic_stream);
    wtf_connection_unpin_transport(conn, api->ConnectionClose, conn_pinned);

    if (QUIC_FAILED(status)) {
        WTF_LOG_ERROR(conn->context, "stream",
                      "StreamOpen failed for WebTransport %s stream on session %llu: 0x%x",
                      type == WTF_STREAM_BIDIRECTIONAL ? "bidirectional" : "unidirectional",
                      (unsigned long long)sess->id, status);
        wtf_session_release_uncommitted_stream(sess, type, reserved_reg);
        wtf_stream_destroy(wt_stream);
        return wtf_quic_status_to_result(status);
    }

    mtx_lock(&sess->streams_mutex);
    if (!wtf_session_is_live(sess) || sess->state != WTF_SESSION_CONNECTED) {
        wtf_session_release_uncommitted_stream_locked(sess, type, reserved_reg);
        mtx_unlock(&sess->streams_mutex);
        wt_stream->quic_stream = quic_stream;
        wtf_stream_destroy(wt_stream);
        return WTF_ERROR_INVALID_STATE;
    }

    wt_stream->quic_stream = quic_stream;
    wt_stream->registration = reserved_reg;
    wt_stream->pending_prev = sess->pending_streams_tail;
    wt_stream->pending_next = NULL;
    if (sess->pending_streams_tail) {
        sess->pending_streams_tail->pending_next = wt_stream;
    } else {
        sess->pending_streams_head = wt_stream;
    }
    sess->pending_streams_tail = wt_stream;
    wtf_stream_add_ref(wt_stream); // Transport callback owner.
    wtf_stream_add_ref(wt_stream); // Pending-start list owner.
    mtx_unlock(&sess->streams_mutex);

    bool started = false;
    wtf_result_t start_result = wtf_stream_start(wt_stream, &started);
    if (start_result != WTF_SUCCESS) {
        WTF_LOG_ERROR(conn->context, "stream",
                      "Failed to start WebTransport stream with header: %s",
                      wtf_result_to_string(start_result));
        mtx_lock(&sess->streams_mutex);
        bool unlinked = wtf_session_unlink_pending_stream_locked(sess, wt_stream, !started);
        mtx_unlock(&sess->streams_mutex);
        if (unlinked) {
            wtf_stream_release(wt_stream);
        }
        if (started) {
            wtf_stream_abort_internal(wt_stream, WTF_H3_INTERNAL_ERROR);
            wtf_stream_release(wt_stream);
        } else {
            wtf_stream_release(wt_stream); // Drop transport owner ref (never started).
            wtf_stream_destroy(wt_stream); // Dispose handle and drop caller ref.
        }
        return start_result;
    }

    WTF_LOG_DEBUG(conn->context, "stream",
                  "WebTransport %s stream created and started on session %llu",
                  type == WTF_STREAM_BIDIRECTIONAL ? "bidirectional" : "unidirectional",
                  (unsigned long long)sess->id);

    *stream = (wtf_stream_t*)wt_stream;
    return WTF_SUCCESS;
}

wtf_result_t wtf_session_drain(wtf_session_t* session)
{
    if (!session) {
        return WTF_ERROR_INVALID_PARAMETER;
    }

    wtf_session* sess = (wtf_session*)session;
    wtf_session_callback_t callback = NULL;
    void* user_context = NULL;

    mtx_lock(&sess->streams_mutex);
    if (!wtf_session_is_live(sess) || !wtf_connection_is_live(sess->connection)
        || sess->state != WTF_SESSION_CONNECTED) {
        mtx_unlock(&sess->streams_mutex);
        return WTF_ERROR_INVALID_STATE;
    }
    sess->state = WTF_SESSION_DRAINING;
    callback = sess->callback;
    user_context = sess->user_context;
    uint64_t session_id = sess->id;
    mtx_unlock(&sess->streams_mutex);

    WTF_LOG_INFO(sess->connection->context, "session", "Draining session %llu",
                 (unsigned long long)session_id);

    if (callback) {
        wtf_session_event_t event = {.type = WTF_SESSION_EVENT_DRAINING,
                                     .session = session,
                                     .user_context = user_context};
        callback(&event);
    }

    return wtf_session_send_capsule(sess, WTF_CAPSULE_DRAIN_WEBTRANSPORT_SESSION, NULL, 0);
}

wtf_stream_t* wtf_session_find_stream_by_id(wtf_session_t* session, uint64_t stream_id)
{
    if (!session)
        return NULL;

    wtf_session* sess = (wtf_session*)session;
    if (!wtf_session_is_live(sess)) {
        return NULL;
    }

    mtx_lock(&sess->streams_mutex);

    stream_map_itr itr = stream_map_get(&sess->streams, stream_id);
    wtf_stream* stream = NULL;
    if (!stream_map_is_end(itr)) {
        stream = itr.data->val;
        mtx_lock(&stream->mutex);
        if (stream->state == WTF_INTERNAL_STREAM_STATE_DESTROYED) {
            stream = NULL;
        } else {
            wtf_stream_add_ref(stream);
        }
        mtx_unlock(&itr.data->val->mutex);
    }

    mtx_unlock(&sess->streams_mutex);
    return (wtf_stream_t*)stream;
}

wtf_result_t wtf_session_get_peer_address(wtf_session_t* session, void* address_buffer,
                                          size_t* buffer_size)
{
    if (!session || !buffer_size) {
        return WTF_ERROR_INVALID_PARAMETER;
    }

    wtf_session* sess = (wtf_session*)session;
    if (!wtf_session_is_live(sess) || !wtf_connection_is_live(sess->connection)) {
        return WTF_ERROR_INVALID_STATE;
    }

    if (*buffer_size < sizeof(sess->connection->peer_address)) {
        *buffer_size = sizeof(sess->connection->peer_address);
        return WTF_ERROR_BUFFER_TOO_SMALL;
    }

    if (address_buffer) {
        mtx_lock(&sess->connection->transport_mutex);
        memcpy(address_buffer, &sess->connection->peer_address,
               sizeof(sess->connection->peer_address));
        mtx_unlock(&sess->connection->transport_mutex);
    }
    *buffer_size = sizeof(sess->connection->peer_address);

    return WTF_SUCCESS;
}

uint32_t wtf_session_get_max_datagram_size(wtf_session_t* session)
{
    if (!session) {
        return 0;
    }

    wtf_session* sess = (wtf_session*)session;
    mtx_lock(&sess->streams_mutex);
    if (!wtf_session_is_live(sess) || !wtf_connection_is_live(sess->connection)) {
        mtx_unlock(&sess->streams_mutex);
        return 0;
    }
    uint64_t session_id = sess->id;
    wtf_connection* conn = sess->connection;
    mtx_unlock(&sess->streams_mutex);

    size_t header_size = wtf_varint_size(session_id / 4);
    if (atomic_load_explicit(&conn->datagram_send_state, memory_order_acquire)
        != WTF_DATAGRAM_AVAILABLE) {
        return 0;
    }

    uint32_t max_datagram_size = atomic_load_explicit(&conn->max_datagram_size,
                                                      memory_order_acquire);
    if (max_datagram_size <= header_size) {
        return 0;
    }

    return (uint32_t)(max_datagram_size - header_size);
}

void wtf_session_set_callback(wtf_session_t* session, wtf_session_callback_t callback,
                              void* user_context)
{
    if (!session) {
        return;
    }

    wtf_session* sess = (wtf_session*)session;
    mtx_lock(&sess->streams_mutex);
    if (wtf_session_is_live(sess)) {
        sess->callback = callback;
        sess->user_context = user_context;
    }
    mtx_unlock(&sess->streams_mutex);
}

void wtf_session_set_context(wtf_session_t* session, void* user_context)
{
    if (!session) {
        return;
    }
    wtf_session* sess = (wtf_session*)session;
    mtx_lock(&sess->streams_mutex);
    if (wtf_session_is_live(sess)) {
        sess->user_context = user_context;
    }
    mtx_unlock(&sess->streams_mutex);
}

void* wtf_session_get_context(wtf_session_t* session)
{
    if (!session) {
        return NULL;
    }
    wtf_session* sess = (wtf_session*)session;
    void* user_context = NULL;
    mtx_lock(&sess->streams_mutex);
    if (wtf_session_is_live(sess)) {
        user_context = sess->user_context;
    }
    mtx_unlock(&sess->streams_mutex);
    return user_context;
}

wtf_session_state_t wtf_session_get_state(wtf_session_t* session)
{
    if (!session)
        return WTF_SESSION_CLOSED;
    wtf_session* sess = (wtf_session*)session;
    mtx_lock(&sess->streams_mutex);
    wtf_session_state_t state = wtf_session_is_live(sess) ? sess->state : WTF_SESSION_CLOSED;
    mtx_unlock(&sess->streams_mutex);
    return state;
}
