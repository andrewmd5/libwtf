#include "conn.h"
#ifdef WTF_EXPERIMENTAL_ICE
#include "ice.h"
#endif

#include "client.h"
#include "datagram.h"
#include "http3.h"
#include "log.h"
#include "qpack.h"
#include "session.h"
#include "settings.h"
#include "stream.h"
#include "utils.h"

static bool wtf_http3_stream_is_connect_mode(wtf_http3_stream_mode_t mode)
{
    return mode == WTF_HTTP3_STREAM_MODE_CONNECT_HEADERS_DONE
        || mode == WTF_HTTP3_STREAM_MODE_CLIENT_CONNECT
        || mode == WTF_HTTP3_STREAM_MODE_CLIENT_CONNECT_SENT
        || mode == WTF_HTTP3_STREAM_MODE_CLIENT_CONNECT_ESTABLISHED;
}

bool wtf_connection_associate_stream_with_session(wtf_connection* conn, wtf_http3_stream* h3_stream,
                                                  wtf_session* session)
{
    if (!conn || !h3_stream || !session)
        return false;

    uint64_t stream_id = h3_stream->id;
    uint64_t session_id = session->id;
    if (h3_stream->webtransport_session || stream_id == session_id
        || wtf_http3_stream_is_connect_mode(h3_stream->mode)) {
        WTF_LOG_ERROR(conn->context, "stream",
                      "Cannot transfer CONNECT stream %llu to a WebTransport data stream",
                      (unsigned long long)stream_id);
        return false;
    }

    wtf_stream_type_t stream_type = WTF_STREAM_IS_UNIDIRECTIONAL(stream_id)
        ? WTF_STREAM_UNIDIRECTIONAL
        : WTF_STREAM_BIDIRECTIONAL;

    mtx_lock(&session->streams_mutex);
    stream_map_itr existing_itr = stream_map_get(&session->streams, stream_id);
    if (!stream_map_is_end(existing_itr)) {
        mtx_unlock(&session->streams_mutex);
        WTF_LOG_TRACE(conn->context, "stream",
                      "Stream %llu already associated with session %llu",
                      (unsigned long long)stream_id, (unsigned long long)session_id);
        return true;
    }

    mtx_unlock(&session->streams_mutex);

    wtf_stream* wt_stream = wtf_stream_create(session, stream_id, stream_type);
    if (!wt_stream) {
        WTF_LOG_ERROR(conn->context, "stream",
                      "Failed to create WebTransport stream for stream %llu",
                      (unsigned long long)stream_id);
        return false;
    }

    mtx_lock(&h3_stream->mutex);
    HQUIC quic_stream = h3_stream->quic_stream;
    mtx_unlock(&h3_stream->mutex);

    mtx_lock(&session->streams_mutex);
    if (atomic_load_explicit(&session->lifecycle, memory_order_acquire) != WTF_LIFECYCLE_LIVE
        || session->state == WTF_SESSION_CLOSED) {
        mtx_unlock(&session->streams_mutex);
        wtf_stream_destroy(wt_stream);
        if (quic_stream) {
            conn->context->quic_api->StreamShutdown(
                quic_stream,
                QUIC_STREAM_SHUTDOWN_FLAG_ABORT_SEND | QUIC_STREAM_SHUTDOWN_FLAG_ABORT_RECEIVE,
                WTF_WEBTRANSPORT_SESSION_GONE);
        }
        return false;
    }

    if (session->callback) {
        wt_stream->callback = NULL;
        wt_stream->user_context = session->user_context;
    }

    existing_itr = stream_map_get(&session->streams, stream_id);
    if (!stream_map_is_end(existing_itr)) {
        mtx_unlock(&session->streams_mutex);
        WTF_LOG_TRACE(conn->context, "stream",
                      "Stream %llu already associated with session %llu",
                      (unsigned long long)stream_id, (unsigned long long)session_id);
        wtf_stream_destroy(wt_stream);
        return true;
    }

    enum {
        WTF_ADMIT_OK,
        WTF_ADMIT_OK_FLOW_CONTROL,
        WTF_ADMIT_LOCAL_LIMIT,
        WTF_ADMIT_FLOW_CONTROL_VIOLATION
    } admit = WTF_ADMIT_OK;
    size_t active_streams = stream_map_size(&session->streams) + session->pending_stream_count;

    if (active_streams >= session->max_streams) {
        admit = WTF_ADMIT_LOCAL_LIMIT;
    } else if (wtf_connection_uses_webtransport_flow_control(session->connection)) {
        uint64_t* count = stream_type == WTF_STREAM_BIDIRECTIONAL
            ? &session->incoming_streams_bidi
            : &session->incoming_streams_uni;
        uint64_t limit = stream_type == WTF_STREAM_BIDIRECTIONAL
            ? session->local_max_streams_bidi
            : session->local_max_streams_uni;
        if (*count >= limit) {
            admit = WTF_ADMIT_FLOW_CONTROL_VIOLATION;
        } else {
            (*count)++;
            admit = WTF_ADMIT_OK_FLOW_CONTROL;
        }
    }

    if (admit == WTF_ADMIT_LOCAL_LIMIT || admit == WTF_ADMIT_FLOW_CONTROL_VIOLATION) {
        mtx_unlock(&session->streams_mutex);
        WTF_LOG_WARN(conn->context, "stream",
                     "Session %llu reached stream limit before associating stream %llu",
                     (unsigned long long)session_id, (unsigned long long)stream_id);
        wtf_stream_destroy(wt_stream);
        if (admit == WTF_ADMIT_FLOW_CONTROL_VIOLATION) {
            wtf_session_fail_flow_control(session);
        }
        if (quic_stream) {
            conn->context->quic_api->StreamShutdown(
                quic_stream,
                QUIC_STREAM_SHUTDOWN_FLAG_ABORT_SEND | QUIC_STREAM_SHUTDOWN_FLAG_ABORT_RECEIVE,
                admit == WTF_ADMIT_FLOW_CONTROL_VIOLATION
                    ? WTF_WEBTRANSPORT_FLOW_CONTROL_ERROR
                    : WTF_WEBTRANSPORT_BUFFERED_STREAM_REJECTED);
        }
        return false;
    }

    if (quic_stream) {
        wt_stream->quic_stream = quic_stream;
    }

    stream_map_itr itr = stream_map_insert(&session->streams, stream_id, wt_stream);
    if (stream_map_is_end(itr)) {
        wt_stream->quic_stream = NULL;
        if (admit == WTF_ADMIT_OK_FLOW_CONTROL) {
            if (stream_type == WTF_STREAM_BIDIRECTIONAL && session->incoming_streams_bidi > 0) {
                session->incoming_streams_bidi--;
            } else if (stream_type == WTF_STREAM_UNIDIRECTIONAL
                       && session->incoming_streams_uni > 0) {
                session->incoming_streams_uni--;
            }
        }
        mtx_unlock(&session->streams_mutex);
        WTF_LOG_ERROR(conn->context, "stream", "Failed to add stream to map");
        wtf_stream_destroy(wt_stream);
        return false;
    }
    wt_stream->registration = WTF_STREAM_REG_ACTIVE;
    wtf_stream_add_ref(wt_stream);

    if (quic_stream) {
        wtf_stream_add_ref(wt_stream);
    }

    wtf_session_callback_t session_callback = session->callback;
    void* session_user_context = session->user_context;
    mtx_unlock(&session->streams_mutex);

    if (quic_stream) {
        mtx_lock(&h3_stream->mutex);
        h3_stream->quic_stream = NULL;
        h3_stream->mode = WTF_HTTP3_STREAM_MODE_WEBTRANSPORT_TRANSFERRED;
        mtx_unlock(&h3_stream->mutex);

        conn->context->quic_api->SetCallbackHandler(
            quic_stream, wtf_upgraded_stream_callback, wt_stream);
    }

    WTF_LOG_DEBUG(conn->context, "stream",
                  "Created and associated WebTransport stream %llu (%s) with session %llu",
                  (unsigned long long)stream_id,
                  stream_type == WTF_STREAM_BIDIRECTIONAL ? "bidirectional" : "unidirectional",
                  (unsigned long long)session_id);

    if (session_callback) {
        wtf_session_event_t event = {
            .type = WTF_SESSION_EVENT_STREAM_OPENED,
            .session = (wtf_session_t*)session,
            .user_context = session_user_context,
            .stream_opened = {.stream = (wtf_stream_t*)wt_stream, .stream_type = stream_type}};
        session_callback(&event);
    }

    wtf_stream_release(wt_stream);
    return true;
}

bool wtf_connection_uses_webtransport_flow_control(const wtf_connection* conn)
{
    return conn && conn->flow_control == WTF_FLOW_CONTROL_ENABLED;
}

bool wtf_connection_uses_original_draft02(const wtf_connection* conn)
{
    // AUTO and browser peers can use the RFC datagram format with draft-02 CONNECT.
    return conn->selected_webtransport_draft == WTF_WEBTRANSPORT_DRAFT_02
        && (conn->requested_webtransport_draft == WTF_WEBTRANSPORT_DRAFT_02
            || !wtf_settings_has_capability(&conn->peer_settings, WTF_CAP_H3_DATAGRAM_RFC));
}

static wtf_connection* wtf_connection_create_common(wtf_context* context, HQUIC quic_connection,
                                                    wtf_endpoint_role_t role,
                                                    wtf_webtransport_draft_t requested_draft,
                                                    uint32_t max_sessions,
                                                    uint32_t max_streams_per_session,
                                                    uint64_t max_data_per_session)
{
    wtf_connection* conn = malloc(sizeof(wtf_connection));
    if (!conn) {
        return NULL;
    }

    memset(conn, 0, sizeof(*conn));
    uint64_t connection_id = 0;
    if (!wtf_random_uint64(&connection_id)) {
        free(conn);
        return NULL;
    }
    atomic_init(&conn->ref_count, 1);
    atomic_init(&conn->lifecycle, WTF_LIFECYCLE_LIVE);
    atomic_init(&conn->http3_status, WTF_HTTP3_STATUS_OK);
    conn->id = connection_id;
    conn->quic_connection = quic_connection;
    conn->transport_state = WTF_TRANSPORT_OPEN;
    conn->context = context;
    conn->role = role;
    conn->requested_webtransport_draft = requested_draft;
    conn->state = WTF_CONNECTION_STATE_HANDSHAKING;
    conn->max_sessions = max_sessions > 0 ? max_sessions : WTF_DEFAULT_MAX_SESSIONS;
    conn->max_streams_per_session = max_streams_per_session > 0
        ? max_streams_per_session
        : WTF_DEFAULT_MAX_STREAMS_PER_SESSION;
    conn->max_data_per_session = max_data_per_session > 0 ? max_data_per_session
                                                          : WTF_DEFAULT_MAX_DATA_PER_SESSION;
    atomic_init(&conn->datagram_send_state, WTF_DATAGRAM_UNAVAILABLE);
    atomic_init(&conn->max_datagram_size, 0);

    wtf_settings_init(&conn->local_settings);
    wtf_settings_init(&conn->peer_settings);
    conn->local_settings.capabilities
        = WTF_CAP_CONNECT_PROTOCOL | WTF_CAP_H3_DATAGRAM_ANY | WTF_CAP_WT_ANY;
    conn->local_settings.webtransport_max_sessions = conn->max_sessions;
    conn->local_settings.wt_initial_max_streams_bidi = conn->max_streams_per_session;
    conn->local_settings.wt_initial_max_streams_uni
        = conn->local_settings.wt_initial_max_streams_bidi;
    conn->local_settings.wt_initial_max_data = conn->max_data_per_session;

    session_map_init(&conn->sessions);
    http3_stream_map_init(&conn->streams);

    if (mtx_init(&conn->streams_mutex, mtx_plain) != thrd_success) {
        session_map_cleanup(&conn->sessions);
        http3_stream_map_cleanup(&conn->streams);
        free(conn);
        return NULL;
    }

    if (mtx_init(&conn->sessions_mutex, mtx_plain) != thrd_success) {
        goto cleanup_streams_mutex;
    }
    if (mtx_init(&conn->transport_mutex, mtx_plain) != thrd_success) {
        goto cleanup_sessions_mutex;
    }
    if (cnd_init(&conn->transport_idle) != thrd_success) {
        goto cleanup_transport_mutex;
    }

    if (!wtf_qpack_preinit(&conn->qpack, WTF_QPACK_DYNAMIC_TABLE_SIZE,
                           WTF_QPACK_MAX_BLOCKED_STREAMS)) {
        cnd_destroy(&conn->transport_idle);
        goto cleanup_transport_mutex;
    }

    if (quic_connection && context && context->quic_api) {
        uint32_t addr_size = sizeof(conn->peer_address);
        context->quic_api->GetParam(quic_connection, QUIC_PARAM_CONN_REMOTE_ADDRESS, &addr_size,
                                    &conn->peer_address);
    }
    return conn;

cleanup_transport_mutex:
    mtx_destroy(&conn->transport_mutex);
cleanup_sessions_mutex:
    mtx_destroy(&conn->sessions_mutex);
cleanup_streams_mutex:
    mtx_destroy(&conn->streams_mutex);
    session_map_cleanup(&conn->sessions);
    http3_stream_map_cleanup(&conn->streams);
    free(conn);
    return NULL;
}

wtf_connection* wtf_connection_create(wtf_server* server, HQUIC quic_connection)
{
    if (!server || !server->context) {
        return NULL;
    }

    wtf_connection* conn = wtf_connection_create_common(
        server->context, quic_connection, WTF_ENDPOINT_SERVER, server->config.draft,
        server->config.max_sessions_per_connection, server->config.max_streams_per_session,
        server->config.max_data_per_session);
    if (!conn) {
        return NULL;
    }

    conn->server = server;
    conn->connection_validator = server->config.connection_validator;
    conn->session_callback = server->config.session_callback;
    conn->user_context = server->config.user_context;
    return conn;
}

wtf_connection* wtf_connection_create_client(wtf_client* client, HQUIC quic_connection)
{
    if (!client || !client->context) {
        return NULL;
    }

    uint32_t max_sessions = client->config.allow_pooling
        ? (client->config.max_sessions_per_connection > 0
               ? client->config.max_sessions_per_connection
               : WTF_DEFAULT_MAX_SESSIONS)
        : 1;
    wtf_connection* conn = wtf_connection_create_common(
        client->context, quic_connection, WTF_ENDPOINT_CLIENT, client->config.draft, max_sessions,
        client->config.max_streams_per_session, client->config.max_data_per_session);
    if (!conn) {
        return NULL;
    }

    conn->client = client;
    conn->session_callback = client->config.session_callback;
    conn->user_context = client->config.user_context;
    return conn;
}

void wtf_connection_add_ref(wtf_connection* conn)
{
    if (!conn) {
        return;
    }
    atomic_fetch_add_explicit(&conn->ref_count, 1, memory_order_relaxed);
}

static void wtf_connection_dispose(wtf_connection* conn)
{
    if (!conn) {
        return;
    }

    if (atomic_exchange_explicit(&conn->lifecycle, WTF_LIFECYCLE_DISPOSED, memory_order_acq_rel)
        != WTF_LIFECYCLE_LIVE) {
        return;
    }

#ifdef WTF_EXPERIMENTAL_ICE
    wtf_ice_conn_closed(conn, WTF_ICE_CONNECTION_DISPOSED);
#endif

    mtx_lock(&conn->sessions_mutex);
    for (session_map_itr itr = session_map_first(&conn->sessions); !session_map_is_end(itr);
         itr = session_map_next(itr)) {
        wtf_session_destroy(itr.data->val);
    }
    session_map_cleanup(&conn->sessions);

    mtx_unlock(&conn->sessions_mutex);

    mtx_lock(&conn->streams_mutex);
    for (http3_stream_map_itr itr = http3_stream_map_first(&conn->streams);
         !http3_stream_map_is_end(itr); itr = http3_stream_map_next(itr)) {
        wtf_http3_stream_destroy(itr.data->val);
    }
    http3_stream_map_cleanup(&conn->streams);
    mtx_unlock(&conn->streams_mutex);

    wtf_qpack_cleanup(&conn->qpack);
}

void wtf_connection_release(wtf_connection* conn)
{
    if (!conn) {
        return;
    }

    if (atomic_fetch_sub_explicit(&conn->ref_count, 1, memory_order_acq_rel) != 1) {
        return;
    }

    wtf_connection_dispose(conn);
    cnd_destroy(&conn->transport_idle);
    mtx_destroy(&conn->transport_mutex);
    mtx_destroy(&conn->sessions_mutex);
    mtx_destroy(&conn->streams_mutex);
    free(conn);
}

void wtf_connection_destroy(wtf_connection* conn)
{
    if (!conn) {
        return;
    }

    wtf_connection_dispose(conn);
    wtf_connection_release(conn);
}

static void wtf_connection_finish_transport_close(wtf_connection* conn)
{
    mtx_lock(&conn->transport_mutex);
    conn->quic_connection = NULL;
    conn->transport_state = WTF_TRANSPORT_CLOSED;
    cnd_broadcast(&conn->transport_idle);
    mtx_unlock(&conn->transport_mutex);
}

bool wtf_connection_pin_transport(wtf_connection* conn, HQUIC* handle, const QUIC_API_TABLE** api,
                                  bool* pinned)
{
    if (!conn || !handle || !api || !pinned) {
        return false;
    }

    *handle = NULL;
    *api = NULL;
    *pinned = false;

    mtx_lock(&conn->transport_mutex);
    if (atomic_load_explicit(&conn->lifecycle, memory_order_acquire) != WTF_LIFECYCLE_LIVE
        || conn->transport_state != WTF_TRANSPORT_OPEN || !conn->context
        || !conn->context->quic_api) {
        mtx_unlock(&conn->transport_mutex);
        return false;
    }

    *handle = conn->quic_connection;
    *api = conn->context->quic_api;
    if (*handle) {
        conn->transport_readers++;
        *pinned = true;
    }
    mtx_unlock(&conn->transport_mutex);
    return true;
}

void wtf_connection_unpin_transport(wtf_connection* conn, QUIC_CONNECTION_CLOSE_FN close_fn,
                                    bool pinned)
{
    if (!conn || !pinned) {
        return;
    }

    HQUIC deferred = NULL;
    mtx_lock(&conn->transport_mutex);
    if (conn->transport_readers > 0 && --conn->transport_readers == 0) {
        deferred = conn->deferred_transport_close;
        conn->deferred_transport_close = NULL;
        cnd_broadcast(&conn->transport_idle);
    }
    mtx_unlock(&conn->transport_mutex);

    if (deferred && close_fn) {
        close_fn(deferred);
        wtf_connection_finish_transport_close(conn);
    }
}

void wtf_connection_close_transport(wtf_connection* conn, bool shutdown)
{
    mtx_lock(&conn->transport_mutex);
    while (conn->transport_state == WTF_TRANSPORT_CLOSING) {
        cnd_wait(&conn->transport_idle, &conn->transport_mutex);
    }
    HQUIC handle = conn->quic_connection;
    if (!handle) {
        conn->transport_state = WTF_TRANSPORT_CLOSED;
        mtx_unlock(&conn->transport_mutex);
        return;
    }
    conn->transport_state = WTF_TRANSPORT_CLOSING;
    while (conn->transport_readers > 0) {
        cnd_wait(&conn->transport_idle, &conn->transport_mutex);
    }
    mtx_unlock(&conn->transport_mutex);

    const QUIC_API_TABLE* api = conn->context->quic_api;
    if (shutdown) {
        api->ConnectionShutdown(handle, QUIC_CONNECTION_SHUTDOWN_FLAG_NONE, 0);
    }
    api->ConnectionClose(handle);
    wtf_connection_finish_transport_close(conn);
}

QUIC_STATUS wtf_connection_transport(wtf_connection* conn, wtf_transport_operation operation,
    uint32_t param, uint32_t* size, void* buffer)
{
    HQUIC handle = NULL;
    const QUIC_API_TABLE* api = NULL;
    bool pinned = false;
    if (!wtf_connection_pin_transport(conn, &handle, &api, &pinned) || !handle) {
        wtf_connection_unpin_transport(conn, api ? api->ConnectionClose : NULL, pinned);
        return QUIC_STATUS_INVALID_STATE;
    }

    // GetParam can wait for a worker that is delivering SHUTDOWN_COMPLETE.
    // Pin the handle across the call without holding the mutex.
    QUIC_STATUS status = QUIC_STATUS_INVALID_PARAMETER;
    switch (operation) {
        case WTF_TRANSPORT_GET_PARAM:
            status = api->GetParam(handle, param, size, buffer);
            break;
        case WTF_TRANSPORT_SET_PARAM:
            status = api->SetParam(handle, param, *size, buffer);
            break;
        case WTF_TRANSPORT_SHUTDOWN:
            api->ConnectionShutdown(handle, QUIC_CONNECTION_SHUTDOWN_FLAG_NONE, 0);
            status = QUIC_STATUS_SUCCESS;
            break;
    }

    wtf_connection_unpin_transport(conn, api->ConnectionClose, pinned);
    return status;
}

static void wtf_connection_set_peer_address(wtf_connection* conn, const QUIC_ADDR* address)
{
    if (!conn || !address) {
        return;
    }
    mtx_lock(&conn->transport_mutex);
    conn->peer_address = *address;
    mtx_unlock(&conn->transport_mutex);
}

wtf_result_t wtf_connection_get_statistics(wtf_connection* conn, QUIC_STATISTICS_V2* stats,
                                            uint32_t* size)
{
    QUIC_STATUS status = wtf_connection_transport(conn, WTF_TRANSPORT_GET_PARAM,
                                                  QUIC_PARAM_CONN_STATISTICS_V2, size, stats);
    if (status == QUIC_STATUS_INVALID_STATE) {
        return WTF_ERROR_INVALID_STATE;
    }
    return wtf_quic_status_to_result(status);
}

QUIC_STATUS QUIC_API wtf_connection_callback(HQUIC Connection, void* Context,
                                             QUIC_CONNECTION_EVENT* Event)
{
    wtf_connection* conn = (wtf_connection*)Context;

    if (!conn || !conn->context) {
        return QUIC_STATUS_INTERNAL_ERROR;
    }

    switch (Event->Type) {
        case QUIC_CONNECTION_EVENT_CONNECTED: {
            QUIC_ADDR peer_address = {0};
            uint32_t address_size = sizeof(peer_address);
            if (QUIC_SUCCEEDED(conn->context->quic_api->GetParam(
                    Connection, QUIC_PARAM_CONN_REMOTE_ADDRESS, &address_size, &peer_address))) {
                wtf_connection_set_peer_address(conn, &peer_address);
            }
            WTF_LOG_INFO(conn->context, "conn",
                         "Connection established - starting HTTP/3 handshake");

            if (Event->CONNECTED.NegotiatedAlpnLength > 0 && Event->CONNECTED.NegotiatedAlpn) {
                char alpn_str[256];
                size_t copy_len = min(Event->CONNECTED.NegotiatedAlpnLength, sizeof(alpn_str) - 1);
                memcpy(alpn_str, Event->CONNECTED.NegotiatedAlpn, copy_len);
                alpn_str[copy_len] = '\0';
                WTF_LOG_TRACE(conn->context, "conn", "Negotiated ALPN: %s", alpn_str);
            }

            if (Event->CONNECTED.SessionResumed) {
                WTF_LOG_TRACE(conn->context, "conn", "Session resumed");
            }

            if (!wtf_http3_create_control_stream(conn)) {
                WTF_LOG_ERROR(conn->context, "conn", "Failed to create control stream");
                conn->context->quic_api->ConnectionShutdown(
                    Connection, QUIC_CONNECTION_SHUTDOWN_FLAG_NONE, WTF_H3_INTERNAL_ERROR);
                return QUIC_STATUS_SUCCESS;
            }

            if (!wtf_http3_create_qpack_streams(conn)) {
                WTF_LOG_ERROR(conn->context, "conn", "Failed to create QPACK streams");
                conn->context->quic_api->ConnectionShutdown(
                    Connection, QUIC_CONNECTION_SHUTDOWN_FLAG_NONE, WTF_H3_INTERNAL_ERROR);
                return QUIC_STATUS_SUCCESS;
            }

            return QUIC_STATUS_SUCCESS;
        }

        case QUIC_CONNECTION_EVENT_PEER_STREAM_STARTED: {
            WTF_LOG_DEBUG(conn->context, "conn", "Peer started new stream");

            wtf_http3_stream* stream = wtf_http3_stream_create(
                conn, Event->PEER_STREAM_STARTED.Stream, UINT64_MAX);
            if (!stream) {
                WTF_LOG_ERROR(conn->context, "conn",
                              "Failed to create peer stream context");
                conn->context->quic_api->StreamShutdown(
                    Event->PEER_STREAM_STARTED.Stream,
                    QUIC_STREAM_SHUTDOWN_FLAG_ABORT_SEND | QUIC_STREAM_SHUTDOWN_FLAG_ABORT_RECEIVE,
                    WTF_H3_INTERNAL_ERROR);
                return QUIC_STATUS_SUCCESS;
            }

            conn->context->quic_api->SetCallbackHandler(Event->PEER_STREAM_STARTED.Stream,
                                                                wtf_http3_stream_callback, stream);
            return QUIC_STATUS_SUCCESS;
        }

        case QUIC_CONNECTION_EVENT_DATAGRAM_RECEIVED: {
            const uint8_t* data = Event->DATAGRAM_RECEIVED.Buffer->Buffer;
            uint32_t length = Event->DATAGRAM_RECEIVED.Buffer->Length;

            wtf_datagram_process(conn, data, length, true);
            return QUIC_STATUS_SUCCESS;
        }

        case QUIC_CONNECTION_EVENT_DATAGRAM_SEND_STATE_CHANGED: {
            if (Event->DATAGRAM_SEND_STATE_CHANGED.ClientContext) {
                wtf_internal_send_context* send_ctx
                    = (wtf_internal_send_context*)Event->DATAGRAM_SEND_STATE_CHANGED.ClientContext;
                if (send_ctx) {
                    wtf_session* session = send_ctx->session;
                    wtf_session_callback_t session_callback = NULL;
                    void* session_user_context = NULL;
                    if (session) {
                        mtx_lock(&session->streams_mutex);
                        session_callback = session->callback;
                        session_user_context = session->user_context;
                        mtx_unlock(&session->streams_mutex);
                    }

                    if (session && session_callback) {
                        uint32_t app_offset = send_ctx->app_buffer_offset;
                        if (app_offset > send_ctx->count) {
                            app_offset = send_ctx->count;
                        }
                        wtf_session_event_t event = {
                            .type = WTF_SESSION_EVENT_DATAGRAM_SEND_STATE_CHANGE,
                            .session = session,
                            .user_context = session_user_context,
                            .datagram_send_state_changed = {
                                .buffers = send_ctx->count > app_offset
                                    ? &send_ctx->buffers[app_offset]
                                    : NULL,
                                .buffer_count = send_ctx->count - app_offset,
                                .state = (wtf_datagram_send_state_t)
                                             Event->DATAGRAM_SEND_STATE_CHANGED.State,
                                .operation_context = send_ctx->operation_context}};
                        session_callback(&event);
                    }

                    if (QUIC_DATAGRAM_SEND_STATE_IS_FINAL(
                            Event->DATAGRAM_SEND_STATE_CHANGED.State)) {
                        wtf_session_cleanup_datagram_send_context(send_ctx);
                    }
                }
            }
            return QUIC_STATUS_SUCCESS;
        }

        case QUIC_CONNECTION_EVENT_PEER_CERTIFICATE_RECEIVED: {
            if (conn->role == WTF_ENDPOINT_CLIENT && conn->client
                && wtf_client_has_pinned_server_certificate(conn->client)) {
                const QUIC_BUFFER* certificate
                    = (const QUIC_BUFFER*)Event->PEER_CERTIFICATE_RECEIVED.Certificate;
                if (!wtf_client_validate_pinned_server_certificate(conn->client, certificate)) {
                    WTF_LOG_ERROR(conn->context, "client",
                                  "Server certificate did not match pinned certificate");
                    return QUIC_STATUS_INTERNAL_ERROR;
                }
            }
            return QUIC_STATUS_SUCCESS;
        }

        case QUIC_CONNECTION_EVENT_SHUTDOWN_INITIATED_BY_TRANSPORT:
        case QUIC_CONNECTION_EVENT_SHUTDOWN_INITIATED_BY_PEER: {
            const bool transport_shutdown =
                Event->Type == QUIC_CONNECTION_EVENT_SHUTDOWN_INITIATED_BY_TRANSPORT;
            uint64_t error_code = Event->SHUTDOWN_INITIATED_BY_PEER.ErrorCode;
            QUIC_STATUS status = QUIC_STATUS_SUCCESS;
            const char* source = "peer application";
            if (transport_shutdown) {
                error_code = Event->SHUTDOWN_INITIATED_BY_TRANSPORT.ErrorCode;
                status = Event->SHUTDOWN_INITIATED_BY_TRANSPORT.Status;
                source = "transport";
            }
            WTF_LOG_INFO(conn->context, "conn",
                         "Connection shutdown initiated: source=%s, status=0x%x, error=0x%llx",
                         source, (unsigned int)status, (unsigned long long)error_code);

            conn->state = WTF_CONNECTION_STATE_CLOSING;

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
                wtf_session_shutdown(session, (uint32_t)error_code, "Connection shutdown");
            }

            for (size_t i = 0; i < session_count; i++) {
                wtf_session_release(sessions[i]);
            }
            free(sessions);

            return QUIC_STATUS_SUCCESS;
        }

        case QUIC_CONNECTION_EVENT_SHUTDOWN_COMPLETE: {
#ifdef WTF_EXPERIMENTAL_ICE
            wtf_ice_conn_closed(conn, WTF_ICE_CONNECTION_SHUTDOWN_COMPLETE);
#endif
            WTF_LOG_INFO(conn->context, "conn", "Connection shutdown complete");

            conn->state = WTF_CONNECTION_STATE_CLOSED;

            wtf_connection_add_ref(conn);
            const QUIC_API_TABLE* api = conn->context->quic_api;
            mtx_lock(&conn->transport_mutex);
            HQUIC handle = conn->quic_connection;
            bool owns_close = handle && conn->transport_state == WTF_TRANSPORT_OPEN
                && !Event->SHUTDOWN_COMPLETE.AppCloseInProgress;
            bool close_now = owns_close && conn->transport_readers == 0;
            if (owns_close) {
                conn->transport_state = WTF_TRANSPORT_CLOSING;
            } else if (conn->transport_state == WTF_TRANSPORT_OPEN) {
                conn->transport_state = WTF_TRANSPORT_CLOSED;
            }
            conn->quic_connection = NULL;
            mtx_unlock(&conn->transport_mutex);

            char reason[512] = {0};
            uint32_t reason_length = sizeof(reason);
            if (handle && QUIC_SUCCEEDED(api->GetParam(
                    handle, QUIC_PARAM_CONN_CLOSE_REASON_PHRASE, &reason_length, reason))) {
                reason[sizeof(reason) - 1] = '\0';
                WTF_LOG_INFO(conn->context, "conn", "Connection shutdown reason: %s", reason);
            }
            if (close_now) {
                api->ConnectionClose(handle);
            }

            if (conn->role == WTF_ENDPOINT_SERVER && conn->server) {
                wtf_server* server = conn->server;
                bool release_map_ref = false;
                mtx_lock(&server->connections_mutex);
                connection_map_itr itr = connection_map_get(&server->connections, conn->id);
                if (!connection_map_is_end(itr)) {
                    connection_map_erase(&server->connections, conn->id);
                    release_map_ref = true;
                }
                cnd_broadcast(&server->connections_drained);
                mtx_unlock(&server->connections_mutex);

                if (release_map_ref) {
                    wtf_connection_release(conn);
                }

                wtf_connection_destroy(conn);
            } else if (conn->role == WTF_ENDPOINT_CLIENT && conn->client) {
                wtf_client* client = conn->client;
                mtx_lock(&client->mutex);
                client->quic_connection = NULL;
                client->state = WTF_CLIENT_CLOSED;
                cnd_broadcast(&client->connected);
                mtx_unlock(&client->mutex);
                wtf_client_fail_pending_sessions(client, WTF_ERROR_CONNECTION_ABORTED,
                                                 "Connection shutdown");
                wtf_connection_release(conn);
            }
            if (owns_close) {
                if (close_now) {
                    wtf_connection_finish_transport_close(conn);
                } else {
                    mtx_lock(&conn->transport_mutex);
                    bool defer_close = conn->transport_readers > 0;
                    if (defer_close) {
                        conn->deferred_transport_close = handle;
                    }
                    mtx_unlock(&conn->transport_mutex);
                    if (!defer_close) {
                        api->ConnectionClose(handle);
                        wtf_connection_finish_transport_close(conn);
                    }
                }
            }
            wtf_connection_release(conn);
            return QUIC_STATUS_SUCCESS;
        }
        case QUIC_CONNECTION_EVENT_IDEAL_PROCESSOR_CHANGED: {
            WTF_LOG_INFO(conn->context, "conn", "Ideal processor changed to %d",
                         Event->IDEAL_PROCESSOR_CHANGED.IdealProcessor);
            return QUIC_STATUS_SUCCESS;
        }

        case QUIC_CONNECTION_EVENT_PEER_ADDRESS_CHANGED:
            wtf_connection_set_peer_address(conn, Event->PEER_ADDRESS_CHANGED.Address);
#ifdef WTF_EXPERIMENTAL_ICE
            wtf_ice_peer_address_changed(conn, Event->PEER_ADDRESS_CHANGED.Address);
#endif
            return QUIC_STATUS_SUCCESS;

#ifdef WTF_EXPERIMENTAL_ICE
        case QUIC_CONNECTION_EVENT_WTF_ICE_MIGRATION_COMPLETE:
            wtf_ice_migration_completed(conn, Event->WTF_ICE_MIGRATION_COMPLETE.Status);
            return QUIC_STATUS_SUCCESS;
#endif

        case QUIC_CONNECTION_EVENT_DATAGRAM_STATE_CHANGED: {
#ifdef WTF_QUIC_BACKEND_NETWORK
            QUIC_ADDR peer_address = {0};
            uint32_t address_size = sizeof(peer_address);
            if (QUIC_SUCCEEDED(conn->context->quic_api->GetParam(
                    Connection, QUIC_PARAM_CONN_REMOTE_ADDRESS, &address_size, &peer_address))) {
                wtf_connection_set_peer_address(conn, &peer_address);
            }
#endif
            wtf_datagram_availability_t send_state = Event->DATAGRAM_STATE_CHANGED.SendEnabled
                ? WTF_DATAGRAM_AVAILABLE
                : WTF_DATAGRAM_UNAVAILABLE;
            uint32_t max_send_length = send_state == WTF_DATAGRAM_AVAILABLE
                ? Event->DATAGRAM_STATE_CHANGED.MaxSendLength
                : 0;
            atomic_store_explicit(&conn->datagram_send_state, (int)send_state,
                                  memory_order_release);
            atomic_store_explicit(&conn->max_datagram_size, max_send_length,
                                  memory_order_release);
            WTF_LOG_DEBUG(conn->context, "datagram",
                          "Datagram send state changed: enabled=%d max_send_length=%u",
                          Event->DATAGRAM_STATE_CHANGED.SendEnabled,
                          Event->DATAGRAM_STATE_CHANGED.MaxSendLength);
            return QUIC_STATUS_SUCCESS;
        }

#ifdef QUIC_API_ENABLE_PREVIEW_FEATURES
        case QUIC_CONNECTION_EVENT_RELIABLE_RESET_NEGOTIATED: {
            conn->reliable_reset = Event->RELIABLE_RESET_NEGOTIATED.IsNegotiated
                ? WTF_RELIABLE_RESET_NEGOTIATED
                : WTF_RELIABLE_RESET_UNSUPPORTED;
            WTF_LOG_DEBUG(conn->context, "conn", "Reliable reset negotiated: %s",
                          conn->reliable_reset == WTF_RELIABLE_RESET_NEGOTIATED ? "yes" : "no");

            if (conn->reliable_reset != WTF_RELIABLE_RESET_NEGOTIATED
                && conn->selected_webtransport_draft == WTF_WEBTRANSPORT_DRAFT_15) {
                WTF_LOG_ERROR(conn->context, "conn",
                              "Draft-15 WebTransport selected without reliable reset");
                conn->context->quic_api->ConnectionShutdown(
                    conn->quic_connection, QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,
                    WTF_WEBTRANSPORT_REQUIREMENTS_NOT_MET);
            }
            return QUIC_STATUS_SUCCESS;
        }
#endif

        case QUIC_CONNECTION_EVENT_RESUMPTION_TICKET_RECEIVED: {
            WTF_LOG_DEBUG(conn->context, "conn", "Resumption ticket received");

            return QUIC_STATUS_SUCCESS;
        }

        case QUIC_CONNECTION_EVENT_STREAMS_AVAILABLE:
            return QUIC_STATUS_SUCCESS;

        default:
            WTF_LOG_DEBUG(conn->context, "conn", "Unhandled connection event: %d",
                          Event->Type);
            return QUIC_STATUS_SUCCESS;
    }
}

wtf_session* wtf_connection_find_session(wtf_connection* conn, uint64_t session_id)
{
    if (!conn || atomic_load_explicit(&conn->lifecycle, memory_order_acquire) != WTF_LIFECYCLE_LIVE)
        return NULL;

    mtx_lock(&conn->sessions_mutex);

    session_map_itr itr = session_map_get(&conn->sessions, session_id);
    wtf_session* session = NULL;
    if (!session_map_is_end(itr)) {
        session = itr.data->val;
        if (atomic_load_explicit(&session->lifecycle, memory_order_acquire) != WTF_LIFECYCLE_LIVE) {
            session = NULL;
        } else {
            wtf_session_add_ref(session);
        }
    }

    mtx_unlock(&conn->sessions_mutex);
    return session;
}
