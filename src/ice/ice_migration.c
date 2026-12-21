#ifdef __APPLE__
    #define _DARWIN_C_SOURCE
#elif defined(__linux__)
    #define _DEFAULT_SOURCE
#endif

#include "ice_internal.h"

static bool ice_session_is_active(wtf_session* session)
{
    if (!session || atomic_load_explicit(&session->lifecycle, memory_order_acquire)
            != WTF_LIFECYCLE_LIVE) {
        return false;
    }
    mtx_lock(&session->streams_mutex);
    bool active = session->state != WTF_SESSION_CLOSED;
    mtx_unlock(&session->streams_mutex);
    return active;
}

static void ice_emit_migration(wtf_connection* conn, wtf_ice_t* ice, wtf_result_t result)
{
    if (result == WTF_SUCCESS) {
        WTF_LOG_INFO(conn->context, "ice", "Generation %u activated as replacement path",
                     ice->generation_id);
    } else {
        WTF_LOG_WARN(conn->context, "ice", "Generation %u migration ended with %s",
                     ice->generation_id, wtf_result_to_string(result));
    }
    wtf_session_t* local_sessions[WTF_DEFAULT_MAX_SESSIONS];
    wtf_session_t** sessions = local_sessions;
    mtx_lock(&conn->sessions_mutex);
    size_t count = session_map_size(&conn->sessions);
    if (count > WTF_DEFAULT_MAX_SESSIONS) {
        sessions = calloc(count, sizeof(*sessions));
    }
    size_t capacity = count;
    if (!sessions) {
        sessions = local_sessions;
        capacity = WTF_DEFAULT_MAX_SESSIONS;
    }
    size_t n = 0;
    for (session_map_itr it = session_map_first(&conn->sessions);
         !session_map_is_end(it) && n < capacity; it = session_map_next(it)) {
        sessions[n] = it.data->val;
        wtf_session_ref(sessions[n++]);
    }
    mtx_unlock(&conn->sessions_mutex);
    if (capacity < count) {
        WTF_LOG_ERROR(conn->context, "ice",
                      "Could not dispatch migration completion to %zu sessions", count - capacity);
    }
    for (size_t i = 0; i < n; i++) {
        wtf_session* session = sessions[i];
        wtf_session_callback_t callback = NULL;
        void* user_context = NULL;
        mtx_lock(&session->streams_mutex);
        if (session->state != WTF_SESSION_CLOSED) {
            callback = session->callback;
            user_context = session->user_context;
        }
        mtx_unlock(&session->streams_mutex);
        if (callback) {
            const wtf_session_event_t event = {
                .type = WTF_SESSION_EVENT_ICE_MIGRATION_COMPLETE,
                .session = session,
                .user_context = user_context,
                .ice_migration_complete = {.ice = ice, .result = result}};
            callback(&event);
        }
        wtf_session_unref(session);
    }
    if (sessions != local_sessions) {
        free(sessions);
    }
}

static void ice_commit_migration(wtf_connection* conn, wtf_ice_t* next)
{
    wtf_ice_t* old = conn->ice;
    conn->ice = next;
    conn->ice_replacement = NULL;
    next->attachment = ICE_PATH_ACTIVE;
    if (old) {
        old->connection = NULL;
        old->attachment = ICE_PATH_UNATTACHED;
        wtf_ice_mark_closed(old);
    }
}

bool wtf_ice_process_migration(wtf_ice_t* ice)
{
    if (!ice_path_probing(ice->attachment) || !ice->connection) {
        return false;
    }
    if (ice->migration_result == QUIC_STATUS_PENDING && ice->attachment != ICE_PATH_CANCEL_PROBE
        && !ice_terminal(ice)) {
        return false;
    }
    struct wtf_ice_runtime* runtime = ice->runtime;
    wtf_connection* conn = ice->connection;
    wtf_connection_add_ref(conn);
    wtf_ice_ref(ice);

    if (ice->migration_result == QUIC_STATUS_PENDING) {
        mtx_unlock(&runtime->lock);
        uint32_t size = 0;
        QUIC_STATUS status = wtf_connection_transport(conn, WTF_TRANSPORT_SET_PARAM,
                                                      QUIC_PARAM_CONN_WTF_ICE_CANCEL, &size, NULL);
        mtx_lock(&runtime->lock);
        if (ice->migration_result == QUIC_STATUS_PENDING) {
            ice->migration_result = QUIC_STATUS_ABORTED;
            if (QUIC_FAILED(status)) {
                ice->migration_result = status;
            }
        }
    }

    if (ice->connection == conn && ice_path_probing(ice->attachment)) {
        QUIC_STATUS result = ice->migration_result;
        if (QUIC_SUCCEEDED(result)) {
            ice_commit_migration(conn, ice);
        } else {
            conn->ice_replacement = NULL;
            ice->connection = NULL;
            ice->attachment = ICE_PATH_UNATTACHED;
            wtf_ice_mark_closed(ice);
        }
        mtx_unlock(&runtime->lock);
        ice_emit_migration(conn, ice, ice_quic_result(result));
    } else {
        mtx_unlock(&runtime->lock);
    }
    wtf_connection_release(conn);
    wtf_ice_unref(ice);
    mtx_lock(&runtime->lock);
    return true;
}

wtf_result_t wtf_server_attach_ice(wtf_server_t* server, wtf_ice_t* ice)
{
    if (!server || !ice || server->context != ice->runtime->context
        || ice->config.role != WTF_ICE_CONTROLLED) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    mtx_lock(&server->mutex);
    mtx_lock(&ice->runtime->lock);
    wtf_result_t result = WTF_ERROR_INVALID_STATE;
    if (ice->state == WTF_ICE_NEW && !ice->server && server->state == WTF_SERVER_LISTENING) {
        ice->server = server;
        result = WTF_SUCCESS;
    }
    mtx_unlock(&ice->runtime->lock);
    mtx_unlock(&server->mutex);
    return result;
}

wtf_result_t wtf_client_create_ice(wtf_context_t* context, const wtf_client_config_t* config,
                                   wtf_ice_t* ice, wtf_client_t** out)
{
    if (!out) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    *out = NULL;
    if (!context || !config || !ice || context != ice->runtime->context
        || ice->config.role != WTF_ICE_CONTROLLING) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    mtx_lock(&ice->runtime->lock);
    bool usable = ice->state == WTF_ICE_COMPLETED && ice->attachment == ICE_PATH_UNATTACHED;
    mtx_unlock(&ice->runtime->lock);
    if (!usable) {
        return WTF_ERROR_INVALID_STATE;
    }
    wtf_result_t result = wtf_client_create(context, config, out);
    if (result == WTF_SUCCESS) {
        wtf_ice_ref(ice);
        (*out)->ice = ice;
    }
    return result;
}

QUIC_STATUS wtf_ice_client_path(wtf_client* client, wtf_connection* conn, uint16_t* port)
{
    wtf_ice_t* ice = client->ice;
    if (!ice) {
        return QUIC_STATUS_SUCCESS;
    }
    struct wtf_ice_runtime* runtime = ice->runtime;
    mtx_lock(&runtime->lock);
    if (ice->state != WTF_ICE_COMPLETED || ice->attachment != ICE_PATH_UNATTACHED) {
        mtx_unlock(&runtime->lock);
        return QUIC_STATUS_INVALID_STATE;
    }
    ice->connection = conn;
    conn->ice = ice;
    ice->attachment = ICE_PATH_BINDING;
    QUIC_WTF_ICE_PATH path = ice->path;
    *port = QuicAddrGetPort(&path.Remote);
    mtx_unlock(&runtime->lock);
    uint32_t size = sizeof(path);
    QUIC_STATUS status = wtf_connection_transport(
        conn, WTF_TRANSPORT_SET_PARAM, QUIC_PARAM_CONN_WTF_ICE_PATH, &size, &path);
    mtx_lock(&runtime->lock);
    ice->attachment = ICE_PATH_UNATTACHED;
    if (ice->connection == conn) {
        if (QUIC_SUCCEEDED(status)) {
            ice->attachment = ICE_PATH_ACTIVE;
        } else {
            ice->connection = NULL;
            conn->ice = NULL;
        }
    }
    wtf_ice_wake(runtime);
    mtx_unlock(&runtime->lock);
    return status;
}

QUIC_STATUS wtf_ice_admit(wtf_ice_binding* binding, wtf_connection* conn, const QUIC_ADDR* local,
                          const QUIC_ADDR* remote)
{
    struct wtf_ice_runtime* runtime = binding->runtime;
    QUIC_ADDR local_scratch, remote_scratch;
    ice_route_key key = {.local = *wtf_ice_normalize_address(local, &local_scratch),
                         .remote = *wtf_ice_normalize_address(remote, &remote_scratch)};
    mtx_lock(&runtime->lock);
    // Runtime lock excludes all route table writers.
    wtf_ice_t* ice = wtf_ice_find_route(binding, key);
    if (!ice) {
        mtx_unlock(&runtime->lock);
        return QUIC_STATUS_CONNECTION_REFUSED;
    }
    if (ice->state != WTF_ICE_COMPLETED || ice->attachment != ICE_PATH_UNATTACHED) {
        mtx_unlock(&runtime->lock);
        return QUIC_STATUS_INVALID_STATE;
    }
    ice->connection = conn;
    ice->attachment = ICE_PATH_ACTIVE;
    conn->ice = ice;
    mtx_unlock(&runtime->lock);
    return QUIC_STATUS_SUCCESS;
}

void wtf_ice_conn_closed(wtf_connection* conn, wtf_ice_connection_end end)
{
    if (!conn->context) {
        return;
    }
    struct wtf_ice_runtime* runtime = wtf_ice_runtime_find(conn->context);
    if (!runtime) {
        return;
    }
    wtf_ice_t* pending = NULL;
    mtx_lock(&runtime->lock);
    if (conn->ice) {
        conn->ice->connection = NULL;
        if (conn->ice->attachment != ICE_PATH_BINDING) {
            conn->ice->attachment = ICE_PATH_UNATTACHED;
        }
        wtf_ice_mark_closed(conn->ice);
        conn->ice = NULL;
    }
    if (conn->ice_replacement) {
        if (end == WTF_ICE_CONNECTION_SHUTDOWN_COMPLETE
            && ice_path_probing(conn->ice_replacement->attachment)) {
            pending = conn->ice_replacement;
            wtf_ice_ref(pending);
        }
        conn->ice_replacement->connection = NULL;
        if (!ice_path_submitting(conn->ice_replacement->attachment)) {
            conn->ice_replacement->attachment = ICE_PATH_UNATTACHED;
        }
        wtf_ice_mark_closed(conn->ice_replacement);
        conn->ice_replacement = NULL;
    }
    mtx_unlock(&runtime->lock);
    if (pending) {
        ice_emit_migration(conn, pending, WTF_ERROR_CONNECTION_ABORTED);
        wtf_ice_unref(pending);
    }
}

void wtf_ice_migration_completed(wtf_connection* conn, QUIC_STATUS status)
{
    struct wtf_ice_runtime* runtime = wtf_ice_runtime_find(conn->context);
    if (!runtime) {
        return;
    }
    mtx_lock(&runtime->lock);
    wtf_ice_t* next = conn->ice_replacement;
    if (next && (ice_path_submitting(next->attachment) || ice_path_probing(next->attachment))) {
        next->migration_result = status;
        wtf_ice_wake(runtime);
    }
    mtx_unlock(&runtime->lock);
}

void wtf_ice_peer_address_changed(wtf_connection* conn, const QUIC_ADDR* address)
{
    struct wtf_ice_runtime* runtime = wtf_ice_runtime_find(conn->context);
    if (!runtime || conn->role != WTF_ENDPOINT_SERVER) {
        return;
    }
    QUIC_ADDR remote_scratch;
    const QUIC_ADDR* remote = wtf_ice_normalize_address(address, &remote_scratch);
    mtx_lock(&runtime->lock);
    wtf_ice_t* next = conn->ice_replacement;
    if (next && next->attachment == ICE_PATH_PREPARED && next->state == WTF_ICE_COMPLETED
        && QuicAddrCompare(&next->path.Remote, remote)) {
        wtf_ice_ref(next);
        ice_commit_migration(conn, next);
    } else {
        next = NULL;
    }
    mtx_unlock(&runtime->lock);
    if (next) {
        ice_emit_migration(conn, next, WTF_SUCCESS);
        wtf_ice_unref(next);
    }
}

wtf_result_t wtf_connection_request_get_ice(const wtf_connection_request_t* request,
                                            wtf_ice_t** out)
{
    if (!request || !out) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    *out = NULL;
    if (!request->handle || !request->handle->stream) {
        return WTF_ERROR_NOT_FOUND;
    }
    wtf_connection* conn = request->handle->stream->connection;
    if (!conn) {
        return WTF_ERROR_NOT_FOUND;
    }
    struct wtf_ice_runtime* runtime = wtf_ice_runtime_find(conn->context);
    if (!runtime) {
        return WTF_ERROR_NOT_FOUND;
    }
    mtx_lock(&runtime->lock);
    *out = conn->ice;
    wtf_ice_ref(*out);
    mtx_unlock(&runtime->lock);
    if (!*out) {
        return WTF_ERROR_NOT_FOUND;
    }
    return WTF_SUCCESS;
}

wtf_result_t wtf_session_prepare_ice_migration(wtf_session_t* session,
                                               const wtf_ice_config_t* config, wtf_ice_t** out)
{
    if (!session || !session->connection || !config || !out) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    *out = NULL;
    if (!ice_session_is_active(session)) {
        return WTF_ERROR_INVALID_STATE;
    }
    wtf_connection* conn = session->connection;
    if ((conn->role == WTF_ENDPOINT_SERVER) != (config->role == WTF_ICE_CONTROLLED)) {
        return WTF_ERROR_INVALID_PARAMETER;
    }

    wtf_ice_t* next;
    wtf_result_t result = wtf_ice_create(conn->context, config, &next);
    if (result != WTF_SUCCESS) {
        return result;
    }

    struct wtf_ice_runtime* runtime = next->runtime;
    wtf_server* server = conn->role == WTF_ENDPOINT_SERVER ? conn->server : NULL;
    if (server) {
        mtx_lock(&server->mutex);
    }
    mtx_lock(&runtime->lock);
    if ((server && server->state != WTF_SERVER_LISTENING) || !conn->ice || conn->ice_replacement
        || conn->ice->state != WTF_ICE_COMPLETED || conn->ice->attachment != ICE_PATH_ACTIVE) {
        wtf_ice_mark_closed(next);
        mtx_unlock(&runtime->lock);
        if (server) {
            mtx_unlock(&server->mutex);
        }
        wtf_ice_unref(next);
        return WTF_ERROR_INVALID_STATE;
    }
    if (conn->role == WTF_ENDPOINT_SERVER && config->bind_address) {
        QUIC_ADDR requested = {0};
        if (!QuicAddrFromString(config->bind_address, 0, &requested)
            || !QuicAddrCompareIp(&requested, &conn->ice->path.Local)) {
            wtf_ice_mark_closed(next);
            mtx_unlock(&runtime->lock);
            if (server) {
                mtx_unlock(&server->mutex);
            }
            wtf_ice_unref(next);
            return WTF_ERROR_INVALID_PARAMETER;
        }
    }
    next->connection = conn;
    next->attachment = ICE_PATH_PREPARED;
    if (server) {
        next->server = server;
        next->fixed_source = conn->ice->path.Local;
        wtf_ice_use_binding(next, conn->ice->binding);
    } else {
        // Each client path needs its own source binding, even with shared server ICE.
        next->config.socket_mode = WTF_ICE_PER_PEER_SOCKET;
    }
    conn->ice_replacement = next;
    mtx_unlock(&runtime->lock);
    if (server) {
        mtx_unlock(&server->mutex);
    }
    *out = next;
    return WTF_SUCCESS;
}

wtf_result_t wtf_client_migrate_ice(wtf_client_t* client, wtf_ice_t* next)
{
    if (!client || !next || client->context != next->runtime->context) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    struct wtf_ice_runtime* runtime = next->runtime;

    mtx_lock(&runtime->lock);
    wtf_connection* conn = next->connection;
    if (!conn || conn->client != client || conn->ice_replacement != next
        || next->state != WTF_ICE_COMPLETED || next->attachment != ICE_PATH_PREPARED) {
        mtx_unlock(&runtime->lock);
        return WTF_ERROR_INVALID_STATE;
    }
    QUIC_WTF_ICE_PATH path = next->path;
    next->attachment = ICE_PATH_SUBMITTING;
    next->migration_result = QUIC_STATUS_PENDING;
    wtf_connection_add_ref(conn);
    wtf_ice_ref(next);
    mtx_unlock(&runtime->lock);

    uint32_t size = sizeof(path);
    QUIC_STATUS status = wtf_connection_transport(conn, WTF_TRANSPORT_SET_PARAM,
                                                  QUIC_PARAM_CONN_WTF_ICE_MIGRATE, &size, &path);
    mtx_lock(&runtime->lock);
    if (next->connection != conn) {
        next->attachment = ICE_PATH_UNATTACHED;
        status = QUIC_STATUS_ABORTED;
    } else if (QUIC_SUCCEEDED(status)) {
        if (next->attachment == ICE_PATH_CANCEL_SUBMISSION) {
            next->attachment = ICE_PATH_CANCEL_PROBE;
        } else {
            next->attachment = ICE_PATH_PROBING;
        }
    } else if (next->attachment == ICE_PATH_CANCEL_SUBMISSION) {
        conn->ice_replacement = NULL;
        next->connection = NULL;
        next->attachment = ICE_PATH_UNATTACHED;
        wtf_ice_mark_closed(next);
    } else {
        next->attachment = ICE_PATH_PREPARED;
    }
    wtf_ice_wake(runtime);
    mtx_unlock(&runtime->lock);
    if (QUIC_FAILED(status)) {
        WTF_LOG_WARN(runtime->context, "ice", "Could not submit QUIC path validation (%s, 0x%x)",
                     wtf_result_to_string(ice_quic_result(status)), status);
    }
    wtf_connection_release(conn);
    wtf_ice_unref(next);
    return ice_quic_result(status);
}

wtf_result_t wtf_session_cancel_ice_migration(wtf_session_t* session, wtf_ice_t* next)
{
    if (!session || !session->connection || !next
        || session->connection->context != next->runtime->context) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    wtf_connection* conn = session->connection;
    struct wtf_ice_runtime* runtime = next->runtime;
    mtx_lock(&runtime->lock);
    if (conn->ice_replacement != next) {
        mtx_unlock(&runtime->lock);
        return WTF_ERROR_INVALID_STATE;
    }
    if (ice_path_submitting(next->attachment)) {
        next->attachment = ICE_PATH_CANCEL_SUBMISSION;
        wtf_ice_wake(runtime);
        mtx_unlock(&runtime->lock);
        return WTF_SUCCESS;
    }
    if (next->attachment == ICE_PATH_PREPARED) {
        conn->ice_replacement = NULL;
        next->connection = NULL;
        next->attachment = ICE_PATH_UNATTACHED;
        wtf_ice_mark_closed(next);
        mtx_unlock(&runtime->lock);
        return WTF_SUCCESS;
    }
    if (ice_path_probing(next->attachment)) {
        next->attachment = ICE_PATH_CANCEL_PROBE;
        wtf_ice_wake(runtime);
        mtx_unlock(&runtime->lock);
        return WTF_SUCCESS;
    }
    mtx_unlock(&runtime->lock);
    return WTF_ERROR_INVALID_STATE;
}

wtf_result_t wtf_session_get_ice_path(wtf_session_t* session, wtf_ice_pair_info_t* pair)
{
    if (!session || !pair) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    if (!ice_session_is_active(session)) {
        return WTF_ERROR_NOT_FOUND;
    }
    wtf_connection* conn = session->connection;
    if (!conn) {
        return WTF_ERROR_NOT_FOUND;
    }
    struct wtf_ice_runtime* runtime = wtf_ice_runtime_find(conn->context);
    if (!runtime) {
        return WTF_ERROR_NOT_FOUND;
    }
    mtx_lock(&runtime->lock);
    wtf_result_t result = WTF_ERROR_NOT_FOUND;
    if (conn->ice && conn->ice->state == WTF_ICE_COMPLETED) {
        *pair = conn->ice->pair;
        result = WTF_SUCCESS;
    }
    mtx_unlock(&runtime->lock);
    return result;
}

wtf_result_t wtf_session_get_local_interface(wtf_session_t* session, wtf_interface_info_t* info)
{
    if (!session || !info) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    if (!ice_session_is_active(session)) {
        return WTF_ERROR_INVALID_STATE;
    }
    wtf_connection* conn = session->connection;
    if (!conn) {
        return WTF_ERROR_INVALID_STATE;
    }
    struct wtf_ice_runtime* runtime = wtf_ice_runtime_find(conn->context);
    if (runtime) {
        mtx_lock(&runtime->lock);
        if (conn->ice) {
            *info = conn->ice->pair.local_interface;
            mtx_unlock(&runtime->lock);
            return WTF_SUCCESS;
        }
        mtx_unlock(&runtime->lock);
    }
    QUIC_ADDR address = {0};
    uint32_t size = sizeof(address);
    QUIC_STATUS status = wtf_connection_transport(conn, WTF_TRANSPORT_GET_PARAM,
                                                  QUIC_PARAM_CONN_LOCAL_ADDRESS, &size, &address);
    if (QUIC_FAILED(status)) {
        return ice_quic_result(status);
    }
    QUIC_ADDR scratch;
    wtf_ice_classify_interface(wtf_ice_normalize_address(&address, &scratch), info);
    return WTF_SUCCESS;
}
