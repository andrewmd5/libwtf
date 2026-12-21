#ifdef __APPLE__
    #define _DARWIN_C_SOURCE
#elif defined(__linux__)
    #define _DEFAULT_SOURCE
#endif

#include "ice_internal.h"

#include <errno.h>
#include <limits.h>
#include <string.h>

void wtf_ice_ref(wtf_ice_t* ice)
{
    if (ice) {
        atomic_fetch_add_explicit(&ice->refs, 1, memory_order_relaxed);
    }
}

void wtf_ice_unref(wtf_ice_t* ice)
{
    if (!ice || atomic_fetch_sub_explicit(&ice->refs, 1, memory_order_acq_rel) != 1) {
        return;
    }
    free((char*)ice->config.bind_address);
    free((char*)ice->config.stun_host);
    free(ice);
}

static int ice_external_address(size_t index, struct sockaddr* address, size_t* length, void* ctx)
{
    wtf_ice_t* ice = ctx;
    if (index >= ice->local_count) {
        return 0;
    }
    const QUIC_ADDR* local = &ice->local_addresses[index].address;
    size_t size = ice_address_size(local);
    if (*length < size) {
        return -1;
    }
    memcpy(address, local, size);
    *length = size;
    return 1;
}

static int ice_send(const struct sockaddr* source, size_t source_len, const struct sockaddr* target,
                    size_t target_len, const char* data, size_t size, void* ctx)
{
    wtf_ice_t* ice = ctx;
    if (!source || source_len > sizeof(QUIC_ADDR) || target_len > sizeof(QUIC_ADDR)
        || size > UINT16_MAX) {
        return -EINVAL;
    }
    QUIC_ADDR local = {0}, remote = {0};
    memcpy(&local, source, source_len);
    memcpy(&remote, target, target_len);
    QUIC_STATUS status = ice->runtime->quic.Send(ice->binding->quic, &local, &remote,
                                                 (const uint8_t*)data, (uint16_t)size);
    if (QUIC_FAILED(status)) {
        return -EIO;
    }
    return (int)size;
}

static void ice_agent_candidate(const char* candidate, const juice_external_candidate_t* info,
                                void* ctx)
{
    wtf_ice_t* ice = ctx;
    if (ice->gathering == ICE_GATHERING_CANDIDATES
        && (ice->state == WTF_ICE_CHECKING || ice->state == WTF_ICE_CONNECTED)
        && strncmp(candidate, "a=", 2) == 0) {
        wtf_result_t result = wtf_ice_emit_signal(ice, WTF_ICE_CANDIDATE, candidate + 2, info);
        if (result != WTF_SUCCESS) {
            wtf_ice_fail(ice, WTF_ICE_FAILURE_INTERNAL, result,
                         "Could not queue local ICE candidate");
        }
    }
}

static void ice_agent_gathering_issue(
    juice_external_gathering_issue_t issue, const juice_external_endpoint_t* local,
    const juice_external_endpoint_t* server, uint16_t stun_code, void* ctx)
{
    wtf_ice_t* ice = ctx;
    if (ice->gathering != ICE_GATHERING_CANDIDATES || ice_terminal(ice)) {
        return;
    }
    wtf_ice_gathering_error_t error = {.local = wtf_ice_endpoint_from_juice(local),
                                       .server = wtf_ice_endpoint_from_juice(server),
                                       .stun_error_code = stun_code};
    switch (issue) {
        case JUICE_EXTERNAL_STUN_NO_BASE:
            error.issue = WTF_ICE_GATHERING_STUN_NO_BASE;
            error.result = WTF_ERROR_NOT_FOUND;
            break;
        case JUICE_EXTERNAL_STUN_SEND_FAILED:
            error.issue = WTF_ICE_GATHERING_STUN_SEND_FAILED;
            error.result = WTF_ERROR_CONNECTION_ABORTED;
            break;
        case JUICE_EXTERNAL_STUN_TIMEOUT:
            error.issue = WTF_ICE_GATHERING_STUN_TIMEOUT;
            error.result = WTF_ERROR_TIMEOUT;
            break;
        case JUICE_EXTERNAL_STUN_REJECTED:
            error.issue = WTF_ICE_GATHERING_STUN_REJECTED;
            error.result = WTF_ERROR_REJECTED;
            break;
        case JUICE_EXTERNAL_CANDIDATE_LIMIT:
            error.issue = WTF_ICE_GATHERING_CANDIDATE_LIMIT;
            error.result = WTF_ERROR_FLOW_CONTROL;
            wtf_ice_emit_gathering_error(ice, &error);
            return;
    }
    error.stun_host = ice->config.stun_host;
    error.stun_port = ice_stun_port(ice);
    wtf_ice_emit_gathering_error(ice, &error);
}

static void ice_agent_gathered(juice_agent_t* agent, void* ctx)
{
    (void)agent;
    wtf_ice_t* ice = ctx;
    if (ice->gathering != ICE_GATHERING_CANDIDATES) {
        return;
    }
    wtf_ice_finish_gathering(ice);
    if (!ice_terminal(ice)) {
        wtf_result_t result = wtf_ice_emit_signal(ice, WTF_ICE_END_OF_CANDIDATES, NULL, NULL);
        if (result != WTF_SUCCESS) {
            wtf_ice_fail(ice, WTF_ICE_FAILURE_INTERNAL, result,
                         "Could not queue end-of-candidates");
        }
    }
}

static void ice_nominate(wtf_ice_t* ice, juice_agent_t* agent)
{
    juice_external_pair_t selected;
    if (juice_external_selected_pair(agent, &selected) != JUICE_ERR_SUCCESS) {
        wtf_ice_fail(ice, WTF_ICE_FAILURE_INTERNAL, WTF_ERROR_INTERNAL,
                     "ICE agent did not report a valid nominated pair");
        return;
    }
    ice->path.Local = wtf_ice_quic_address_from_juice(&selected.base);
    ice->path.Remote = wtf_ice_quic_address_from_juice(&selected.remote.endpoint);
    wtf_result_t result = wtf_ice_add_route(ice);
    if (result != WTF_SUCCESS) {
        if (result == WTF_ERROR_REJECTED) {
            wtf_ice_fail(ice, WTF_ICE_FAILURE_ROUTE_CONFLICT, result,
                         "Nominated UDP endpoints are already in use on this binding");
        } else {
            wtf_ice_fail(ice, WTF_ICE_FAILURE_INTERNAL, result, "Could not allocate an ICE route");
        }
        return;
    }

    ice->pair = (wtf_ice_pair_info_t) {
        .generation = ice->generation_id,
        .role = ice_role(ice),
        .priority = selected.priority,
        .local_candidate = wtf_ice_candidate_from_juice(&selected.local),
        .remote_candidate = wtf_ice_candidate_from_juice(&selected.remote),
        .local_endpoint = wtf_ice_endpoint_from_juice(&selected.base),
        .remote_endpoint = wtf_ice_endpoint_from_juice(&selected.remote.endpoint)};
    bool classified = false;
    for (size_t i = 0; i < ice->local_count; ++i) {
        if (QuicAddrCompareIp(&ice->local_addresses[i].address, &ice->path.Local)) {
            ice->pair.local_interface = ice->local_addresses[i].interface_info;
            classified = true;
            break;
        }
    }
    if (!classified) {
        wtf_ice_classify_interface(&ice->path.Local, &ice->pair.local_interface);
    }
    wtf_ice_set_state(ice, WTF_ICE_COMPLETED, WTF_SUCCESS, NULL);
}

static void ice_agent_state(juice_agent_t* agent, juice_state_t state, void* ctx)
{
    wtf_ice_t* ice = ctx;
    if (state == JUICE_STATE_CONNECTED && ice->state == WTF_ICE_CHECKING) {
        wtf_ice_set_state(ice, WTF_ICE_CONNECTED, WTF_SUCCESS, NULL);
    } else if (state == JUICE_STATE_COMPLETED
               && (ice->state == WTF_ICE_CHECKING || ice->state == WTF_ICE_CONNECTED)) {
        ice_nominate(ice, agent);
    } else if (state == JUICE_STATE_FAILED) {
        wtf_ice_remove_route(ice);
        if (ice->state == WTF_ICE_COMPLETED) {
            wtf_ice_fail(ice, WTF_ICE_FAILURE_CONSENT_EXPIRED, WTF_ERROR_CONNECTION_ABORTED,
                         "ICE consent expired on the nominated path");
        } else {
            wtf_ice_fail(ice, WTF_ICE_FAILURE_CHECKLIST_EXHAUSTED, WTF_ERROR_CONNECTION_ABORTED,
                         "ICE connectivity checks failed before nomination");
        }
    }
}

wtf_result_t wtf_ice_create(wtf_context_t* context, const wtf_ice_config_t* config, wtf_ice_t** out)
{
    if (!out) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    *out = NULL;
    if (!context || !config || !config->on_signal
        || (config->role != WTF_ICE_CONTROLLED && config->role != WTF_ICE_CONTROLLING)
        || (config->socket_mode != WTF_ICE_PER_PEER_SOCKET
            && config->socket_mode != WTF_ICE_SHARED_SOCKET)
        || config->port_min > config->port_max || (!config->port_min && config->port_max)
        || (config->socket_mode == WTF_ICE_SHARED_SOCKET
            && (!config->port_min || config->port_min != config->port_max))
        || config->interface_rule_count > WTF_INTERFACE_LOOPBACK + 1
        || (config->interface_rule_count && !config->interface_rules)) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    wtf_ice_interface_preference_t preferences[WTF_INTERFACE_LOOPBACK + 1] = {0};
    unsigned int seen_interfaces = 0;
    for (size_t i = 0; i < config->interface_rule_count; ++i) {
        const wtf_ice_interface_rule_t* rule = &config->interface_rules[i];
        if ((unsigned int)rule->type > WTF_INTERFACE_LOOPBACK
            || (unsigned int)rule->preference > WTF_ICE_INTERFACE_EXCLUDE
            || (seen_interfaces & (1u << rule->type))) {
            return WTF_ERROR_INVALID_PARAMETER;
        }
        preferences[rule->type] = rule->preference;
        seen_interfaces |= 1u << rule->type;
    }

    struct wtf_ice_runtime* runtime;
    wtf_result_t result = wtf_ice_runtime_get(context, &runtime);
    if (result != WTF_SUCCESS) {
        return result;
    }

    wtf_ice_t* ice = calloc(1, sizeof(*ice));
    if (!ice) {
        return WTF_ERROR_OUT_OF_MEMORY;
    }
    atomic_init(&ice->refs, 1);
    ice->state = WTF_ICE_NEW;
    ice->last_role = config->role;
    ice->final_stats.last_rtt_ms = UINT64_MAX;
    ice->final_stats.consent_age_ms = UINT64_MAX;
    ice->runtime = runtime;
    ice->config = *config;
    ice->config.interface_rules = NULL;
    memcpy(ice->interface_preferences, preferences, sizeof(preferences));
    if (config->bind_address) {
        ice->config.bind_address = wtf_strdup(config->bind_address);
    }
    if (config->stun_host) {
        ice->config.stun_host = wtf_strdup(config->stun_host);
    }
    if ((config->bind_address && !ice->config.bind_address)
        || (config->stun_host && !ice->config.stun_host)) {
        wtf_ice_unref(ice);
        return WTF_ERROR_OUT_OF_MEMORY;
    }
    mtx_lock(&runtime->lock);
    if (runtime->state == ICE_RUNTIME_DRAINING) {
        mtx_unlock(&runtime->lock);
        wtf_ice_unref(ice);
        return WTF_ERROR_INVALID_STATE;
    }
    ice->generation_id = ++runtime->next_generation_id;
    wtf_ice_ref(ice);
    ice->next = runtime->agents;
    if (runtime->agents) {
        runtime->agents->prev = &ice->next;
    }
    ice->prev = &runtime->agents;
    runtime->agents = ice;
    mtx_unlock(&runtime->lock);
    *out = ice;
    return WTF_SUCCESS;
}

wtf_result_t wtf_ice_start(wtf_ice_t* ice)
{
    if (!ice) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    struct wtf_ice_runtime* runtime = ice->runtime;
    mtx_lock(&runtime->lock);
    if (ice->state != WTF_ICE_NEW) {
        mtx_unlock(&runtime->lock);
        return WTF_ERROR_INVALID_STATE;
    }

    wtf_ice_set_state(ice, WTF_ICE_CHECKING, WTF_SUCCESS, NULL);
    wtf_ice_emit_gathering_state(ice, WTF_ICE_GATHERING_ACTIVE);
    struct wtf_ice_runtime* previous_log = wtf_ice_set_log_runtime(NULL);
    juice_external_stun_targets_t* stun_targets = NULL;
    int stun_resolution = JUICE_ERR_SUCCESS;
    if (ice->config.stun_host) {
        ice->gathering = ICE_GATHERING_RESOLVING_STUN;
        mtx_unlock(&runtime->lock);
        stun_resolution = juice_external_resolve_stun(ice->config.stun_host, ice->config.stun_port,
                                                      &stun_targets);
        mtx_lock(&runtime->lock);
    }
    // Report DNS failure through the existing libwtf diagnostic after releasing the lock.
    wtf_ice_set_log_runtime(runtime);
    ice->gathering = ICE_GATHERING_CANDIDATES;
    wtf_result_t result = WTF_SUCCESS;
    if (ice_terminal(ice)) {
        result = WTF_ERROR_INVALID_STATE;
        wtf_ice_finish_gathering(ice);
        goto done;
    }
    if (stun_resolution != JUICE_ERR_SUCCESS) {
        wtf_ice_gathering_error_t error = {.issue = WTF_ICE_GATHERING_STUN_RESOLUTION_FAILED,
                                           .result = WTF_ERROR_NOT_FOUND,
                                           .stun_host = ice->config.stun_host,
                                           .stun_port = ice_stun_port(ice)};
        if (stun_resolution == JUICE_ERR_FAILED) {
            error.result = WTF_ERROR_OUT_OF_MEMORY;
        }
        wtf_ice_emit_gathering_error(ice, &error);
    }
    if (!ice->binding) {
        result = wtf_ice_open_binding(ice);
        ice->gathering = ICE_GATHERING_CANDIDATES;
        if (ice_terminal(ice)) {
            result = WTF_ERROR_INVALID_STATE;
            wtf_ice_finish_gathering(ice);
            goto done;
        }
    }
    if (result != WTF_SUCCESS) {
        wtf_ice_fail(ice, WTF_ICE_FAILURE_BINDING, result,
                     "Could not open the ICE UDP binding or listener");
    } else {
        QUIC_ADDR fixed_source = ice->fixed_source;
        QUIC_ADDR binding_address = ice->binding->address;
        wtf_ice_interface_preference_t preferences[WTF_INTERFACE_LOOPBACK + 1];
        memcpy(preferences, ice->interface_preferences, sizeof(preferences));
        ice_local_gather_ctx gather = {.count = 0,
                                       .port = QuicAddrGetPort(&binding_address),
                                       .apply_rules = ice->config.interface_rule_count != 0,
                                       .preferences = preferences};
        ice->gathering = ICE_GATHERING_ENUMERATING;
        wtf_ice_set_log_runtime(NULL);
        mtx_unlock(&runtime->lock);
        wtf_ice_gather_local_addresses(&fixed_source, &binding_address, &gather);
        mtx_lock(&runtime->lock);
        wtf_ice_set_log_runtime(runtime);
        ice->gathering = ICE_GATHERING_CANDIDATES;
        if (ice_terminal(ice)) {
            result = WTF_ERROR_INVALID_STATE;
            wtf_ice_finish_gathering(ice);
            goto done;
        }
        if (!gather.count) {
            wtf_ice_fail(ice, WTF_ICE_FAILURE_NO_LOCAL_CANDIDATES, WTF_ERROR_NOT_FOUND,
                         "No usable local ICE candidate addresses");
            goto done;
        }
        memcpy(ice->local_addresses, gather.candidates,
               gather.count * sizeof(*ice->local_addresses));
        ice->local_count = gather.count;
        juice_config_t config = {
            .concurrency_mode = JUICE_CONCURRENCY_MODE_EXTERNAL,
            .stun_server_port = ice->config.stun_port,
            .cb_state_changed = ice_agent_state,
            .cb_gathering_done = ice_agent_gathered,
            .user_ptr = ice,
            .external_send = ice_send,
            .external_address = ice_external_address,
            .external_candidate = ice_agent_candidate,
            .external_gathering_issue = ice_agent_gathering_issue,
            .external_pair_limit = ice->config.max_candidate_pairs,
            .external_base_count = ice->local_count};
        if (stun_targets) {
            config.stun_server_host = ice->config.stun_host;
        }
        ice->agent = juice_create(&config);
        const char* ufrag;
        const char* password;
        if (!ice->agent) {
            wtf_ice_fail(ice, WTF_ICE_FAILURE_INTERNAL, WTF_ERROR_OUT_OF_MEMORY,
                         "Could not allocate an ICE agent");
        } else if (juice_set_controlling(ice->agent, ice->config.role == WTF_ICE_CONTROLLING)
                   || juice_external_local_credentials(ice->agent, &ufrag, &password)) {
            wtf_ice_fail(ice, WTF_ICE_FAILURE_INTERNAL, WTF_ERROR_INTERNAL,
                         "Could not configure the ICE agent");
        } else {
            memcpy(ice->local_ufrag, ufrag, strlen(ufrag) + 1);
            memcpy(ice->local_password, password, strlen(password) + 1);
            wtf_ice_binding_register_ufrag(ice->binding, ice);
            result = wtf_ice_emit_signal(ice, WTF_ICE_DESCRIPTION, NULL, NULL);
            if (result != WTF_SUCCESS) {
                wtf_ice_fail(ice, WTF_ICE_FAILURE_INTERNAL, result,
                             "Could not queue the ICE description");
            } else if (juice_external_gather(ice->agent, stun_targets) != JUICE_ERR_SUCCESS) {
                wtf_ice_fail(ice, WTF_ICE_FAILURE_INTERNAL, WTF_ERROR_INTERNAL,
                             "Could not gather ICE candidates");
            }
        }
    }

done:
    juice_external_free_stun_targets(stun_targets);
    if (ice->state == WTF_ICE_FAILED) {
        result = ice->failure;
    }
    wtf_ice_wake(runtime);
    wtf_ice_set_log_runtime(previous_log);
    mtx_unlock(&runtime->lock);
    if (stun_resolution != JUICE_ERR_SUCCESS) {
        WTF_LOG_WARN(runtime->context, "ice",
                     "Generation %u could not resolve its STUN endpoint (status %d)",
                     ice->generation_id, stun_resolution);
    }
    return result;
}

static bool ice_valid_credential(const char* credential, size_t minimum)
{
    if (!credential) {
        return false;
    }
    size_t n = strnlen(credential, 257);
    if (n < minimum || n > 256) {
        return false;
    }
    for (const char* p = credential; *p; ++p) {
        unsigned char c = (unsigned char)*p;
        if (!(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9')
            && c != '+' && c != '/') {
            return false;
        }
    }
    return true;
}

wtf_result_t wtf_ice_apply_remote_signal(wtf_ice_t* ice, const wtf_ice_signal_t* signal)
{
    if (!ice || !signal || !ice_valid_credential(signal->ufrag, 4)) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    struct wtf_ice_runtime* runtime = ice->runtime;
    mtx_lock(&runtime->lock);
    struct wtf_ice_runtime* previous_log = wtf_ice_set_log_runtime(runtime);
    wtf_result_t result = WTF_ERROR_INVALID_STATE;
    if (!ice->agent || ice_terminal(ice)) {
        goto done;
    }

    if (signal->type == WTF_ICE_DESCRIPTION) {
        if (ice->signaling != ICE_REMOTE_WAITING_DESCRIPTION) {
            goto done;
        }
        if (!ice_valid_credential(signal->password, 22)) {
            result = WTF_ERROR_INVALID_PARAMETER;
            goto done;
        }
        if (juice_external_remote_credentials(ice->agent, signal->ufrag, signal->password)
            == JUICE_ERR_SUCCESS) {
            memcpy(ice->remote_ufrag, signal->ufrag, strlen(signal->ufrag) + 1);
            ice->signaling = ICE_REMOTE_TRICKLING;
            result = WTF_SUCCESS;
        } else {
            result = WTF_ERROR_REJECTED;
        }
    } else if (strcmp(signal->ufrag, ice->remote_ufrag) == 0) {
        if (signal->type == WTF_ICE_CANDIDATE) {
            if (ice->signaling == ICE_REMOTE_COMPLETE || ice->state == WTF_ICE_COMPLETED) {
                result = WTF_SUCCESS;  // RFC 8838 §14 ignores late candidates.
            } else {
                switch (juice_add_remote_candidate(ice->agent, signal->candidate)) {
                    case JUICE_ERR_SUCCESS:
                        result = WTF_SUCCESS;
                        break;
                    case JUICE_ERR_INVALID:
                        result = WTF_ERROR_INVALID_PARAMETER;
                        break;
                    default:
                        result = WTF_ERROR_REJECTED;
                        break;
                }
            }
        } else if (signal->type == WTF_ICE_END_OF_CANDIDATES) {
            if (ice->signaling == ICE_REMOTE_COMPLETE
                || juice_set_remote_gathering_done(ice->agent) == JUICE_ERR_SUCCESS) {
                ice->signaling = ICE_REMOTE_COMPLETE;
                result = WTF_SUCCESS;
            } else {
                result = WTF_ERROR_REJECTED;
            }
        } else {
            result = WTF_ERROR_INVALID_PARAMETER;
        }
    }

done:
    if (result == WTF_SUCCESS) {
        ice->check_deadline = 0;
        wtf_ice_wake(runtime);
    }
    wtf_ice_set_log_runtime(previous_log);
    mtx_unlock(&runtime->lock);
    return result;
}

void wtf_ice_close(wtf_ice_t* ice)
{
    if (ice) {
        mtx_lock(&ice->runtime->lock);
        wtf_ice_mark_closed(ice);
        mtx_unlock(&ice->runtime->lock);
    }
}

wtf_result_t wtf_ice_parse_candidate(const char* candidate, wtf_ice_candidate_t* info)
{
    juice_external_candidate_t parsed;
    if (!info || juice_external_parse_candidate(candidate, &parsed) != JUICE_ERR_SUCCESS) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    *info = wtf_ice_candidate_from_juice(&parsed);
    return WTF_SUCCESS;
}

wtf_result_t wtf_ice_get_status(wtf_ice_t* ice, wtf_ice_status_t* status)
{
    if (!ice || !status) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    mtx_lock(&ice->runtime->lock);
    wtf_ice_gathering_state_t gathering = WTF_ICE_GATHERING_NEW;
    if (ice->gathering == ICE_GATHERING_COMPLETE) {
        gathering = WTF_ICE_GATHERING_COMPLETE;
    } else if (ice->gathering != ICE_GATHERING_IDLE) {
        gathering = WTF_ICE_GATHERING_ACTIVE;
    }
    *status = (wtf_ice_status_t) {.generation = ice->generation_id,
                                  .role = ice_role(ice),
                                  .state = ice->state,
                                  .gathering = gathering,
                                  .failure = ice->failure_reason,
                                  .result = ice->failure};
    mtx_unlock(&ice->runtime->lock);
    return WTF_SUCCESS;
}

wtf_result_t wtf_ice_get_nominated_pair(wtf_ice_t* ice, wtf_ice_pair_info_t* pair)
{
    if (!ice || !pair) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    mtx_lock(&ice->runtime->lock);
    wtf_result_t result = WTF_ERROR_NOT_FOUND;
    if (ice->state == WTF_ICE_COMPLETED) {
        *pair = ice->pair;
        result = WTF_SUCCESS;
    }
    mtx_unlock(&ice->runtime->lock);
    return result;
}

static uint64_t ice_stat_microseconds(uint64_t milliseconds)
{
    if (milliseconds == UINT64_MAX) {
        return WTF_ICE_STAT_UNAVAILABLE;
    }
    return milliseconds * UINT64_C(1000);
}

wtf_result_t wtf_ice_get_stats(wtf_ice_t* ice, wtf_ice_stats_t* stats)
{
    if (!ice || !stats) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    mtx_lock(&ice->runtime->lock);
    juice_external_stats_t measured = ice->final_stats;
    if (ice->agent) {
        juice_external_get_stats(ice->agent, &measured);
    }
    mtx_unlock(&ice->runtime->lock);
    *stats = (wtf_ice_stats_t) {
        .checks_sent = measured.checks_sent,
        .check_responses_received = measured.check_responses_received,
        .consent_requests_sent = measured.consent_requests_sent,
        .consent_responses_received = measured.consent_responses_received,
        .last_rtt_us = ice_stat_microseconds(measured.last_rtt_ms),
        .consent_age_us = ice_stat_microseconds(measured.consent_age_ms)};
    return WTF_SUCCESS;
}

wtf_result_t wtf_ice_get_local_interface(wtf_ice_t* ice, wtf_interface_info_t* info)
{
    if (!ice || !info) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    mtx_lock(&ice->runtime->lock);
    bool ready = ice->state == WTF_ICE_COMPLETED;
    if (ready) {
        *info = ice->pair.local_interface;
    }
    mtx_unlock(&ice->runtime->lock);
    if (!ready) {
        return WTF_ERROR_INVALID_STATE;
    }
    return WTF_SUCCESS;
}
