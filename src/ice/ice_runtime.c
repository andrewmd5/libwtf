#ifdef __APPLE__
    #define _DARWIN_C_SOURCE
#elif defined(__linux__)
    #define _DEFAULT_SOURCE
#endif

#include "ice_internal.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

void wtf_ice_wake(struct wtf_ice_runtime* runtime)
{
    mtx_lock(&runtime->wake_lock);
    if (!runtime->wake_requested) {
        runtime->wake_requested = true;
        cnd_signal(&runtime->wake);
    }
    mtx_unlock(&runtime->wake_lock);
}

void wtf_ice_enqueue_event(struct wtf_ice_runtime* runtime, wtf_ice_t* ice, wtf_ice_event* event)
{
    event->ice = ice;
    wtf_ice_ref(ice);
    bool wake = runtime->first == NULL;
    *runtime->tail = event;
    runtime->tail = &event->next;
    if (wake) {
        wtf_ice_wake(runtime);
    }
}

#ifdef WTF_ENABLE_LOGGING
// External-mode libjuice runs synchronously under the current runtime's ICE lock.
// Only queue here. The worker releases that lock before calling the application logger.
static _Thread_local struct wtf_ice_runtime* ice_log_runtime;
static const wtf_log_level_t ice_log_levels[] = {
    [JUICE_LOG_LEVEL_VERBOSE] = WTF_LOG_LEVEL_TRACE,
    [JUICE_LOG_LEVEL_DEBUG] = WTF_LOG_LEVEL_DEBUG,
    [JUICE_LOG_LEVEL_INFO] = WTF_LOG_LEVEL_INFO,
    [JUICE_LOG_LEVEL_WARN] = WTF_LOG_LEVEL_WARN,
    [JUICE_LOG_LEVEL_ERROR] = WTF_LOG_LEVEL_ERROR,
    [JUICE_LOG_LEVEL_FATAL] = WTF_LOG_LEVEL_CRITICAL,
};
#endif

struct wtf_ice_runtime* wtf_ice_set_log_runtime(struct wtf_ice_runtime* runtime)
{
#ifdef WTF_ENABLE_LOGGING
    struct wtf_ice_runtime* previous = ice_log_runtime;
    ice_log_runtime = runtime;
    return previous;
#else
    (void)runtime;
    return NULL;
#endif
}

// These two functions provide the log backend for the private libjuice build.
bool juice_log_is_enabled(juice_log_level_t level)
{
#ifdef WTF_ENABLE_LOGGING
    return ice_log_runtime && (unsigned)level < JUICE_LOG_LEVEL_NONE
        && ice_log_runtime->pending_logs < WTF_ICE_PENDING_LOG_LIMIT
        && wtf_log_is_enabled(ice_log_runtime->context, ice_log_levels[level]);
#else
    (void)level;
    return false;
#endif
}

void juice_log_write(juice_log_level_t level, const char* file, int line, const char* format, ...)
{
#ifdef WTF_ENABLE_LOGGING
    if (!juice_log_is_enabled(level)) {
        return;
    }
    char message[1024];
    va_list args;
    va_start(args, format);
    int written = vsnprintf(message, sizeof(message), format, args);
    va_end(args);
    if (written < 0) {
        return;
    }
    size_t length = (size_t)written;
    if (length >= sizeof(message)) {
        length = sizeof(message) - 1;
    }
    wtf_ice_log_event* event = malloc(sizeof(*event) + length + 1);
    if (!event) {
        return;
    }
    *event = (wtf_ice_log_event) {.base = {.type = ICE_EVENT_LOG},
                                  .level = ice_log_levels[level],
                                  .file = file,
                                  .line = line};
    memcpy(event->message, message, length + 1);
    ++ice_log_runtime->pending_logs;
    wtf_ice_enqueue_event(ice_log_runtime, NULL, &event->base);
#else
    (void)level;
    (void)file;
    (void)line;
    (void)format;
#endif
}

wtf_result_t wtf_ice_emit_signal(wtf_ice_t* ice, wtf_ice_signal_type_t type, const char* value,
                                 const juice_external_candidate_t* candidate)
{
    size_t length = 0;
    if (value) {
        length = strnlen(value, JUICE_MAX_CANDIDATE_SDP_STRING_LEN + 1);
        if (length > JUICE_MAX_CANDIDATE_SDP_STRING_LEN) {
            return WTF_ERROR_BUFFER_TOO_SMALL;
        }
    }
    wtf_ice_signal_event* event = calloc(1, sizeof(*event) + length + 1);
    if (!event) {
        return WTF_ERROR_OUT_OF_MEMORY;
    }
    event->base.type = ICE_EVENT_SIGNAL;
    event->signal_type = type;
    if (candidate) {
        event->candidate = wtf_ice_candidate_from_juice(candidate);
    }
    if (value) {
        memcpy(event->value, value, length + 1);
    }
    wtf_ice_enqueue_event(ice->runtime, ice, &event->base);
    return WTF_SUCCESS;
}

void wtf_ice_set_state(wtf_ice_t* ice, wtf_ice_state_t state, wtf_result_t result,
                       const char* diagnostic)
{
    if (ice->state == state || ice_terminal(ice)) {
        return;
    }
    ice->state = state;
    if (state == WTF_ICE_FAILED) {
        ice->failure = result;
    } else if (!ice->config.on_state) {
        return;
    }
    wtf_ice_state_event* event = calloc(1, sizeof(*event));
    if (!event) {
        ++ice->runtime->dropped_events;
        wtf_ice_wake(ice->runtime);
        return;
    }
    event->base.type = ICE_EVENT_STATE;
    event->state = state;
    event->result = result;
    event->diagnostic = diagnostic;
    wtf_ice_enqueue_event(ice->runtime, ice, &event->base);
}

void wtf_ice_emit_gathering_state(wtf_ice_t* ice, wtf_ice_gathering_state_t state)
{
    if (!ice->config.on_gathering_state) {
        return;
    }
    wtf_ice_gathering_state_event* event = calloc(1, sizeof(*event));
    if (!event) {
        ++ice->runtime->dropped_events;
        wtf_ice_wake(ice->runtime);
        return;
    }
    event->base.type = ICE_EVENT_GATHERING_STATE;
    event->gathering_state = state;
    wtf_ice_enqueue_event(ice->runtime, ice, &event->base);
}

void wtf_ice_finish_gathering(wtf_ice_t* ice)
{
    if (ice->gathering == ICE_GATHERING_CANDIDATES) {
        ice->gathering = ICE_GATHERING_COMPLETE;
        wtf_ice_emit_gathering_state(ice, WTF_ICE_GATHERING_COMPLETE);
    }
}

void wtf_ice_fail(wtf_ice_t* ice, wtf_ice_failure_t reason, wtf_result_t result,
                  const char* diagnostic)
{
    if (!ice_terminal(ice)) {
        ice->failure_reason = reason;
        wtf_ice_set_state(ice, WTF_ICE_FAILED, result, diagnostic);
        wtf_ice_finish_gathering(ice);
    }
}

void wtf_ice_emit_gathering_error(wtf_ice_t* ice, const wtf_ice_gathering_error_t* error)
{
    if (!ice->config.on_gathering_error) {
        return;
    }
    wtf_ice_gathering_error_event* event = calloc(1, sizeof(*event));
    if (!event) {
        ++ice->runtime->dropped_events;
        wtf_ice_wake(ice->runtime);
        return;
    }
    event->base.type = ICE_EVENT_GATHERING_ERROR;
    event->gathering_error = *error;
    wtf_ice_enqueue_event(ice->runtime, ice, &event->base);
}

void wtf_ice_mark_closed(wtf_ice_t* ice)
{
    wtf_ice_remove_route(ice);
    if (!ice_terminal(ice)) {
        wtf_ice_set_state(ice, WTF_ICE_CLOSED, WTF_SUCCESS, NULL);
        wtf_ice_finish_gathering(ice);
    }
    wtf_ice_wake(ice->runtime);
}

static void ice_deliver(struct wtf_ice_runtime* runtime, wtf_ice_event* event)
{
#ifdef WTF_ENABLE_LOGGING
    if (event->type == ICE_EVENT_LOG) {
        wtf_ice_log_event* log_event = (wtf_ice_log_event*)event;
        wtf_context* context = runtime->context;
        if (wtf_log_is_enabled(context, log_event->level)) {
            context->log_callback(log_event->level, "ice", log_event->file, log_event->line,
                                  log_event->message, context->log_user_context);
        }
        free(event);
        return;
    }
#else
    (void)runtime;
#endif
    wtf_ice_t* ice = event->ice;
    if (event->type == ICE_EVENT_SIGNAL) {
        wtf_ice_signal_event* sig_event = (wtf_ice_signal_event*)event;
        wtf_ice_signal_t signal = {.type = sig_event->signal_type, .ufrag = ice->local_ufrag};
        if (signal.type == WTF_ICE_DESCRIPTION) {
            signal.password = ice->local_password;
        } else if (signal.type == WTF_ICE_CANDIDATE) {
            signal.candidate = sig_event->value;
            signal.candidate_info = &sig_event->candidate;
        }
        ice->config.on_signal(ice, &signal, ice->config.user_context);
    } else if (event->type == ICE_EVENT_GATHERING_STATE) {
        wtf_ice_gathering_state_event* state_event = (wtf_ice_gathering_state_event*)event;
        ice->config.on_gathering_state(ice, state_event->gathering_state, ice->config.user_context);
    } else if (event->type == ICE_EVENT_GATHERING_ERROR) {
        wtf_ice_gathering_error_event* err_event = (wtf_ice_gathering_error_event*)event;
        ice->config.on_gathering_error(ice, &err_event->gathering_error, ice->config.user_context);
    } else if (event->type == ICE_EVENT_STATE) {
        wtf_ice_state_event* state_event = (wtf_ice_state_event*)event;
        if (state_event->state == WTF_ICE_FAILED) {
            WTF_LOG_WARN(runtime->context, "ice", "Generation %u: %s (%s)", ice->generation_id,
                         state_event->diagnostic, wtf_result_to_string(state_event->result));
        }
        if (ice->config.on_state) {
            ice->config.on_state(ice, state_event->state, state_event->result,
                                 ice->config.user_context);
        }
    }
    wtf_ice_unref(ice);
    free(event);
}

static void ice_destroy_generation(struct wtf_ice_runtime* runtime, wtf_ice_t* ice)
{
    wtf_ice_binding* binding = ice->binding;
    wtf_connection* conn = ice->connection;
    bool shutdown = conn && conn->ice == ice;
    if (conn) {
        if (shutdown) {
            conn->ice = NULL;
        }
        if (conn->ice_replacement == ice) {
            conn->ice_replacement = NULL;
        }
        wtf_connection_add_ref(conn);
    }
    ice->connection = NULL;
    ice->attachment = ICE_PATH_UNATTACHED;
    wtf_ice_remove_route(ice);
    if (binding) {
        wtf_ice_binding_unregister_ufrag(binding, ice);
    }
    if (ice->agent) {
        ice->last_role = ice_role(ice);
        juice_external_get_stats(ice->agent, &ice->final_stats);
        juice_destroy(ice->agent);
        ice->agent = NULL;
    }
    if (binding) {
        if (ice->binding_prev) {
            *ice->binding_prev = ice->binding_next;
            if (ice->binding_next) {
                ice->binding_next->binding_prev = ice->binding_prev;
            }
            ice->binding_prev = NULL;
            ice->binding_next = NULL;
        }
        if (--binding->users == 0) {
            if (binding->prev) {
                *binding->prev = binding->next;
                if (binding->next) {
                    binding->next->prev = binding->prev;
                }
                binding->prev = NULL;
                binding->next = NULL;
            }
        } else {
            wtf_ice_binding_update_stun_limit(binding);
            binding = NULL;
        }
    }
    ice->binding = NULL;

    // Leave the generation registered until any listener has drained.
    mtx_unlock(&runtime->lock);
    if (shutdown) {
        wtf_connection_transport(conn, WTF_TRANSPORT_SHUTDOWN, 0, NULL, NULL);
    }
    if (conn) {
        wtf_connection_release(conn);
    }
    if (binding) {
        wtf_ice_release_binding(binding);
    }
    mtx_lock(&runtime->lock);
    if (ice->prev) {
        *ice->prev = ice->next;
        if (ice->next) {
            ice->next->prev = ice->prev;
        }
        ice->prev = NULL;
        ice->next = NULL;
    }
    cnd_broadcast(&runtime->drained);
    wtf_ice_unref(ice);  // Registry reference.
}

static int ice_worker(void* arg)
{
    struct wtf_ice_runtime* runtime = arg;
    unsigned reported_stun_drops = 0;
    mtx_lock(&runtime->lock);
    for (;;) {
        unsigned dropped_stun = atomic_load_explicit(&runtime->dropped_stun, memory_order_relaxed);
        if (dropped_stun != reported_stun_drops || runtime->dropped_events) {
            unsigned new_stun_drops = dropped_stun - reported_stun_drops;
            unsigned dropped_events = runtime->dropped_events;
            runtime->dropped_events = 0;
            mtx_unlock(&runtime->lock);
            if (new_stun_drops) {
                WTF_LOG_WARN(runtime->context, "ice",
                             "ICE discarded %u STUN packets under queue pressure", new_stun_drops);
                reported_stun_drops = dropped_stun;
            }
            if (dropped_events) {
                WTF_LOG_ERROR(runtime->context, "ice", "Could not queue %u ICE state notifications",
                              dropped_events);
            }
            mtx_lock(&runtime->lock);
        }
        if (runtime->first) {
            wtf_ice_event* event = runtime->first;
            runtime->first = event->next;
            if (!runtime->first) {
                runtime->tail = &runtime->first;
            }
#ifdef WTF_ENABLE_LOGGING
            if (event->type == ICE_EVENT_LOG) {
                --runtime->pending_logs;
            }
#endif
            mtx_unlock(&runtime->lock);
            ice_deliver(runtime, event);
            mtx_lock(&runtime->lock);
            continue;
        }

        wtf_ice_set_log_runtime(runtime);
        uint32_t wait_ms = 60000;
        for (wtf_ice_binding* binding = runtime->bindings; binding; binding = binding->next) {
            if (wtf_ice_pump_stun(binding)) {
                wait_ms = 0;
            }
        }
        uint64_t now = juice_external_now();
        wtf_ice_t* ice = runtime->agents;
        while (ice) {
            if (wtf_ice_process_migration(ice)) {
                now = juice_external_now();
                ice = runtime->agents;
                continue;
            }
            if (ice_terminal(ice) && !ice_gathering_blocked(ice->gathering)
                && ice->attachment != ICE_PATH_BINDING && !ice_path_submitting(ice->attachment)
                && !ice_path_probing(ice->attachment)) {
                ice_destroy_generation(runtime, ice);
                now = juice_external_now();
                ice = runtime->agents;
                continue;
            }
            if (ice->agent && !ice_terminal(ice)) {
                if (ice->check_deadline <= now) {
                    ice->check_deadline = juice_external_update(ice->agent);
                }
                if (ice->check_deadline <= now) {
                    wait_ms = 0;
                } else if (ice->check_deadline - now < wait_ms) {
                    wait_ms = (uint32_t)(ice->check_deadline - now);
                }
            }
            ice = ice->next;
        }
        wtf_ice_set_log_runtime(NULL);
        if (runtime->first) {
            continue;
        }
        if (runtime->state == ICE_RUNTIME_DRAINING && !runtime->agents) {
            break;
        }
        if (wait_ms == 0) {
            continue;
        }

        struct timespec end;
        timespec_get(&end, TIME_UTC);
        end.tv_sec += wait_ms / 1000;
        end.tv_nsec += (long)(wait_ms % 1000) * 1000000;
        if (end.tv_nsec >= 1000000000L) {
            ++end.tv_sec;
            end.tv_nsec -= 1000000000L;
        }
        mtx_unlock(&runtime->lock);
        mtx_lock(&runtime->wake_lock);
        if (!runtime->wake_requested) {
            cnd_timedwait(&runtime->wake, &runtime->wake_lock, &end);
        }
        runtime->wake_requested = false;
        mtx_unlock(&runtime->wake_lock);
        mtx_lock(&runtime->lock);
    }
    mtx_unlock(&runtime->lock);
    return 0;
}

struct wtf_ice_runtime* wtf_ice_runtime_find(wtf_context* context)
{
    return (
        struct wtf_ice_runtime*)atomic_load_explicit(&context->ice_runtime, memory_order_acquire);
}

wtf_result_t wtf_ice_runtime_get(wtf_context* context, struct wtf_ice_runtime** runtime)
{
    mtx_lock(&context->mutex);
    *runtime = wtf_ice_runtime_find(context);
    if (!*runtime) {
        struct wtf_ice_runtime* created = calloc(1, sizeof(*created));
        if (!created) {
            mtx_unlock(&context->mutex);
            return WTF_ERROR_OUT_OF_MEMORY;
        }
        uint32_t size = sizeof(created->quic);
        if (QUIC_FAILED(context->quic_api->GetParam(NULL, QUIC_PARAM_GLOBAL_WTF_ICE_API, &size,
                                                    &created->quic))) {
            free(created);
            mtx_unlock(&context->mutex);
            return WTF_ERROR_NOT_SUPPORTED;
        }
        created->context = context;
        created->tail = &created->first;
        atomic_init(&created->dropped_stun, 0);
        if (mtx_init(&created->lock, mtx_plain) != thrd_success) {
            free(created);
            mtx_unlock(&context->mutex);
            return WTF_ERROR_INTERNAL;
        }
        if (mtx_init(&created->wake_lock, mtx_plain) != thrd_success) {
            mtx_destroy(&created->lock);
            free(created);
            mtx_unlock(&context->mutex);
            return WTF_ERROR_INTERNAL;
        }
        if (cnd_init(&created->wake) != thrd_success) {
            mtx_destroy(&created->wake_lock);
            mtx_destroy(&created->lock);
            free(created);
            mtx_unlock(&context->mutex);
            return WTF_ERROR_INTERNAL;
        }
        if (cnd_init(&created->drained) != thrd_success) {
            cnd_destroy(&created->wake);
            mtx_destroy(&created->wake_lock);
            mtx_destroy(&created->lock);
            free(created);
            mtx_unlock(&context->mutex);
            return WTF_ERROR_INTERNAL;
        }
        if (thrd_create(&created->worker, ice_worker, created) != thrd_success) {
            cnd_destroy(&created->drained);
            cnd_destroy(&created->wake);
            mtx_destroy(&created->wake_lock);
            mtx_destroy(&created->lock);
            free(created);
            mtx_unlock(&context->mutex);
            return WTF_ERROR_INTERNAL;
        }
        atomic_store_explicit(&context->ice_runtime, (uintptr_t)created, memory_order_release);
        *runtime = created;
    }
    mtx_unlock(&context->mutex);
    return WTF_SUCCESS;
}

void wtf_ice_server_stop(wtf_server* server)
{
    struct wtf_ice_runtime* runtime = wtf_ice_runtime_find(server->context);
    if (!runtime) {
        return;
    }
    mtx_lock(&runtime->lock);
    for (;;) {
        bool pending = false;
        for (wtf_ice_t* ice = runtime->agents; ice; ice = ice->next) {
            if (ice->server == server) {
                wtf_ice_mark_closed(ice);
                pending = true;
            }
        }
        if (!pending) {
            break;
        }
        cnd_wait(&runtime->drained, &runtime->lock);
    }
    mtx_unlock(&runtime->lock);
}

void wtf_ice_runtime_destroy(wtf_context* context)
{
    struct wtf_ice_runtime* runtime = wtf_ice_runtime_find(context);
    if (!runtime) {
        return;
    }
    mtx_lock(&runtime->lock);
    runtime->state = ICE_RUNTIME_DRAINING;
    for (wtf_ice_t* ice = runtime->agents; ice; ice = ice->next) {
        wtf_ice_mark_closed(ice);
    }
    wtf_ice_wake(runtime);
    mtx_unlock(&runtime->lock);
    thrd_join(runtime->worker, NULL);
    cnd_destroy(&runtime->drained);
    cnd_destroy(&runtime->wake);
    mtx_destroy(&runtime->wake_lock);
    mtx_destroy(&runtime->lock);
    atomic_store_explicit(&context->ice_runtime, 0, memory_order_release);
    free(runtime);
}
