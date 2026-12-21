#ifdef __APPLE__
    #define _DARWIN_C_SOURCE
#elif defined(__linux__)
    #define _DEFAULT_SOURCE
#endif

#include "ice.h"

#include <errno.h>
#include <juice/juice.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <time.h>

#include "conn.h"
#include "log.h"
#include "utils.h"

#ifndef _WIN32
    #include <arpa/inet.h>
#endif

#define WTF_ICE_MAX_LOCAL_ADDRESSES 32
#define WTF_ICE_FAST_ROUTES 2
#define WTF_ICE_PENDING_STUN_PER_AGENT 64u
#define WTF_ICE_PENDING_STUN_MAX 1024u
#define WTF_ICE_STUN_BATCH_LIMIT 16u
#define WTF_ICE_STUN_POOL_LIMIT 8u
#define WTF_ICE_STUN_POOL_BYTES 256u
#define WTF_ICE_PENDING_LOG_LIMIT 64

typedef struct {
    QUIC_ADDR local;
    QUIC_ADDR remote;
} ice_route_key;

static inline uint64_t ice_route_hash(ice_route_key key)
{
    return vt_hash_integer(((uint64_t)QuicAddrHash(&key.local) << 32) | QuicAddrHash(&key.remote));
}

static inline bool ice_route_equal(ice_route_key left, ice_route_key right)
{
    return QuicAddrCompare(&left.local, &right.local)
        && QuicAddrCompare(&left.remote, &right.remote);
}

#define NAME ice_route_map
#define KEY_TY ice_route_key
#define VAL_TY wtf_ice_t*
#define HASH_FN ice_route_hash
#define CMPR_FN ice_route_equal
#include "verstable.h"

#define NAME ice_ufrag_map
#define KEY_TY const char*
#define VAL_TY wtf_ice_t*
#include "verstable.h"

typedef struct {
    atomic_uint_least64_t words[5];
} ice_fast_route;

typedef enum {
    ICE_PATH_UNATTACHED,
    ICE_PATH_BINDING,
    ICE_PATH_ACTIVE,
    ICE_PATH_PREPARED,
    ICE_PATH_SUBMITTING,
    ICE_PATH_CANCEL_SUBMISSION,
    ICE_PATH_PROBING,
    ICE_PATH_CANCEL_PROBE
} ice_path_state;

typedef enum {
    ICE_REMOTE_WAITING_DESCRIPTION,
    ICE_REMOTE_TRICKLING,
    ICE_REMOTE_COMPLETE
} ice_remote_state;

typedef enum {
    ICE_RUNTIME_RUNNING,
    ICE_RUNTIME_DRAINING
} ice_runtime_state;

typedef enum {
    ICE_GATHERING_IDLE,
    ICE_GATHERING_RESOLVING_STUN,
    ICE_GATHERING_OPENING_BINDING,
    ICE_GATHERING_ENUMERATING,
    ICE_GATHERING_CANDIDATES,
    ICE_GATHERING_COMPLETE
} ice_gathering_state;

typedef enum {
    ICE_EVENT_SIGNAL,
    ICE_EVENT_STATE,
    ICE_EVENT_GATHERING_STATE,
    ICE_EVENT_GATHERING_ERROR,
    ICE_EVENT_LOG
} ice_event_type;

typedef struct wtf_ice_event {
    struct wtf_ice_event* next;
    wtf_ice_t* ice;
    ice_event_type type;
} wtf_ice_event;

typedef struct {
    wtf_ice_event base;
    wtf_ice_signal_type_t signal_type;
    wtf_ice_candidate_t candidate;
    char value[];
} wtf_ice_signal_event;

typedef struct {
    wtf_ice_event base;
    wtf_ice_state_t state;
    wtf_result_t result;
    const char* diagnostic;
} wtf_ice_state_event;

typedef struct {
    wtf_ice_event base;
    wtf_ice_gathering_state_t gathering_state;
} wtf_ice_gathering_state_event;

typedef struct {
    wtf_ice_event base;
    wtf_ice_gathering_error_t gathering_error;
} wtf_ice_gathering_error_event;

#ifdef WTF_ENABLE_LOGGING
typedef struct {
    wtf_ice_event base;
    wtf_log_level_t level;
    const char* file;
    int line;
    char message[];
} wtf_ice_log_event;
#endif

typedef struct wtf_ice_packet {
    struct wtf_ice_packet* next;
    QUIC_ADDR local;
    QUIC_ADDR remote;
    uint32_t length;
    uint32_t capacity;
    uint8_t bytes[];
} wtf_ice_packet;

WTF_STATIC_ASSERT(offsetof(wtf_ice_packet, bytes) % 8 == 0,
                  "wtf_ice_packet.bytes must be 8-byte aligned for STUN attribute reads");

typedef struct {
    QUIC_ADDR address;
    wtf_ice_interface_preference_t preference;
    wtf_interface_info_t interface_info;
} ice_local_candidate;

struct wtf_ice_binding {
    wtf_ice_binding* next;
    wtf_ice_binding** prev;
    struct wtf_ice_runtime* runtime;
    wtf_server* server;
    QUIC_WTF_ICE_BINDING quic;
    HQUIC listener;
    QUIC_ADDR address;
    QUIC_ADDR configured_address;
    size_t users;
    size_t active_agents;
    wtf_ice_socket_mode_t socket_mode;
    wtf_ice_t* agents;
    ice_ufrag_map ufrags;
    atomic_uint route_seq;
    atomic_size_t fast_route_count;
    ice_fast_route fast_routes[WTF_ICE_FAST_ROUTES];
    mtx_t routes_lock;
    ice_route_map routes;
    mtx_t packets_lock;
    wtf_ice_packet* first_packet;
    wtf_ice_packet** packet_tail;
    wtf_ice_packet* free_packets;
    unsigned free_packet_count;
    atomic_uint packet_count;
    atomic_uint stun_limit;
};

struct wtf_ice_runtime {
    wtf_context* context;
    mtx_t lock;
    mtx_t wake_lock;
    cnd_t wake;
    cnd_t drained;
    bool wake_requested;
    thrd_t worker;
    ice_runtime_state state;
    atomic_uint dropped_stun;
    unsigned dropped_events;
    unsigned next_generation_id;
    uint16_t next_port;
#ifdef WTF_ENABLE_LOGGING
    unsigned pending_logs;
#endif
    QUIC_WTF_ICE_API quic;
    wtf_ice_t* agents;
    wtf_ice_binding* bindings;
    wtf_ice_event* first;
    wtf_ice_event** tail;
};

struct wtf_ice {
    atomic_uint refs;
    unsigned generation_id;
    struct wtf_ice_runtime* runtime;
    wtf_ice_t* next;
    wtf_ice_t** prev;
    wtf_ice_t* binding_next;
    wtf_ice_t** binding_prev;
    wtf_ice_config_t config;
    juice_agent_t* agent;
    wtf_server* server;
    wtf_connection* connection;  // Protected by runtime->lock.
    wtf_ice_binding* binding;
    QUIC_WTF_ICE_PATH path;
    QUIC_ADDR fixed_source;  // A replacement on the server continues using its original base.
    ice_local_candidate local_addresses[WTF_ICE_MAX_LOCAL_ADDRESSES];
    wtf_ice_interface_preference_t interface_preferences[WTF_INTERFACE_LOOPBACK + 1];
    size_t local_count;
    char local_ufrag[257];
    char local_password[257];
    char remote_ufrag[257];
    uint64_t check_deadline;
    wtf_ice_state_t state;
    wtf_result_t failure;
    wtf_ice_failure_t failure_reason;
    wtf_ice_role_t last_role;
    wtf_ice_pair_info_t pair;
    juice_external_stats_t final_stats;
    QUIC_STATUS migration_result;
    ice_path_state attachment;
    ice_remote_state signaling;
    ice_gathering_state gathering;
};

static bool ice_terminal(const wtf_ice_t* ice)
{
    return ice->state == WTF_ICE_FAILED || ice->state == WTF_ICE_CLOSED;
}

static bool ice_path_probing(ice_path_state attachment)
{
    return attachment == ICE_PATH_PROBING || attachment == ICE_PATH_CANCEL_PROBE;
}

static bool ice_path_submitting(ice_path_state attachment)
{
    return attachment == ICE_PATH_SUBMITTING || attachment == ICE_PATH_CANCEL_SUBMISSION;
}

static bool ice_gathering_blocked(ice_gathering_state gathering)
{
    return gathering == ICE_GATHERING_RESOLVING_STUN
        || gathering == ICE_GATHERING_OPENING_BINDING
        || gathering == ICE_GATHERING_ENUMERATING;
}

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

static wtf_result_t ice_quic_result(QUIC_STATUS status)
{
    if (status == QUIC_STATUS_ADDRESS_IN_USE) {
        return WTF_ERROR_ADDRESS_IN_USE;
    }
    if (status == QUIC_STATUS_INVALID_STATE) {
        return WTF_ERROR_INVALID_STATE;
    }
    if (status == QUIC_STATUS_CONNECTION_TIMEOUT) {
        return WTF_ERROR_TIMEOUT;
    }
    return wtf_quic_status_to_result(status);
}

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

static void ice_wake(struct wtf_ice_runtime* runtime)
{
    mtx_lock(&runtime->wake_lock);
    if (!runtime->wake_requested) {
        runtime->wake_requested = true;
        cnd_signal(&runtime->wake);
    }
    mtx_unlock(&runtime->wake_lock);
}

static void ice_enqueue(struct wtf_ice_runtime* runtime, wtf_ice_t* ice, wtf_ice_event* event)
{
    event->ice = ice;
    wtf_ice_ref(ice);
    bool wake = runtime->first == NULL;
    *runtime->tail = event;
    runtime->tail = &event->next;
    if (wake) {
        ice_wake(runtime);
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

static inline struct wtf_ice_runtime* ice_set_log_runtime(struct wtf_ice_runtime* runtime)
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
    ice_enqueue(ice_log_runtime, NULL, &event->base);
#else
    (void)level;
    (void)file;
    (void)line;
    (void)format;
#endif
}

static wtf_ice_endpoint_t ice_endpoint(const juice_external_endpoint_t* source)
{
    wtf_ice_endpoint_t endpoint = {0};
    if (source->family == AF_INET) {
        endpoint.family = WTF_ICE_ADDRESS_IPV4;
    } else if (source->family == AF_INET6) {
        endpoint.family = WTF_ICE_ADDRESS_IPV6;
        endpoint.scope_id = source->scope_id;
    } else {
        return endpoint;
    }
    memcpy(endpoint.address, source->address, sizeof(endpoint.address));
    endpoint.port = source->port;
    return endpoint;
}

static QUIC_ADDR ice_quic_address(const juice_external_endpoint_t* endpoint)
{
    QUIC_ADDR address = {0};
    if (endpoint->family == AF_INET) {
        QuicAddrSetFamily(&address, QUIC_ADDRESS_FAMILY_INET);
        memcpy(&address.Ipv4.sin_addr, endpoint->address, 4);
    } else if (endpoint->family == AF_INET6) {
        QuicAddrSetFamily(&address, QUIC_ADDRESS_FAMILY_INET6);
        memcpy(&address.Ipv6.sin6_addr, endpoint->address, 16);
        address.Ipv6.sin6_scope_id = endpoint->scope_id;
    } else {
        return address;
    }
    QuicAddrSetPort(&address, endpoint->port);
    return address;
}

static wtf_ice_candidate_t ice_candidate(const juice_external_candidate_t* source)
{
    static const wtf_ice_candidate_type_t types[] = {
        [JUICE_EXTERNAL_CANDIDATE_UNKNOWN] = WTF_ICE_CANDIDATE_UNKNOWN,
        [JUICE_EXTERNAL_CANDIDATE_HOST] = WTF_ICE_CANDIDATE_HOST,
        [JUICE_EXTERNAL_CANDIDATE_SRFLX] = WTF_ICE_CANDIDATE_SERVER_REFLEXIVE,
        [JUICE_EXTERNAL_CANDIDATE_PRFLX] = WTF_ICE_CANDIDATE_PEER_REFLEXIVE,
    };
    wtf_ice_candidate_t candidate = {.type = types[source->type],
                                     .priority = source->priority,
                                     .endpoint = ice_endpoint(&source->endpoint),
                                     .related = ice_endpoint(&source->related)};
    memcpy(candidate.foundation, source->foundation, sizeof(candidate.foundation));
    return candidate;
}

static wtf_ice_role_t ice_role(const wtf_ice_t* ice)
{
    if (!ice->agent) {
        return ice->last_role;
    }
    if (juice_external_is_controlling(ice->agent)) {
        return WTF_ICE_CONTROLLING;
    }
    return WTF_ICE_CONTROLLED;
}

static wtf_result_t ice_emit_signal(wtf_ice_t* ice, wtf_ice_signal_type_t type, const char* value,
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
        event->candidate = ice_candidate(candidate);
    }
    if (value) {
        memcpy(event->value, value, length + 1);
    }
    ice_enqueue(ice->runtime, ice, &event->base);
    return WTF_SUCCESS;
}

static void ice_set_state(wtf_ice_t* ice, wtf_ice_state_t state, wtf_result_t result,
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
        ice_wake(ice->runtime);
        return;
    }
    event->base.type = ICE_EVENT_STATE;
    event->state = state;
    event->result = result;
    event->diagnostic = diagnostic;
    ice_enqueue(ice->runtime, ice, &event->base);
}

static void ice_emit_gathering_state(wtf_ice_t* ice, wtf_ice_gathering_state_t state)
{
    if (!ice->config.on_gathering_state) {
        return;
    }
    wtf_ice_gathering_state_event* event = calloc(1, sizeof(*event));
    if (!event) {
        ++ice->runtime->dropped_events;
        ice_wake(ice->runtime);
        return;
    }
    event->base.type = ICE_EVENT_GATHERING_STATE;
    event->gathering_state = state;
    ice_enqueue(ice->runtime, ice, &event->base);
}

static void ice_finish_gathering(wtf_ice_t* ice)
{
    if (ice->gathering == ICE_GATHERING_CANDIDATES) {
        ice->gathering = ICE_GATHERING_COMPLETE;
        ice_emit_gathering_state(ice, WTF_ICE_GATHERING_COMPLETE);
    }
}

static void ice_fail(wtf_ice_t* ice, wtf_ice_failure_t reason, wtf_result_t result,
                     const char* diagnostic)
{
    if (!ice_terminal(ice)) {
        ice->failure_reason = reason;
        ice_set_state(ice, WTF_ICE_FAILED, result, diagnostic);
        ice_finish_gathering(ice);
    }
}

static void ice_emit_gathering_error(wtf_ice_t* ice, const wtf_ice_gathering_error_t* error)
{
    if (!ice->config.on_gathering_error) {
        return;
    }
    wtf_ice_gathering_error_event* event = calloc(1, sizeof(*event));
    if (!event) {
        ++ice->runtime->dropped_events;
        ice_wake(ice->runtime);
        return;
    }
    event->base.type = ICE_EVENT_GATHERING_ERROR;
    event->gathering_error = *error;
    ice_enqueue(ice->runtime, ice, &event->base);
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

static const QUIC_ADDR* ice_normalize_address(const QUIC_ADDR* address, QUIC_ADDR* scratch)
{
    if (QuicAddrGetFamily(address) == QUIC_ADDRESS_FAMILY_INET6
        && IN6_IS_ADDR_V4MAPPED(&address->Ipv6.sin6_addr)) {
        memset(scratch, 0, sizeof(*scratch));
        QuicAddrSetFamily(scratch, QUIC_ADDRESS_FAMILY_INET);
        scratch->Ipv4.sin_port = address->Ipv6.sin6_port;
        memcpy(&scratch->Ipv4.sin_addr, &address->Ipv6.sin6_addr.s6_addr[12], 4);
        return scratch;
    }
    return address;
}

static void ice_pack_addr(const QUIC_ADDR* addr, uint16_t* family_out, uint16_t* port_out,
                          uint64_t ip_out[2])
{
    uint16_t family = (uint16_t)QuicAddrGetFamily(addr);
    if (family == QUIC_ADDRESS_FAMILY_INET6 && IN6_IS_ADDR_V4MAPPED(&addr->Ipv6.sin6_addr)) {
        uint32_t v4 = 0;
        memcpy(&v4, &addr->Ipv6.sin6_addr.s6_addr[12], 4);
        *family_out = (uint16_t)QUIC_ADDRESS_FAMILY_INET;
        *port_out = addr->Ipv6.sin6_port;
        ip_out[0] = v4;
        ip_out[1] = 0;
    } else if (family == QUIC_ADDRESS_FAMILY_INET) {
        uint32_t v4 = 0;
        memcpy(&v4, &addr->Ipv4.sin_addr, 4);
        *family_out = family;
        *port_out = addr->Ipv4.sin_port;
        ip_out[0] = v4;
        ip_out[1] = 0;
    } else if (family == QUIC_ADDRESS_FAMILY_INET6) {
        *family_out = family;
        *port_out = addr->Ipv6.sin6_port;
        memcpy(&ip_out[0], &addr->Ipv6.sin6_addr.s6_addr[0], 8);
        memcpy(&ip_out[1], &addr->Ipv6.sin6_addr.s6_addr[8], 8);
    } else {
        *family_out = family;
        *port_out = 0;
        ip_out[0] = 0;
        ip_out[1] = 0;
    }
}

static void ice_pack_route(const QUIC_ADDR* local, const QUIC_ADDR* remote, uint64_t words[5])
{
    uint16_t lf = 0, lp = 0, rf = 0, rp = 0;
    uint64_t lip[2], rip[2];
    ice_pack_addr(local, &lf, &lp, lip);
    ice_pack_addr(remote, &rf, &rp, rip);
    words[0] = ((uint64_t)lf << 48) | ((uint64_t)lp << 32) | ((uint64_t)rf << 16) | (uint64_t)rp;
    words[1] = lip[0];
    words[2] = lip[1];
    words[3] = rip[0];
    words[4] = rip[1];
}

// Rebuild the lock-free fast-path cache from binding->routes under binding->routes_lock.
static void ice_sync_fast_routes(wtf_ice_binding* binding)
{
    unsigned seq = atomic_load_explicit(&binding->route_seq, memory_order_relaxed);
    atomic_store_explicit(&binding->route_seq, seq + 1u, memory_order_relaxed);
    atomic_thread_fence(memory_order_release);

    size_t count = ice_route_map_size(&binding->routes);
    if (count <= WTF_ICE_FAST_ROUTES) {
        size_t idx = 0;
        for (ice_route_map_itr it = ice_route_map_first(&binding->routes);
             !ice_route_map_is_end(it) && idx < WTF_ICE_FAST_ROUTES;
             it = ice_route_map_next(it), ++idx) {
            uint64_t words[5];
            ice_pack_route(&it.data->key.local, &it.data->key.remote, words);
            for (size_t w = 0; w < 5; ++w) {
                atomic_store_explicit(&binding->fast_routes[idx].words[w], words[w],
                                      memory_order_relaxed);
            }
        }
    }
    atomic_store_explicit(&binding->fast_route_count, count, memory_order_relaxed);
    atomic_store_explicit(&binding->route_seq, seq + 2u, memory_order_release);
}

// Returns 1 if matched, 0 if absent, or -1 to fall back to routes_lock + hash map.
static int ice_fast_route_lookup(wtf_ice_binding* binding, const QUIC_ADDR* local,
                                 const QUIC_ADDR* remote)
{
    unsigned seq1 = atomic_load_explicit(&binding->route_seq, memory_order_acquire);
    if (seq1 & 1u) {
        return -1;
    }
    size_t count = atomic_load_explicit(&binding->fast_route_count, memory_order_relaxed);
    if (count > WTF_ICE_FAST_ROUTES) {
        return -1;
    }
    bool matched = false;
    if (count > 0) {
        uint64_t needle[5];
        ice_pack_route(local, remote, needle);
        for (size_t i = 0; i < count; ++i) {
            uint64_t w0 = atomic_load_explicit(&binding->fast_routes[i].words[0],
                                               memory_order_relaxed);
            uint64_t w1 = atomic_load_explicit(&binding->fast_routes[i].words[1],
                                               memory_order_relaxed);
            uint64_t w2 = atomic_load_explicit(&binding->fast_routes[i].words[2],
                                               memory_order_relaxed);
            uint64_t w3 = atomic_load_explicit(&binding->fast_routes[i].words[3],
                                               memory_order_relaxed);
            uint64_t w4 = atomic_load_explicit(&binding->fast_routes[i].words[4],
                                               memory_order_relaxed);
            if (w0 == needle[0] && w1 == needle[1] && w2 == needle[2] && w3 == needle[3]
                && w4 == needle[4]) {
                matched = true;
                break;
            }
        }
    }
    atomic_thread_fence(memory_order_acquire);
    unsigned seq2 = atomic_load_explicit(&binding->route_seq, memory_order_relaxed);
    if (seq1 != seq2) {
        return -1;
    }
    return matched ? 1 : 0;
}

static wtf_ice_t* ice_find_route(const wtf_ice_binding* binding, ice_route_key key)
{
    ice_route_map_itr entry = ice_route_map_get(&binding->routes, key);
    if (ice_route_map_is_end(entry)) {
        return NULL;
    }
    return entry.data->val;
}

static wtf_result_t ice_add_route(wtf_ice_t* ice)
{
    wtf_ice_binding* binding = ice->binding;
    mtx_lock(&binding->routes_lock);
    ice_route_key key = {.local = ice->path.Local, .remote = ice->path.Remote};
    ice_route_map_itr entry = ice_route_map_get_or_insert(&binding->routes, key, ice);
    if (ice_route_map_is_end(entry)) {
        mtx_unlock(&binding->routes_lock);
        return WTF_ERROR_OUT_OF_MEMORY;
    }
    if (entry.data->val != ice) {
        mtx_unlock(&binding->routes_lock);
        return WTF_ERROR_REJECTED;
    }
    ice_sync_fast_routes(binding);
    ice->path.Binding = binding->quic;
    mtx_unlock(&binding->routes_lock);
    return WTF_SUCCESS;
}

static void ice_remove_route(wtf_ice_t* ice)
{
    if (!ice->path.Binding) {
        return;
    }
    wtf_ice_binding* binding = ice->binding;
    mtx_lock(&binding->routes_lock);
    ice_route_key key = {.local = ice->path.Local, .remote = ice->path.Remote};
    ice_route_map_erase(&binding->routes, key);
    ice_sync_fast_routes(binding);
    ice->path.Binding = NULL;
    mtx_unlock(&binding->routes_lock);
}

static void ice_binding_update_stun_limit(wtf_ice_binding* binding)
{
    size_t limit = binding->users * (size_t)WTF_ICE_PENDING_STUN_PER_AGENT;
    if (limit < WTF_ICE_PENDING_STUN_PER_AGENT) {
        limit = WTF_ICE_PENDING_STUN_PER_AGENT;
    } else if (limit > WTF_ICE_PENDING_STUN_MAX) {
        limit = WTF_ICE_PENDING_STUN_MAX;
    }
    atomic_store_explicit(&binding->stun_limit, (unsigned)limit, memory_order_relaxed);
}

static void ice_binding_register_ufrag(wtf_ice_binding* binding, wtf_ice_t* ice)
{
    if (!binding || !ice->local_ufrag[0]) {
        return;
    }
    ++binding->active_agents;
    (void)ice_ufrag_map_get_or_insert(&binding->ufrags, ice->local_ufrag, ice);
}

static void ice_binding_unregister_ufrag(wtf_ice_binding* binding, wtf_ice_t* ice)
{
    if (!binding || !ice->local_ufrag[0]) {
        return;
    }
    --binding->active_agents;
    ice_ufrag_map_itr entry = ice_ufrag_map_get(&binding->ufrags, ice->local_ufrag);
    if (!ice_ufrag_map_is_end(entry) && entry.data->val == ice) {
        ice_ufrag_map_erase_itr(&binding->ufrags, entry);
    }
}

static BOOLEAN QUIC_API ice_receive(void* context, const QUIC_ADDR* local, const QUIC_ADDR* remote,
                                    const uint8_t* data, uint16_t length, BOOLEAN stun)
{
    wtf_ice_binding* binding = context;
    if (!stun) {
        int fast = ice_fast_route_lookup(binding, local, remote);
        if (fast >= 0) {
            return fast != 0;
        }
        QUIC_ADDR local_scratch, remote_scratch;
        ice_route_key key = {.local = *ice_normalize_address(local, &local_scratch),
                             .remote = *ice_normalize_address(remote, &remote_scratch)};
        mtx_lock(&binding->routes_lock);
        BOOLEAN allowed = ice_find_route(binding, key) != NULL;
        mtx_unlock(&binding->routes_lock);
        return allowed;
    }

    // Use a bounded control queue. The datapath never waits on the ICE lock
    // or invokes application code while it owns a MsQuic binding lock.
    unsigned limit = atomic_load_explicit(&binding->stun_limit, memory_order_relaxed);
    mtx_lock(&binding->packets_lock);
    unsigned queued = atomic_load_explicit(&binding->packet_count, memory_order_relaxed);
    if (queued < limit) {
        wtf_ice_packet* packet = NULL;
        if (length <= WTF_ICE_STUN_POOL_BYTES && binding->free_packets) {
            packet = binding->free_packets;
            binding->free_packets = packet->next;
            --binding->free_packet_count;
        } else {
            uint32_t capacity = length <= WTF_ICE_STUN_POOL_BYTES ? WTF_ICE_STUN_POOL_BYTES
                                                                  : (uint32_t)length;
            packet = malloc(sizeof(*packet) + capacity);
            if (packet) {
                packet->capacity = capacity;
            }
        }
        if (packet) {
            QUIC_ADDR local_scratch, remote_scratch;
            packet->next = NULL;
            packet->local = *ice_normalize_address(local, &local_scratch);
            packet->remote = *ice_normalize_address(remote, &remote_scratch);
            packet->length = length;
            memcpy(packet->bytes, data, length);
            *binding->packet_tail = packet;
            binding->packet_tail = &packet->next;
            atomic_store_explicit(&binding->packet_count, queued + 1u, memory_order_release);
            mtx_unlock(&binding->packets_lock);
            if (queued == 0) {
                ice_wake(binding->runtime);
            }
            return FALSE;
        }
    }
    mtx_unlock(&binding->packets_lock);
    if (atomic_fetch_add_explicit(&binding->runtime->dropped_stun, 1, memory_order_relaxed) == 0) {
        ice_wake(binding->runtime);
    }
    return FALSE;
}

typedef struct {
    wtf_ice_binding* binding;
    wtf_ice_t* target;
    bool fallback;
} ice_stun_dispatch_ctx;

static bool ice_extract_stun_request_ufrag(const uint8_t* bytes, uint32_t length, char out[257])
{
    if (length < 20 || bytes[0] != 0x00 || bytes[1] != 0x01) {
        return false;
    }
    uint32_t msg_len = ((uint32_t)bytes[2] << 8) | bytes[3];
    uint32_t end = 20u + msg_len;
    if (end > length) {
        return false;
    }
    uint32_t offset = 20u;
    while (offset + 4u <= end) {
        uint16_t attr_type = (uint16_t)(((uint16_t)bytes[offset] << 8) | bytes[offset + 1]);
        uint16_t attr_len = (uint16_t)(((uint16_t)bytes[offset + 2] << 8) | bytes[offset + 3]);
        offset += 4u;
        if (attr_len > end - offset) {
            return false;
        }
        if (attr_type == 0x0006u) {
            const uint8_t* colon = memchr(bytes + offset, ':', attr_len);
            if (!colon) {
                return false;
            }
            size_t ufrag_len = (size_t)(colon - (bytes + offset));
            if (ufrag_len == 0 || ufrag_len > 256) {
                return false;
            }
            memcpy(out, bytes + offset, ufrag_len);
            out[ufrag_len] = '\0';
            return true;
        }
        uint32_t padded = ((uint32_t)attr_len + 3u) & ~3u;
        if (padded > end - offset) {
            return false;
        }
        offset += padded;
    }
    return false;
}

static void ice_dispatch_stun(juice_external_packet_t* parsed, void* context)
{
    ice_stun_dispatch_ctx* dispatch = context;
    if (dispatch->target) {
        wtf_ice_t* ice = dispatch->target;
        if (ice->agent && !ice_terminal(ice)
            && juice_external_receive(ice->agent, parsed) == JUICE_ERR_SUCCESS) {
            ice->check_deadline = 0;
            return;
        }
        if (!dispatch->fallback) {
            return;
        }
    }
    wtf_ice_binding* binding = dispatch->binding;
    for (wtf_ice_t* ice = binding->agents; ice; ice = ice->binding_next) {
        if (ice == dispatch->target || !ice->agent || ice_terminal(ice)) {
            continue;
        }
        if (juice_external_receive(ice->agent, parsed) == JUICE_ERR_SUCCESS) {
            ice->check_deadline = 0;
            return;
        }
    }
}

static size_t ice_address_size(const QUIC_ADDR* address)
{
    if (QuicAddrGetFamily(address) == QUIC_ADDRESS_FAMILY_INET) {
        return sizeof(address->Ipv4);
    }
    return sizeof(address->Ipv6);
}

static bool ice_pump_stun(wtf_ice_binding* binding)
{
    if (atomic_load_explicit(&binding->packet_count, memory_order_acquire) == 0) {
        return false;
    }
    mtx_lock(&binding->packets_lock);
    wtf_ice_packet* batch = binding->first_packet;
    wtf_ice_packet* batch_tail = NULL;
    unsigned popped = 0;
    while (binding->first_packet && popped < WTF_ICE_STUN_BATCH_LIMIT) {
        batch_tail = binding->first_packet;
        binding->first_packet = batch_tail->next;
        ++popped;
    }
    if (batch_tail) {
        batch_tail->next = NULL;
    }
    if (!binding->first_packet) {
        binding->packet_tail = &binding->first_packet;
    }
    if (popped) {
        atomic_fetch_sub_explicit(&binding->packet_count, popped, memory_order_release);
    }
    bool more = binding->first_packet != NULL;
    mtx_unlock(&binding->packets_lock);
    if (!batch) {
        return false;
    }

    wtf_ice_packet* recycled = NULL;
    unsigned recycled_count = 0;
    while (batch) {
        wtf_ice_packet* packet = batch;
        batch = packet->next;

        if (binding->active_agents > 0) {
            bool decode = true;
            ice_stun_dispatch_ctx dispatch = {.binding = binding, .target = NULL, .fallback = true};
            if (binding->users == 1) {
                dispatch.target = binding->agents;
                dispatch.fallback = false;
            } else {
                char ufrag[257];
                if (ice_extract_stun_request_ufrag(packet->bytes, packet->length, ufrag)) {
                    bool all_indexed = ice_ufrag_map_size(&binding->ufrags)
                        == binding->active_agents;
                    ice_ufrag_map_itr entry = ice_ufrag_map_get(&binding->ufrags, ufrag);
                    if (!ice_ufrag_map_is_end(entry)) {
                        dispatch.target = entry.data->val;
                        dispatch.fallback = !all_indexed;
                    } else if (all_indexed) {
                        decode = false;
                    }
                }
            }
            if (decode) {
                // Malformed or unrelated STUN is an expected network input and is dropped.
                juice_external_decode((const struct sockaddr*)&packet->remote,
                                      ice_address_size(&packet->remote),
                                      (const struct sockaddr*)&packet->local,
                                      ice_address_size(&packet->local), (char*)packet->bytes,
                                      packet->length, ice_dispatch_stun, &dispatch);
            }
        }

        if (packet->capacity == WTF_ICE_STUN_POOL_BYTES
            && recycled_count < WTF_ICE_STUN_POOL_LIMIT) {
            packet->next = recycled;
            recycled = packet;
            ++recycled_count;
        } else {
            free(packet);
        }
    }

    if (recycled) {
        mtx_lock(&binding->packets_lock);
        while (recycled && binding->free_packet_count < WTF_ICE_STUN_POOL_LIMIT) {
            wtf_ice_packet* packet = recycled;
            recycled = packet->next;
            packet->next = binding->free_packets;
            binding->free_packets = packet;
            ++binding->free_packet_count;
        }
        mtx_unlock(&binding->packets_lock);
        while (recycled) {
            wtf_ice_packet* packet = recycled;
            recycled = packet->next;
            free(packet);
        }
    }
    return more;
}

bool wtf_ice_is_usable_local_address(const QUIC_ADDR* address)
{
    if (!address) {
        return false;
    }
    QUIC_ADDR scratch;
    const QUIC_ADDR* value = ice_normalize_address(address, &scratch);
    if (QuicAddrIsWildCard(value)) {
        return false;
    }
    if (QuicAddrGetFamily(value) == QUIC_ADDRESS_FAMILY_INET) {
        uint32_t ip = ntohl(value->Ipv4.sin_addr.s_addr);
        return (ip >> 24) != 127 && (ip >> 16) != 0xa9fe && (ip >> 28) != 0xe
            && ip != 0xffffffffu;
    }
    if (QuicAddrGetFamily(value) == QUIC_ADDRESS_FAMILY_INET6) {
        const struct in6_addr* ip = &value->Ipv6.sin6_addr;
        return !IN6_IS_ADDR_LOOPBACK(ip) && !IN6_IS_ADDR_LINKLOCAL(ip)
            && !IN6_IS_ADDR_MULTICAST(ip);
    }
    return false;
}

typedef struct {
    ice_local_candidate candidates[WTF_ICE_MAX_LOCAL_ADDRESSES];
    size_t count;
    uint16_t port;
    bool apply_rules;
    const wtf_ice_interface_preference_t* preferences;
} ice_local_gather_ctx;

static void ice_collect_local_address(ice_local_gather_ctx* gather, const struct sockaddr* address,
                                      const wtf_interface_info_t* preclassified)
{
    if (!address || gather->count == WTF_ICE_MAX_LOCAL_ADDRESSES) {
        return;
    }
    QUIC_ADDR raw = {0};
    if (address->sa_family == AF_INET) {
        memcpy(&raw, address, sizeof(raw.Ipv4));
    } else if (address->sa_family == AF_INET6) {
        memcpy(&raw, address, sizeof(raw.Ipv6));
    } else {
        return;
    }

    QUIC_ADDR scratch;
    QUIC_ADDR value = *ice_normalize_address(&raw, &scratch);
    if (!wtf_ice_is_usable_local_address(&value)) {
        return;
    }
    QuicAddrSetPort(&value, gather->port);
    for (size_t i = 0; i < gather->count; ++i) {
        if (QuicAddrCompare(&value, &gather->candidates[i].address)) {
            return;
        }
    }

    wtf_interface_info_t interface_info = {0};
    if (preclassified) {
        interface_info = *preclassified;
    } else {
        wtf_ice_classify_interface(&value, &interface_info);
    }
    wtf_ice_interface_preference_t preference = WTF_ICE_INTERFACE_DEFAULT;
    if (gather->apply_rules) {
        preference = gather->preferences[interface_info.type];
        if (preference == WTF_ICE_INTERFACE_EXCLUDE) {
            return;
        }
    }
    gather->candidates[gather->count++] = (ice_local_candidate) {
        .address = value, .preference = preference, .interface_info = interface_info};
}

static void ice_enumerate_local_cb(const struct sockaddr* address,
                                   const wtf_interface_info_t* info, void* context)
{
    ice_collect_local_address(context, address, info);
}

static void ice_order_local_candidates(ice_local_candidate* candidates, size_t total)
{
    // RFC 8421 §4. Interleave families within each interface preference group.
    static const wtf_ice_interface_preference_t preferences[] = {
        WTF_ICE_INTERFACE_PREFER, WTF_ICE_INTERFACE_DEFAULT, WTF_ICE_INTERFACE_AVOID};
    ice_local_candidate ordered[WTF_ICE_MAX_LOCAL_ADDRESSES];
    size_t count = 0;
    for (size_t group = 0; group < sizeof(preferences) / sizeof(preferences[0]); ++group) {
        size_t ipv6 = 0, ipv4 = 0;
        while (ipv6 < total || ipv4 < total) {
            while (ipv6 < total) {
                ice_local_candidate candidate = candidates[ipv6++];
                if (candidate.preference == preferences[group]
                    && QuicAddrGetFamily(&candidate.address) == QUIC_ADDRESS_FAMILY_INET6) {
                    ordered[count++] = candidate;
                    break;
                }
            }
            while (ipv4 < total) {
                ice_local_candidate candidate = candidates[ipv4++];
                if (candidate.preference == preferences[group]
                    && QuicAddrGetFamily(&candidate.address) == QUIC_ADDRESS_FAMILY_INET) {
                    ordered[count++] = candidate;
                    break;
                }
            }
        }
    }
    memcpy(candidates, ordered, count * sizeof(*ordered));
}

static void ice_gather_local_addresses(const QUIC_ADDR* fixed_source,
                                       const QUIC_ADDR* binding_address,
                                       ice_local_gather_ctx* gather)
{
    if (QuicAddrGetFamily(fixed_source)) {
        ice_collect_local_address(gather, (const struct sockaddr*)fixed_source, NULL);
    } else if (!QuicAddrIsWildCard(binding_address)) {
        ice_collect_local_address(gather, (const struct sockaddr*)binding_address, NULL);
    } else {
        wtf_ice_enumerate_local_addresses(true, ice_enumerate_local_cb, gather);
    }
    ice_order_local_candidates(gather->candidates, gather->count);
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
        wtf_result_t result = ice_emit_signal(ice, WTF_ICE_CANDIDATE, candidate + 2, info);
        if (result != WTF_SUCCESS) {
            ice_fail(ice, WTF_ICE_FAILURE_INTERNAL, result, "Could not queue local ICE candidate");
        }
    }
}

static uint16_t ice_stun_port(const wtf_ice_t* ice)
{
    if (ice->config.stun_port) {
        return ice->config.stun_port;
    }
    return 3478;
}

static void ice_agent_gathering_issue(
    juice_external_gathering_issue_t issue, const juice_external_endpoint_t* local,
    const juice_external_endpoint_t* server, uint16_t stun_code, void* ctx)
{
    wtf_ice_t* ice = ctx;
    if (ice->gathering != ICE_GATHERING_CANDIDATES || ice_terminal(ice)) {
        return;
    }
    wtf_ice_gathering_error_t error = {
        .local = ice_endpoint(local), .server = ice_endpoint(server), .stun_error_code = stun_code};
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
            ice_emit_gathering_error(ice, &error);
            return;
    }
    error.stun_host = ice->config.stun_host;
    error.stun_port = ice_stun_port(ice);
    ice_emit_gathering_error(ice, &error);
}

static void ice_agent_gathered(juice_agent_t* agent, void* ctx)
{
    (void)agent;
    wtf_ice_t* ice = ctx;
    if (ice->gathering != ICE_GATHERING_CANDIDATES) {
        return;
    }
    ice_finish_gathering(ice);
    if (!ice_terminal(ice)) {
        wtf_result_t result = ice_emit_signal(ice, WTF_ICE_END_OF_CANDIDATES, NULL, NULL);
        if (result != WTF_SUCCESS) {
            ice_fail(ice, WTF_ICE_FAILURE_INTERNAL, result, "Could not queue end-of-candidates");
        }
    }
}

static void ice_nominate(wtf_ice_t* ice, juice_agent_t* agent)
{
    juice_external_pair_t selected;
    if (juice_external_selected_pair(agent, &selected) != JUICE_ERR_SUCCESS) {
        ice_fail(ice, WTF_ICE_FAILURE_INTERNAL, WTF_ERROR_INTERNAL,
                 "ICE agent did not report a valid nominated pair");
        return;
    }
    ice->path.Local = ice_quic_address(&selected.base);
    ice->path.Remote = ice_quic_address(&selected.remote.endpoint);
    wtf_result_t result = ice_add_route(ice);
    if (result != WTF_SUCCESS) {
        if (result == WTF_ERROR_REJECTED) {
            ice_fail(ice, WTF_ICE_FAILURE_ROUTE_CONFLICT, result,
                     "Nominated UDP endpoints are already in use on this binding");
        } else {
            ice_fail(ice, WTF_ICE_FAILURE_INTERNAL, result, "Could not allocate an ICE route");
        }
        return;
    }

    ice->pair = (wtf_ice_pair_info_t) {
        .generation = ice->generation_id,
        .role = ice_role(ice),
        .priority = selected.priority,
        .local_candidate = ice_candidate(&selected.local),
        .remote_candidate = ice_candidate(&selected.remote),
        .local_endpoint = ice_endpoint(&selected.base),
        .remote_endpoint = ice_endpoint(&selected.remote.endpoint)};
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
    ice_set_state(ice, WTF_ICE_COMPLETED, WTF_SUCCESS, NULL);
}

static void ice_agent_state(juice_agent_t* agent, juice_state_t state, void* ctx)
{
    wtf_ice_t* ice = ctx;
    if (state == JUICE_STATE_CONNECTED && ice->state == WTF_ICE_CHECKING) {
        ice_set_state(ice, WTF_ICE_CONNECTED, WTF_SUCCESS, NULL);
    } else if (state == JUICE_STATE_COMPLETED
               && (ice->state == WTF_ICE_CHECKING || ice->state == WTF_ICE_CONNECTED)) {
        ice_nominate(ice, agent);
    } else if (state == JUICE_STATE_FAILED) {
        ice_remove_route(ice);
        if (ice->state == WTF_ICE_COMPLETED) {
            ice_fail(ice, WTF_ICE_FAILURE_CONSENT_EXPIRED, WTF_ERROR_CONNECTION_ABORTED,
                     "ICE consent expired on the nominated path");
        } else {
            ice_fail(ice, WTF_ICE_FAILURE_CHECKLIST_EXHAUSTED, WTF_ERROR_CONNECTION_ABORTED,
                     "ICE connectivity checks failed before nomination");
        }
    }
}

static void ice_release_binding(wtf_ice_binding* binding)
{
    if (binding->listener) {
        binding->runtime->context->quic_api->ListenerClose(binding->listener);
    }
    binding->runtime->quic.Close(binding->quic);
    while (binding->first_packet) {
        wtf_ice_packet* packet = binding->first_packet;
        binding->first_packet = packet->next;
        free(packet);
    }
    while (binding->free_packets) {
        wtf_ice_packet* packet = binding->free_packets;
        binding->free_packets = packet->next;
        free(packet);
    }
    ice_ufrag_map_cleanup(&binding->ufrags);
    ice_route_map_cleanup(&binding->routes);
    mtx_destroy(&binding->routes_lock);
    mtx_destroy(&binding->packets_lock);
    free(binding);
}

static void ice_use_binding(wtf_ice_t* ice, wtf_ice_binding* binding)
{
    ice->binding = binding;
    ice->binding_next = binding->agents;
    if (binding->agents) {
        binding->agents->binding_prev = &ice->binding_next;
    }
    ice->binding_prev = &binding->agents;
    binding->agents = ice;
    ++binding->users;
    ice_binding_update_stun_limit(binding);
}

static wtf_result_t ice_open_binding(wtf_ice_t* ice)
{
    struct wtf_ice_runtime* runtime = ice->runtime;
    QUIC_ADDR local = {0};
    if (ice->config.bind_address) {
        if (!QuicAddrFromString(ice->config.bind_address, 0, &local)) {
            return WTF_ERROR_INVALID_PARAMETER;
        }
    } else {
        QuicAddrSetFamily(&local, QUIC_ADDRESS_FAMILY_INET6);
    }

    wtf_ice_socket_mode_t socket_mode = ice->config.socket_mode;
    uint16_t port_min = ice->config.port_min;
    uint16_t port_max = ice->config.port_max;
    wtf_server* server = ice->server;

    if (socket_mode == WTF_ICE_SHARED_SOCKET) {
        QuicAddrSetPort(&local, port_min);
        for (wtf_ice_binding* it = runtime->bindings; it; it = it->next) {
            if (it->socket_mode == WTF_ICE_SHARED_SOCKET && it->server == server
                && QuicAddrCompare(&it->configured_address, &local)) {
                ice_use_binding(ice, it);
                return WTF_SUCCESS;
            }
        }
    }

    wtf_ice_binding* binding = calloc(1, sizeof(*binding));
    if (!binding) {
        return WTF_ERROR_OUT_OF_MEMORY;
    }
    if (mtx_init(&binding->routes_lock, mtx_plain) != thrd_success) {
        free(binding);
        return WTF_ERROR_INTERNAL;
    }
    if (mtx_init(&binding->packets_lock, mtx_plain) != thrd_success) {
        mtx_destroy(&binding->routes_lock);
        free(binding);
        return WTF_ERROR_INTERNAL;
    }
    atomic_init(&binding->route_seq, 0);
    atomic_init(&binding->fast_route_count, 0);
    for (size_t i = 0; i < WTF_ICE_FAST_ROUTES; ++i) {
        for (size_t w = 0; w < 5; ++w) {
            atomic_init(&binding->fast_routes[i].words[w], 0);
        }
    }
    atomic_init(&binding->packet_count, 0);
    atomic_init(&binding->stun_limit, WTF_ICE_PENDING_STUN_PER_AGENT);
    ice_route_map_init(&binding->routes);
    ice_ufrag_map_init(&binding->ufrags);
    binding->runtime = runtime;
    binding->packet_tail = &binding->first_packet;
    binding->server = server;
    binding->configured_address = local;
    binding->socket_mode = socket_mode;

    uint32_t span = (uint32_t)port_max - (uint32_t)port_min + 1u;
    uint32_t start_offset = 0;
    if (span > 1u) {
        if (runtime->next_port >= port_min && runtime->next_port <= port_max) {
            start_offset = (uint32_t)(runtime->next_port - port_min);
        }
        runtime->next_port = (uint16_t)(port_min + ((start_offset + 1u) % span));
    }

    // Open sockets and MsQuic listeners outside runtime->lock to avoid inverting locks
    // with MsQuic worker callbacks (and ListenerClose waiting on MsQuic's worker thread).
    ice->gathering = ICE_GATHERING_OPENING_BINDING;
    mtx_unlock(&runtime->lock);

    QUIC_STATUS status = QUIC_STATUS_ADDRESS_IN_USE;
    uint16_t bound_port = 0;
    for (uint32_t i = 0; i < span; ++i) {
        uint16_t port = (uint16_t)(port_min + ((start_offset + i) % span));
        QuicAddrSetPort(&local, port);
        status = runtime->quic.Open(&local, server != NULL, ice_receive, binding, &binding->quic);
        if (status != QUIC_STATUS_ADDRESS_IN_USE) {
            bound_port = port;
            break;
        }
    }
    if (QUIC_FAILED(status)) {
        ice_ufrag_map_cleanup(&binding->ufrags);
        ice_route_map_cleanup(&binding->routes);
        mtx_destroy(&binding->packets_lock);
        mtx_destroy(&binding->routes_lock);
        free(binding);
        mtx_lock(&runtime->lock);
        return ice_quic_result(status);
    }

    runtime->quic.GetAddress(binding->quic, &binding->address);
    if (server) {
        status = wtf_ice_listener_start(server, binding, binding->quic, &binding->address,
                                        &binding->listener);
        if (QUIC_FAILED(status)) {
            ice_release_binding(binding);
            mtx_lock(&runtime->lock);
            return ice_quic_result(status);
        }
    }

    mtx_lock(&runtime->lock);
    if (span > 1u) {
        runtime->next_port = (uint16_t)(port_min + (((uint32_t)(bound_port - port_min) + 1u) % span));
    }
    if (ice_terminal(ice)) {
        mtx_unlock(&runtime->lock);
        ice_release_binding(binding);
        mtx_lock(&runtime->lock);
        return WTF_ERROR_INVALID_STATE;
    }
    if (socket_mode == WTF_ICE_SHARED_SOCKET) {
        for (wtf_ice_binding* it = runtime->bindings; it; it = it->next) {
            if (it->socket_mode == WTF_ICE_SHARED_SOCKET && it->server == server
                && QuicAddrCompare(&it->configured_address, &binding->configured_address)) {
                ice_use_binding(ice, it);
                mtx_unlock(&runtime->lock);
                ice_release_binding(binding);
                mtx_lock(&runtime->lock);
                return WTF_SUCCESS;
            }
        }
    }
    binding->next = runtime->bindings;
    if (runtime->bindings) {
        runtime->bindings->prev = &binding->next;
    }
    binding->prev = &runtime->bindings;
    runtime->bindings = binding;
    ice_use_binding(ice, binding);
    return WTF_SUCCESS;
}

static void ice_mark_closed(wtf_ice_t* ice)
{
    ice_remove_route(ice);
    if (!ice_terminal(ice)) {
        ice_set_state(ice, WTF_ICE_CLOSED, WTF_SUCCESS, NULL);
        ice_finish_gathering(ice);
    }
    ice_wake(ice->runtime);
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
        ice_mark_closed(old);
    }
}

static bool ice_process_migration(wtf_ice_t* ice)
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
            ice_mark_closed(ice);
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
    ice_remove_route(ice);
    if (binding) {
        ice_binding_unregister_ufrag(binding, ice);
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
            ice_binding_update_stun_limit(binding);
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
        ice_release_binding(binding);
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

        ice_set_log_runtime(runtime);
        uint32_t wait_ms = 60000;
        for (wtf_ice_binding* binding = runtime->bindings; binding; binding = binding->next) {
            if (ice_pump_stun(binding)) {
                wait_ms = 0;
            }
        }
        uint64_t now = juice_external_now();
        wtf_ice_t* ice = runtime->agents;
        while (ice) {
            if (ice_process_migration(ice)) {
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
        ice_set_log_runtime(NULL);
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

static struct wtf_ice_runtime* ice_runtime_find(wtf_context* context)
{
    return (
        struct wtf_ice_runtime*)atomic_load_explicit(&context->ice_runtime, memory_order_acquire);
}

static wtf_result_t ice_runtime_get(wtf_context* context, struct wtf_ice_runtime** runtime)
{
    mtx_lock(&context->mutex);
    *runtime = ice_runtime_find(context);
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
    wtf_result_t result = ice_runtime_get(context, &runtime);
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

    ice_set_state(ice, WTF_ICE_CHECKING, WTF_SUCCESS, NULL);
    ice_emit_gathering_state(ice, WTF_ICE_GATHERING_ACTIVE);
    struct wtf_ice_runtime* previous_log = ice_set_log_runtime(NULL);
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
    ice_set_log_runtime(runtime);
    ice->gathering = ICE_GATHERING_CANDIDATES;
    wtf_result_t result = WTF_SUCCESS;
    if (ice_terminal(ice)) {
        result = WTF_ERROR_INVALID_STATE;
        ice_finish_gathering(ice);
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
        ice_emit_gathering_error(ice, &error);
    }
    if (!ice->binding) {
        result = ice_open_binding(ice);
        ice->gathering = ICE_GATHERING_CANDIDATES;
        if (ice_terminal(ice)) {
            result = WTF_ERROR_INVALID_STATE;
            ice_finish_gathering(ice);
            goto done;
        }
    }
    if (result != WTF_SUCCESS) {
        ice_fail(ice, WTF_ICE_FAILURE_BINDING, result,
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
        ice_set_log_runtime(NULL);
        mtx_unlock(&runtime->lock);
        ice_gather_local_addresses(&fixed_source, &binding_address, &gather);
        mtx_lock(&runtime->lock);
        ice_set_log_runtime(runtime);
        ice->gathering = ICE_GATHERING_CANDIDATES;
        if (ice_terminal(ice)) {
            result = WTF_ERROR_INVALID_STATE;
            ice_finish_gathering(ice);
            goto done;
        }
        if (!gather.count) {
            ice_fail(ice, WTF_ICE_FAILURE_NO_LOCAL_CANDIDATES, WTF_ERROR_NOT_FOUND,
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
            ice_fail(ice, WTF_ICE_FAILURE_INTERNAL, WTF_ERROR_OUT_OF_MEMORY,
                     "Could not allocate an ICE agent");
        } else if (juice_set_controlling(ice->agent, ice->config.role == WTF_ICE_CONTROLLING)
                   || juice_external_local_credentials(ice->agent, &ufrag, &password)) {
            ice_fail(ice, WTF_ICE_FAILURE_INTERNAL, WTF_ERROR_INTERNAL,
                     "Could not configure the ICE agent");
        } else {
            memcpy(ice->local_ufrag, ufrag, strlen(ufrag) + 1);
            memcpy(ice->local_password, password, strlen(password) + 1);
            ice_binding_register_ufrag(ice->binding, ice);
            result = ice_emit_signal(ice, WTF_ICE_DESCRIPTION, NULL, NULL);
            if (result != WTF_SUCCESS) {
                ice_fail(ice, WTF_ICE_FAILURE_INTERNAL, result,
                         "Could not queue the ICE description");
            } else if (juice_external_gather(ice->agent, stun_targets) != JUICE_ERR_SUCCESS) {
                ice_fail(ice, WTF_ICE_FAILURE_INTERNAL, WTF_ERROR_INTERNAL,
                         "Could not gather ICE candidates");
            }
        }
    }

done:
    juice_external_free_stun_targets(stun_targets);
    if (ice->state == WTF_ICE_FAILED) {
        result = ice->failure;
    }
    ice_wake(runtime);
    ice_set_log_runtime(previous_log);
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
    struct wtf_ice_runtime* previous_log = ice_set_log_runtime(runtime);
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
        ice_wake(runtime);
    }
    ice_set_log_runtime(previous_log);
    mtx_unlock(&runtime->lock);
    return result;
}

void wtf_ice_close(wtf_ice_t* ice)
{
    if (ice) {
        mtx_lock(&ice->runtime->lock);
        ice_mark_closed(ice);
        mtx_unlock(&ice->runtime->lock);
    }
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
    ice_wake(runtime);
    mtx_unlock(&runtime->lock);
    return status;
}

wtf_server* wtf_ice_binding_server(wtf_ice_binding* binding)
{
    return binding->server;
}

QUIC_STATUS wtf_ice_admit(wtf_ice_binding* binding, wtf_connection* conn, const QUIC_ADDR* local,
                          const QUIC_ADDR* remote)
{
    struct wtf_ice_runtime* runtime = binding->runtime;
    QUIC_ADDR local_scratch, remote_scratch;
    ice_route_key key = {.local = *ice_normalize_address(local, &local_scratch),
                         .remote = *ice_normalize_address(remote, &remote_scratch)};
    mtx_lock(&runtime->lock);
    // Runtime lock excludes all route table writers.
    wtf_ice_t* ice = ice_find_route(binding, key);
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
    struct wtf_ice_runtime* runtime = ice_runtime_find(conn->context);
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
        ice_mark_closed(conn->ice);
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
        ice_mark_closed(conn->ice_replacement);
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
    struct wtf_ice_runtime* runtime = ice_runtime_find(conn->context);
    if (!runtime) {
        return;
    }
    mtx_lock(&runtime->lock);
    wtf_ice_t* next = conn->ice_replacement;
    if (next && (ice_path_submitting(next->attachment) || ice_path_probing(next->attachment))) {
        next->migration_result = status;
        ice_wake(runtime);
    }
    mtx_unlock(&runtime->lock);
}

void wtf_ice_peer_address_changed(wtf_connection* conn, const QUIC_ADDR* address)
{
    struct wtf_ice_runtime* runtime = ice_runtime_find(conn->context);
    if (!runtime || conn->role != WTF_ENDPOINT_SERVER) {
        return;
    }
    QUIC_ADDR remote_scratch;
    const QUIC_ADDR* remote = ice_normalize_address(address, &remote_scratch);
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
    struct wtf_ice_runtime* runtime = ice_runtime_find(conn->context);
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
        ice_mark_closed(next);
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
            ice_mark_closed(next);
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
        ice_use_binding(next, conn->ice->binding);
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
        ice_mark_closed(next);
    } else {
        next->attachment = ICE_PATH_PREPARED;
    }
    ice_wake(runtime);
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
        ice_wake(runtime);
        mtx_unlock(&runtime->lock);
        return WTF_SUCCESS;
    }
    if (next->attachment == ICE_PATH_PREPARED) {
        conn->ice_replacement = NULL;
        next->connection = NULL;
        next->attachment = ICE_PATH_UNATTACHED;
        ice_mark_closed(next);
        mtx_unlock(&runtime->lock);
        return WTF_SUCCESS;
    }
    if (ice_path_probing(next->attachment)) {
        next->attachment = ICE_PATH_CANCEL_PROBE;
        ice_wake(runtime);
        mtx_unlock(&runtime->lock);
        return WTF_SUCCESS;
    }
    mtx_unlock(&runtime->lock);
    return WTF_ERROR_INVALID_STATE;
}

wtf_result_t wtf_ice_parse_candidate(const char* candidate, wtf_ice_candidate_t* info)
{
    juice_external_candidate_t parsed;
    if (!info || juice_external_parse_candidate(candidate, &parsed) != JUICE_ERR_SUCCESS) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    *info = ice_candidate(&parsed);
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
    *status = (wtf_ice_status_t) {
        .generation = ice->generation_id,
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
    struct wtf_ice_runtime* runtime = ice_runtime_find(conn->context);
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
    struct wtf_ice_runtime* runtime = ice_runtime_find(conn->context);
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
    wtf_ice_classify_interface(ice_normalize_address(&address, &scratch), info);
    return WTF_SUCCESS;
}

void wtf_ice_server_stop(wtf_server* server)
{
    struct wtf_ice_runtime* runtime = ice_runtime_find(server->context);
    if (!runtime) {
        return;
    }
    mtx_lock(&runtime->lock);
    for (;;) {
        bool pending = false;
        for (wtf_ice_t* ice = runtime->agents; ice; ice = ice->next) {
            if (ice->server == server) {
                ice_mark_closed(ice);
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
    struct wtf_ice_runtime* runtime = ice_runtime_find(context);
    if (!runtime) {
        return;
    }
    mtx_lock(&runtime->lock);
    runtime->state = ICE_RUNTIME_DRAINING;
    for (wtf_ice_t* ice = runtime->agents; ice; ice = ice->next) {
        ice_mark_closed(ice);
    }
    ice_wake(runtime);
    mtx_unlock(&runtime->lock);
    thrd_join(runtime->worker, NULL);
    cnd_destroy(&runtime->drained);
    cnd_destroy(&runtime->wake);
    mtx_destroy(&runtime->wake_lock);
    mtx_destroy(&runtime->lock);
    atomic_store_explicit(&context->ice_runtime, 0, memory_order_release);
    free(runtime);
}
