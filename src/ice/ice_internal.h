#ifndef WTF_ICE_PRIVATE_H
#define WTF_ICE_PRIVATE_H

#ifndef JUICE_STATIC
    #define JUICE_STATIC 1
#endif
#include <juice/juice.h>

#include "conn.h"
#include "ice.h"
#include "log.h"
#include "utils.h"

#ifdef __cplusplus
extern "C" {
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
#define HASH_FN vt_hash_string
#define CMPR_FN vt_cmpr_string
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

typedef struct {
    ice_local_candidate candidates[WTF_ICE_MAX_LOCAL_ADDRESSES];
    size_t count;
    uint16_t port;
    bool apply_rules;
    const wtf_ice_interface_preference_t* preferences;
} ice_local_gather_ctx;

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

static inline bool ice_terminal(const wtf_ice_t* ice)
{
    return ice->state == WTF_ICE_FAILED || ice->state == WTF_ICE_CLOSED;
}

static inline bool ice_path_probing(ice_path_state attachment)
{
    return attachment == ICE_PATH_PROBING || attachment == ICE_PATH_CANCEL_PROBE;
}

static inline bool ice_path_submitting(ice_path_state attachment)
{
    return attachment == ICE_PATH_SUBMITTING || attachment == ICE_PATH_CANCEL_SUBMISSION;
}

static inline bool ice_gathering_blocked(ice_gathering_state gathering)
{
    return gathering == ICE_GATHERING_RESOLVING_STUN
        || gathering == ICE_GATHERING_OPENING_BINDING
        || gathering == ICE_GATHERING_ENUMERATING;
}

static inline wtf_result_t ice_quic_result(QUIC_STATUS status)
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

static inline size_t ice_address_size(const QUIC_ADDR* address)
{
    if (QuicAddrGetFamily(address) == QUIC_ADDRESS_FAMILY_INET) {
        return sizeof(address->Ipv4);
    }
    return sizeof(address->Ipv6);
}

static inline wtf_ice_role_t ice_role(const wtf_ice_t* ice)
{
    if (!ice->agent) {
        return ice->last_role;
    }
    if (juice_external_is_controlling(ice->agent)) {
        return WTF_ICE_CONTROLLING;
    }
    return WTF_ICE_CONTROLLED;
}

static inline uint16_t ice_stun_port(const wtf_ice_t* ice)
{
    if (ice->config.stun_port) {
        return ice->config.stun_port;
    }
    return 3478;
}

// ice_address.c
const QUIC_ADDR* wtf_ice_normalize_address(const QUIC_ADDR* address, QUIC_ADDR* scratch);
void wtf_ice_pack_route(const QUIC_ADDR* local, const QUIC_ADDR* remote, uint64_t words[5]);
wtf_ice_endpoint_t wtf_ice_endpoint_from_juice(const juice_external_endpoint_t* source);
QUIC_ADDR wtf_ice_quic_address_from_juice(const juice_external_endpoint_t* endpoint);
wtf_ice_candidate_t wtf_ice_candidate_from_juice(const juice_external_candidate_t* source);
void wtf_ice_gather_local_addresses(const QUIC_ADDR* fixed_source,
                                    const QUIC_ADDR* binding_address,
                                    ice_local_gather_ctx* gather);

// ice_binding.c
int wtf_ice_fast_route_lookup(wtf_ice_binding* binding, const QUIC_ADDR* local,
                              const QUIC_ADDR* remote);
wtf_ice_t* wtf_ice_find_route(const wtf_ice_binding* binding, ice_route_key key);
wtf_result_t wtf_ice_add_route(wtf_ice_t* ice);
void wtf_ice_remove_route(wtf_ice_t* ice);
void wtf_ice_binding_update_stun_limit(wtf_ice_binding* binding);
void wtf_ice_binding_register_ufrag(wtf_ice_binding* binding, wtf_ice_t* ice);
void wtf_ice_binding_unregister_ufrag(wtf_ice_binding* binding, wtf_ice_t* ice);
bool wtf_ice_pump_stun(wtf_ice_binding* binding);
void wtf_ice_release_binding(wtf_ice_binding* binding);
void wtf_ice_use_binding(wtf_ice_t* ice, wtf_ice_binding* binding);
wtf_result_t wtf_ice_open_binding(wtf_ice_t* ice);

// ice_runtime.c
void wtf_ice_wake(struct wtf_ice_runtime* runtime);
void wtf_ice_enqueue_event(struct wtf_ice_runtime* runtime, wtf_ice_t* ice, wtf_ice_event* event);
struct wtf_ice_runtime* wtf_ice_set_log_runtime(struct wtf_ice_runtime* runtime);
wtf_result_t wtf_ice_emit_signal(wtf_ice_t* ice, wtf_ice_signal_type_t type, const char* value,
                                 const juice_external_candidate_t* candidate);
void wtf_ice_set_state(wtf_ice_t* ice, wtf_ice_state_t state, wtf_result_t result,
                       const char* diagnostic);
void wtf_ice_emit_gathering_state(wtf_ice_t* ice, wtf_ice_gathering_state_t state);
void wtf_ice_finish_gathering(wtf_ice_t* ice);
void wtf_ice_fail(wtf_ice_t* ice, wtf_ice_failure_t reason, wtf_result_t result,
                  const char* diagnostic);
void wtf_ice_emit_gathering_error(wtf_ice_t* ice, const wtf_ice_gathering_error_t* error);
void wtf_ice_mark_closed(wtf_ice_t* ice);
struct wtf_ice_runtime* wtf_ice_runtime_find(wtf_context* context);
wtf_result_t wtf_ice_runtime_get(wtf_context* context, struct wtf_ice_runtime** runtime);

// ice_migration.c
bool wtf_ice_process_migration(wtf_ice_t* ice);

#ifdef __cplusplus
}
#endif

#endif
