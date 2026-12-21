#ifdef __APPLE__
    #define _DARWIN_C_SOURCE
#elif defined(__linux__)
    #define _DEFAULT_SOURCE
#endif

#include "ice_internal.h"

#include <string.h>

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
            wtf_ice_pack_route(&it.data->key.local, &it.data->key.remote, words);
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
int wtf_ice_fast_route_lookup(wtf_ice_binding* binding, const QUIC_ADDR* local,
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
        wtf_ice_pack_route(local, remote, needle);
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

wtf_ice_t* wtf_ice_find_route(const wtf_ice_binding* binding, ice_route_key key)
{
    ice_route_map_itr entry = ice_route_map_get(&binding->routes, key);
    if (ice_route_map_is_end(entry)) {
        return NULL;
    }
    return entry.data->val;
}

wtf_result_t wtf_ice_add_route(wtf_ice_t* ice)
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

void wtf_ice_remove_route(wtf_ice_t* ice)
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

void wtf_ice_binding_update_stun_limit(wtf_ice_binding* binding)
{
    size_t limit = binding->users * (size_t)WTF_ICE_PENDING_STUN_PER_AGENT;
    if (limit < WTF_ICE_PENDING_STUN_PER_AGENT) {
        limit = WTF_ICE_PENDING_STUN_PER_AGENT;
    } else if (limit > WTF_ICE_PENDING_STUN_MAX) {
        limit = WTF_ICE_PENDING_STUN_MAX;
    }
    atomic_store_explicit(&binding->stun_limit, (unsigned)limit, memory_order_relaxed);
}

void wtf_ice_binding_register_ufrag(wtf_ice_binding* binding, wtf_ice_t* ice)
{
    if (!binding || !ice->local_ufrag[0]) {
        return;
    }
    ++binding->active_agents;
    (void)ice_ufrag_map_get_or_insert(&binding->ufrags, ice->local_ufrag, ice);
}

void wtf_ice_binding_unregister_ufrag(wtf_ice_binding* binding, wtf_ice_t* ice)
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
        int fast = wtf_ice_fast_route_lookup(binding, local, remote);
        if (fast >= 0) {
            return fast != 0;
        }
        QUIC_ADDR local_scratch, remote_scratch;
        ice_route_key key = {.local = *wtf_ice_normalize_address(local, &local_scratch),
                             .remote = *wtf_ice_normalize_address(remote, &remote_scratch)};
        mtx_lock(&binding->routes_lock);
        BOOLEAN allowed = wtf_ice_find_route(binding, key) != NULL;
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
            packet->local = *wtf_ice_normalize_address(local, &local_scratch);
            packet->remote = *wtf_ice_normalize_address(remote, &remote_scratch);
            packet->length = length;
            memcpy(packet->bytes, data, length);
            *binding->packet_tail = packet;
            binding->packet_tail = &packet->next;
            atomic_store_explicit(&binding->packet_count, queued + 1u, memory_order_release);
            mtx_unlock(&binding->packets_lock);
            if (queued == 0) {
                wtf_ice_wake(binding->runtime);
            }
            return FALSE;
        }
    }
    mtx_unlock(&binding->packets_lock);
    if (atomic_fetch_add_explicit(&binding->runtime->dropped_stun, 1, memory_order_relaxed) == 0) {
        wtf_ice_wake(binding->runtime);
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

bool wtf_ice_pump_stun(wtf_ice_binding* binding)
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

void wtf_ice_release_binding(wtf_ice_binding* binding)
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

void wtf_ice_use_binding(wtf_ice_t* ice, wtf_ice_binding* binding)
{
    ice->binding = binding;
    ice->binding_next = binding->agents;
    if (binding->agents) {
        binding->agents->binding_prev = &ice->binding_next;
    }
    ice->binding_prev = &binding->agents;
    binding->agents = ice;
    ++binding->users;
    wtf_ice_binding_update_stun_limit(binding);
}

wtf_result_t wtf_ice_open_binding(wtf_ice_t* ice)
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
                wtf_ice_use_binding(ice, it);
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
            wtf_ice_release_binding(binding);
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
        wtf_ice_release_binding(binding);
        mtx_lock(&runtime->lock);
        return WTF_ERROR_INVALID_STATE;
    }
    if (socket_mode == WTF_ICE_SHARED_SOCKET) {
        for (wtf_ice_binding* it = runtime->bindings; it; it = it->next) {
            if (it->socket_mode == WTF_ICE_SHARED_SOCKET && it->server == server
                && QuicAddrCompare(&it->configured_address, &binding->configured_address)) {
                wtf_ice_use_binding(ice, it);
                mtx_unlock(&runtime->lock);
                wtf_ice_release_binding(binding);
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
    wtf_ice_use_binding(ice, binding);
    return WTF_SUCCESS;
}

wtf_server* wtf_ice_binding_server(wtf_ice_binding* binding)
{
    return binding->server;
}
