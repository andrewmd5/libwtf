#ifdef __APPLE__
    #define _DARWIN_C_SOURCE
#elif defined(__linux__)
    #define _DEFAULT_SOURCE
#endif

#include "ice_internal.h"

#include <string.h>

#ifdef _WIN32
    #include <iphlpapi.h>
#else
    #include <arpa/inet.h>
    #include <ifaddrs.h>
    #include <net/if.h>
    #include <sys/ioctl.h>
    #include <unistd.h>
    #ifdef __APPLE__
        #include <net/if_media.h>
    #elif defined(__linux__)
        #include <linux/if_arp.h>
        #include <linux/wireless.h>
        #include <stdio.h>
    #endif
#endif

const QUIC_ADDR* wtf_ice_normalize_address(const QUIC_ADDR* address, QUIC_ADDR* scratch)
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

void wtf_ice_pack_route(const QUIC_ADDR* local, const QUIC_ADDR* remote, uint64_t words[5])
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

wtf_ice_endpoint_t wtf_ice_endpoint_from_juice(const juice_external_endpoint_t* source)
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

QUIC_ADDR wtf_ice_quic_address_from_juice(const juice_external_endpoint_t* endpoint)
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

wtf_ice_candidate_t wtf_ice_candidate_from_juice(const juice_external_candidate_t* source)
{
    static const wtf_ice_candidate_type_t types[] = {
        [JUICE_EXTERNAL_CANDIDATE_UNKNOWN] = WTF_ICE_CANDIDATE_UNKNOWN,
        [JUICE_EXTERNAL_CANDIDATE_HOST] = WTF_ICE_CANDIDATE_HOST,
        [JUICE_EXTERNAL_CANDIDATE_SRFLX] = WTF_ICE_CANDIDATE_SERVER_REFLEXIVE,
        [JUICE_EXTERNAL_CANDIDATE_PRFLX] = WTF_ICE_CANDIDATE_PEER_REFLEXIVE,
    };
    wtf_ice_candidate_t candidate = {.type = types[source->type],
                                     .priority = source->priority,
                                     .endpoint = wtf_ice_endpoint_from_juice(&source->endpoint),
                                     .related = wtf_ice_endpoint_from_juice(&source->related)};
    memcpy(candidate.foundation, source->foundation, sizeof(candidate.foundation));
    return candidate;
}

bool wtf_ice_is_usable_local_address(const QUIC_ADDR* address)
{
    if (!address) {
        return false;
    }
    QUIC_ADDR scratch;
    const QUIC_ADDR* value = wtf_ice_normalize_address(address, &scratch);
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

#ifdef _WIN32

static wtf_interface_type_t ice_win_interface_type(ULONG if_type)
{
    switch (if_type) {
        case IF_TYPE_IEEE80211:
            return WTF_INTERFACE_WIFI;
        case IF_TYPE_ETHERNET_CSMACD:
            return WTF_INTERFACE_ETHERNET;
        case IF_TYPE_WWANPP:
        case IF_TYPE_WWANPP2:
            return WTF_INTERFACE_CELLULAR;
        case IF_TYPE_TUNNEL:
            return WTF_INTERFACE_TUNNEL;
        case IF_TYPE_SOFTWARE_LOOPBACK:
            return WTF_INTERFACE_LOOPBACK;
        default:
            return WTF_INTERFACE_UNKNOWN;
    }
}

static IP_ADAPTER_ADDRESSES* ice_win_get_adapters(ULONG flags)
{
    ULONG size = 16 * 1024;
    IP_ADAPTER_ADDRESSES* list = malloc(size);
    if (!list) {
        return NULL;
    }
    ULONG result = GetAdaptersAddresses(AF_UNSPEC, flags, NULL, list, &size);
    if (result == ERROR_BUFFER_OVERFLOW) {
        void* resized = realloc(list, size);
        if (!resized) {
            free(list);
            return NULL;
        }
        list = resized;
        result = GetAdaptersAddresses(AF_UNSPEC, flags, NULL, list, &size);
    }
    if (result != NO_ERROR) {
        free(list);
        return NULL;
    }
    return list;
}

#else

static wtf_interface_type_t ice_posix_interface_type(int ioctl_fd, const char* name,
                                                     unsigned int flags)
{
    if (flags & IFF_LOOPBACK) {
        return WTF_INTERFACE_LOOPBACK;
    }
    if (flags & IFF_POINTOPOINT) {
        return WTF_INTERFACE_TUNNEL;
    }
    if (ioctl_fd < 0 || !name) {
        return WTF_INTERFACE_UNKNOWN;
    }
    #ifdef __APPLE__
    struct ifmediareq media = {0};
    strlcpy(media.ifm_name, name, sizeof(media.ifm_name));
    if (ioctl(ioctl_fd, SIOCGIFMEDIA, &media) == 0) {
        if (IFM_TYPE(media.ifm_current) == IFM_IEEE80211) {
            return WTF_INTERFACE_WIFI;
        }
        if (IFM_TYPE(media.ifm_current) == IFM_ETHER) {
            return WTF_INTERFACE_ETHERNET;
        }
    }
    #elif defined(__linux__)
    struct iwreq wireless = {0};
    snprintf(wireless.ifr_name, sizeof(wireless.ifr_name), "%s", name);
    if (ioctl(ioctl_fd, SIOCGIWNAME, &wireless) == 0) {
        return WTF_INTERFACE_WIFI;
    }
    struct ifreq iface = {0};
    snprintf(iface.ifr_name, sizeof(iface.ifr_name), "%s", name);
    if (ioctl(ioctl_fd, SIOCGIFHWADDR, &iface) == 0
        && iface.ifr_hwaddr.sa_family == ARPHRD_ETHER) {
        return WTF_INTERFACE_ETHERNET;
    }
    #endif
    return WTF_INTERFACE_UNKNOWN;
}

#endif

void wtf_ice_classify_interface(const QUIC_ADDR* local, wtf_interface_info_t* info)
{
    *info = (wtf_interface_info_t) {0};
    if (!local || QuicAddrIsWildCard(local)) {
        return;
    }
#ifdef _WIN32
    IP_ADAPTER_ADDRESSES* list = ice_win_get_adapters(0);
    if (!list) {
        return;
    }
    for (IP_ADAPTER_ADDRESSES* adapter = list; adapter && !info->index; adapter = adapter->Next) {
        for (IP_ADAPTER_UNICAST_ADDRESS* item = adapter->FirstUnicastAddress; item;
             item = item->Next) {
            const SOCKADDR* address = item->Address.lpSockaddr;
            if (!address || address->sa_family != QuicAddrGetFamily(local)
                || item->Address.iSockaddrLength <= 0
                || (size_t)item->Address.iSockaddrLength > sizeof(QUIC_ADDR)) {
                continue;
            }
            QUIC_ADDR candidate = {0};
            memcpy(&candidate, address, (size_t)item->Address.iSockaddrLength);
            if (!QuicAddrCompareIp(&candidate, local)) {
                continue;
            }
            info->index = address->sa_family == AF_INET ? adapter->IfIndex : adapter->Ipv6IfIndex;
            info->type = ice_win_interface_type(adapter->IfType);
            break;
        }
    }
    free(list);
#else
    struct ifaddrs* list;
    if (getifaddrs(&list) != 0) {
        return;
    }
    for (struct ifaddrs* it = list; it; it = it->ifa_next) {
        if (!it->ifa_addr || it->ifa_addr->sa_family != QuicAddrGetFamily(local)) {
            continue;
        }
        QUIC_ADDR candidate = {0};
        size_t size = it->ifa_addr->sa_family == AF_INET ? sizeof(candidate.Ipv4)
                                                         : sizeof(candidate.Ipv6);
        memcpy(&candidate, it->ifa_addr, size);
        if (!QuicAddrCompareIp(&candidate, local)) {
            continue;
        }
        info->index = if_nametoindex(it->ifa_name);
        int ioctl_fd = (it->ifa_flags & (IFF_LOOPBACK | IFF_POINTOPOINT))
            ? -1
            : socket(AF_INET, SOCK_DGRAM, 0);
        info->type = ice_posix_interface_type(ioctl_fd, it->ifa_name, it->ifa_flags);
        if (ioctl_fd >= 0) {
            close(ioctl_fd);
        }
        break;
    }
    freeifaddrs(list);
#endif
}

void wtf_ice_enumerate_local_addresses(bool classify, wtf_ice_local_address_cb callback,
                                       void* context)
{
    if (!callback) {
        return;
    }
#ifdef _WIN32
    IP_ADAPTER_ADDRESSES* list = ice_win_get_adapters(
        GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER);
    if (!list) {
        return;
    }
    for (IP_ADAPTER_ADDRESSES* adapter = list; adapter; adapter = adapter->Next) {
        if (adapter->OperStatus != IfOperStatusUp
            || adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK) {
            continue;
        }
        wtf_interface_type_t type = classify ? ice_win_interface_type(adapter->IfType)
                                             : WTF_INTERFACE_UNKNOWN;
        for (IP_ADAPTER_UNICAST_ADDRESS* ip = adapter->FirstUnicastAddress; ip; ip = ip->Next) {
            const SOCKADDR* address = ip->Address.lpSockaddr;
            if (!address || ip->Address.iSockaddrLength <= 0
                || (size_t)ip->Address.iSockaddrLength > sizeof(QUIC_ADDR)) {
                continue;
            }
            if ((address->sa_family == AF_INET
                 && (size_t)ip->Address.iSockaddrLength < sizeof(SOCKADDR_IN))
                || (address->sa_family == AF_INET6
                    && (size_t)ip->Address.iSockaddrLength < sizeof(SOCKADDR_IN6))) {
                continue;
            }
            wtf_interface_info_t info = {
                .index = address->sa_family == AF_INET ? adapter->IfIndex : adapter->Ipv6IfIndex,
                .type = type,
            };
            callback(address, &info, context);
        }
    }
    free(list);
#else
    struct ifaddrs* list;
    if (getifaddrs(&list) != 0) {
        return;
    }
    int ioctl_fd = classify ? socket(AF_INET, SOCK_DGRAM, 0) : -1;
    struct {
        uint32_t index;
        wtf_interface_type_t type;
    } cache[32];
    size_t cache_count = 0;

    for (struct ifaddrs* it = list; it; it = it->ifa_next) {
        if (!it->ifa_addr || (it->ifa_flags & (IFF_UP | IFF_LOOPBACK)) != IFF_UP) {
            continue;
        }
        wtf_interface_info_t info = {0};
        if (classify) {
            info.index = if_nametoindex(it->ifa_name);
            bool cached = false;
            if (info.index) {
                for (size_t i = 0; i < cache_count; ++i) {
                    if (cache[i].index == info.index) {
                        info.type = cache[i].type;
                        cached = true;
                        break;
                    }
                }
            }
            if (!cached) {
                info.type = ice_posix_interface_type(ioctl_fd, it->ifa_name, it->ifa_flags);
                if (info.index && cache_count < ARRAYSIZE(cache)) {
                    cache[cache_count].index = info.index;
                    cache[cache_count].type = info.type;
                    ++cache_count;
                }
            }
        }
        callback(it->ifa_addr, &info, context);
    }
    if (ioctl_fd >= 0) {
        close(ioctl_fd);
    }
    freeifaddrs(list);
#endif
}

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
    QUIC_ADDR value = *wtf_ice_normalize_address(&raw, &scratch);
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

void wtf_ice_gather_local_addresses(const QUIC_ADDR* fixed_source,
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
