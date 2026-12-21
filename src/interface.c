#ifdef __APPLE__
    #define _DARWIN_C_SOURCE
#elif defined(__linux__)
    #define _DEFAULT_SOURCE
#endif

#include "ice.h"

#include <string.h>

#ifdef _WIN32
    #include <iphlpapi.h>
#else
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
