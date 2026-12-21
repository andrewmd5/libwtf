#ifdef __APPLE__
    #define _DARWIN_C_SOURCE
#elif defined(__linux__)
    #define _DEFAULT_SOURCE
#endif

#include "ice.h"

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

void wtf_ice_classify_interface(const QUIC_ADDR* local, wtf_interface_info_t* info)
{
    *info = (wtf_interface_info_t) {0};
    if (QuicAddrIsWildCard(local)) {
        return;
    }
#ifdef _WIN32
    ULONG size = 16 * 1024;
    IP_ADAPTER_ADDRESSES* list = malloc(size);
    if (!list) {
        return;
    }
    ULONG result = GetAdaptersAddresses(AF_UNSPEC, 0, NULL, list, &size);
    if (result == ERROR_BUFFER_OVERFLOW) {
        void* resized = realloc(list, size);
        if (!resized) {
            free(list);
            return;
        }
        list = resized;
        result = GetAdaptersAddresses(AF_UNSPEC, 0, NULL, list, &size);
    }
    if (result == NO_ERROR) {
        for (IP_ADAPTER_ADDRESSES* adapter = list; adapter && !info->index;
             adapter = adapter->Next) {
            for (IP_ADAPTER_UNICAST_ADDRESS* item = adapter->FirstUnicastAddress; item;
                 item = item->Next) {
                const SOCKADDR* address = item->Address.lpSockaddr;
                if (address->sa_family != QuicAddrGetFamily(local)
                    || item->Address.iSockaddrLength <= 0
                    || (size_t)item->Address.iSockaddrLength > sizeof(candidate)) {
                    continue;
                }
                QUIC_ADDR candidate = {0};
                memcpy(&candidate, address, (size_t)item->Address.iSockaddrLength);
                if (!QuicAddrCompareIp(&candidate, local)) {
                    continue;
                }
                if (address->sa_family == AF_INET) {
                    info->index = adapter->IfIndex;
                } else {
                    info->index = adapter->Ipv6IfIndex;
                }
                switch (adapter->IfType) {
                    case IF_TYPE_IEEE80211:
                        info->type = WTF_INTERFACE_WIFI;
                        break;
                    case IF_TYPE_ETHERNET_CSMACD:
                        info->type = WTF_INTERFACE_ETHERNET;
                        break;
                    case IF_TYPE_WWANPP:
                    case IF_TYPE_WWANPP2:
                        info->type = WTF_INTERFACE_CELLULAR;
                        break;
                    case IF_TYPE_TUNNEL:
                        info->type = WTF_INTERFACE_TUNNEL;
                        break;
                    case IF_TYPE_SOFTWARE_LOOPBACK:
                        info->type = WTF_INTERFACE_LOOPBACK;
                        break;
                }
                break;
            }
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
        size_t size = sizeof(candidate.Ipv6);
        if (it->ifa_addr->sa_family == AF_INET) {
            size = sizeof(candidate.Ipv4);
        }
        memcpy(&candidate, it->ifa_addr, size);
        if (!QuicAddrCompareIp(&candidate, local)) {
            continue;
        }
        info->index = if_nametoindex(it->ifa_name);
        if (it->ifa_flags & IFF_LOOPBACK) {
            info->type = WTF_INTERFACE_LOOPBACK;
        } else if (it->ifa_flags & IFF_POINTOPOINT) {
            info->type = WTF_INTERFACE_TUNNEL;
        } else {
            int fd = socket(AF_INET, SOCK_DGRAM, 0);
            if (fd < 0) {
                break;
            }
    #ifdef __APPLE__
            struct ifmediareq media = {0};
            strlcpy(media.ifm_name, it->ifa_name, sizeof(media.ifm_name));
            if (ioctl(fd, SIOCGIFMEDIA, &media) == 0) {
                if (IFM_TYPE(media.ifm_current) == IFM_IEEE80211) {
                    info->type = WTF_INTERFACE_WIFI;
                } else if (IFM_TYPE(media.ifm_current) == IFM_ETHER) {
                    info->type = WTF_INTERFACE_ETHERNET;
                }
            }
    #elif defined(__linux__)
            struct iwreq wireless = {0};
            snprintf(wireless.ifr_name, sizeof(wireless.ifr_name), "%s", it->ifa_name);
            if (ioctl(fd, SIOCGIWNAME, &wireless) == 0) {
                info->type = WTF_INTERFACE_WIFI;
            } else {
                struct ifreq iface = {0};
                snprintf(iface.ifr_name, sizeof(iface.ifr_name), "%s", it->ifa_name);
                if (ioctl(fd, SIOCGIFHWADDR, &iface) == 0
                    && iface.ifr_hwaddr.sa_family == ARPHRD_ETHER) {
                    info->type = WTF_INTERFACE_ETHERNET;
                }
            }
    #endif
            close(fd);
        }
        break;
    }
    freeifaddrs(list);
#endif
}
