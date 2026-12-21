#ifndef WTF_ICE_TEST_UDP_FIXTURE_H
#define WTF_ICE_TEST_UDP_FIXTURE_H

#include <arpa/inet.h>
#include <cstring>
#include <ifaddrs.h>
#include <net/if.h>
#include <poll.h>
#include <string>
#include <unistd.h>

namespace ice_test {

inline unsigned bind_ephemeral(sockaddr_storage& address, socklen_t length, int& socket_fd)
{
    socket_fd = socket(address.ss_family, SOCK_DGRAM, 0);
    if (socket_fd < 0) {
        return 0;
    }
    if (bind(socket_fd, reinterpret_cast<const sockaddr*>(&address), length) != 0
        || getsockname(socket_fd, reinterpret_cast<sockaddr*>(&address), &length) != 0) {
        return 0;
    }
    if (address.ss_family == AF_INET) {
        return ntohs(reinterpret_cast<const sockaddr_in*>(&address)->sin_port);
    }
    return ntohs(reinterpret_cast<const sockaddr_in6*>(&address)->sin6_port);
}

inline bool has_local_udp(const sockaddr* address, socklen_t length)
{
    sockaddr_storage receiver {}, sender {};
    memcpy(&receiver, address, length);
    memcpy(&sender, address, length);
    int rx = -1, tx = -1;
    char byte = 0;
    bool reachable = false;
    if (bind_ephemeral(receiver, length, rx) && bind_ephemeral(sender, length, tx)
        && sendto(tx, &byte, 1, 0, reinterpret_cast<const sockaddr*>(&receiver), length) == 1) {
        pollfd reading {rx, POLLIN, 0};
        reachable = poll(&reading, 1, 100) == 1 && (reading.revents & POLLIN);
    }
    if (tx >= 0) {
        close(tx);
    }
    if (rx >= 0) {
        close(rx);
    }
    return reachable;
}

inline std::string test_address(int& family)
{
    ifaddrs* addresses = nullptr;
    if (getifaddrs(&addresses) != 0) {
        return {};
    }
    std::string result;
    for (auto* addr = addresses; addr; addr = addr->ifa_next) {
        if (!addr->ifa_addr || (addr->ifa_flags & (IFF_UP | IFF_LOOPBACK)) != IFF_UP) {
            continue;
        }
        const int candidate_family = addr->ifa_addr->sa_family;
        const void* numeric;
        socklen_t length;
        if (candidate_family == AF_INET) {
            const auto& ip = reinterpret_cast<const sockaddr_in*>(addr->ifa_addr)->sin_addr;
            uint32_t host = ntohl(ip.s_addr);
            if ((host >> 24) == 127 || (host >> 16) == 0xa9fe || (host >> 28) == 0xe
                || host == 0xffffffffu) {
                continue;
            }
            numeric = &ip;
            length = sizeof(sockaddr_in);
        } else if (candidate_family == AF_INET6) {
            const auto& ip = reinterpret_cast<const sockaddr_in6*>(addr->ifa_addr)->sin6_addr;
            if (IN6_IS_ADDR_LINKLOCAL(&ip) || IN6_IS_ADDR_MULTICAST(&ip)) {
                continue;
            }
            numeric = &ip;
            length = sizeof(sockaddr_in6);
        } else {
            continue;
        }
        char text[INET6_ADDRSTRLEN];
        if (inet_ntop(candidate_family, numeric, text, sizeof(text))
            && has_local_udp(addr->ifa_addr, length)) {
            family = candidate_family;
            result = text;
            break;
        }
    }
    freeifaddrs(addresses);
    return result;
}

}  // namespace ice_test

#endif
