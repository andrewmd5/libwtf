#ifndef WTF_ICE_TEST_UDP_FIXTURE_H
#define WTF_ICE_TEST_UDP_FIXTURE_H

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

#ifdef _WIN32
    #ifndef NOMINMAX
        #define NOMINMAX
    #endif
    #ifndef WIN32_LEAN_AND_MEAN
        #define WIN32_LEAN_AND_MEAN
    #endif
    #include <winsock2.h>
    #include <ws2tcpip.h>
    #include <iphlpapi.h>
    #include <vector>
#else
    #include <arpa/inet.h>
    #include <cerrno>
    #include <ifaddrs.h>
    #include <net/if.h>
    #include <poll.h>
    #include <unistd.h>
#endif

namespace ice_test {

#ifdef _WIN32
using socket_handle = SOCKET;
constexpr socket_handle invalid_socket = INVALID_SOCKET;

inline void ensure_sockets()
{
    static const bool initialized = [] {
        WSADATA wsa {};
        return WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
    }();
    (void)initialized;
}

inline bool is_valid_socket(socket_handle s)
{
    return s != INVALID_SOCKET;
}

inline void close_socket(socket_handle& s)
{
    if (is_valid_socket(s)) {
        closesocket(s);
        s = invalid_socket;
    }
}

inline int poll_readable(socket_handle s, int timeout_ms, bool& interrupted)
{
    interrupted = false;
    WSAPOLLFD fd {s, POLLRDNORM, 0};
    const int status = WSAPoll(&fd, 1, timeout_ms);
    if (status > 0 && !(fd.revents & POLLRDNORM)) {
        return -1;
    }
    return status;
}

inline ptrdiff_t send_datagram(socket_handle s, const void* data, size_t size,
                               const sockaddr* target, socklen_t target_len)
{
    return sendto(s, static_cast<const char*>(data), static_cast<int>(size), 0, target, target_len);
}

inline ptrdiff_t recv_datagram(socket_handle s, void* buffer, size_t size, sockaddr* peer,
                               socklen_t* peer_len)
{
    return recvfrom(s, static_cast<char*>(buffer), static_cast<int>(size), 0, peer, peer_len);
}
#else
using socket_handle = int;
constexpr socket_handle invalid_socket = -1;

inline void ensure_sockets() {}

inline bool is_valid_socket(socket_handle s)
{
    return s >= 0;
}

inline void close_socket(socket_handle& s)
{
    if (is_valid_socket(s)) {
        close(s);
        s = invalid_socket;
    }
}

inline int poll_readable(socket_handle s, int timeout_ms, bool& interrupted)
{
    interrupted = false;
    pollfd fd {s, POLLIN, 0};
    const int status = poll(&fd, 1, timeout_ms);
    if (status < 0 && errno == EINTR) {
        interrupted = true;
        return -1;
    }
    if (status > 0 && !(fd.revents & POLLIN)) {
        return -1;
    }
    return status;
}

inline ptrdiff_t send_datagram(socket_handle s, const void* data, size_t size,
                               const sockaddr* target, socklen_t target_len)
{
    return sendto(s, data, size, 0, target, target_len);
}

inline ptrdiff_t recv_datagram(socket_handle s, void* buffer, size_t size, sockaddr* peer,
                               socklen_t* peer_len)
{
    return recvfrom(s, buffer, size, 0, peer, peer_len);
}
#endif

inline unsigned bind_ephemeral(sockaddr_storage& address, socklen_t length, socket_handle& fd)
{
    ensure_sockets();
    fd = socket(address.ss_family, SOCK_DGRAM, 0);
    if (!is_valid_socket(fd)) {
        return 0;
    }
    if (bind(fd, reinterpret_cast<const sockaddr*>(&address), length) != 0
        || getsockname(fd, reinterpret_cast<sockaddr*>(&address), &length) != 0) {
        close_socket(fd);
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
    socket_handle rx = invalid_socket, tx = invalid_socket;
    char byte = 0;
    bool reachable = false;
    if (bind_ephemeral(receiver, length, rx) && bind_ephemeral(sender, length, tx)
        && send_datagram(tx, &byte, 1, reinterpret_cast<const sockaddr*>(&receiver), length) == 1) {
        bool interrupted = false;
        reachable = poll_readable(rx, 100, interrupted) == 1;
    }
    close_socket(tx);
    close_socket(rx);
    return reachable;
}

inline bool usable_test_candidate(const sockaddr* sa, std::string& text_out, socklen_t& length_out)
{
    if (!sa) {
        return false;
    }
    const int candidate_family = sa->sa_family;
    const void* numeric = nullptr;
    if (candidate_family == AF_INET) {
        const auto& ip = reinterpret_cast<const sockaddr_in*>(sa)->sin_addr;
        uint32_t host = ntohl(ip.s_addr);
        if ((host >> 24) == 127 || (host >> 16) == 0xa9fe || (host >> 28) == 0xe
            || host == 0xffffffffu) {
            return false;
        }
        numeric = &ip;
        length_out = sizeof(sockaddr_in);
    } else if (candidate_family == AF_INET6) {
        const auto& ip = reinterpret_cast<const sockaddr_in6*>(sa)->sin6_addr;
        if (IN6_IS_ADDR_LOOPBACK(&ip) || IN6_IS_ADDR_LINKLOCAL(&ip)
            || IN6_IS_ADDR_MULTICAST(&ip)) {
            return false;
        }
        numeric = &ip;
        length_out = sizeof(sockaddr_in6);
    } else {
        return false;
    }
    char text[INET6_ADDRSTRLEN];
    if (!inet_ntop(candidate_family, numeric, text, sizeof(text))) {
        return false;
    }
    text_out = text;
    return true;
}

inline std::string test_address(int& family)
{
    ensure_sockets();
#ifdef _WIN32
    ULONG size = 16 * 1024;
    std::vector<uint8_t> buffer(size);
    const ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    ULONG status = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr,
                                        reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()),
                                        &size);
    if (status == ERROR_BUFFER_OVERFLOW) {
        buffer.resize(size);
        status = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr,
                                      reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()),
                                      &size);
    }
    if (status != NO_ERROR) {
        return {};
    }
    for (auto* adapter = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()); adapter;
         adapter = adapter->Next) {
        if (adapter->OperStatus != IfOperStatusUp
            || adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK) {
            continue;
        }
        for (auto* unicast = adapter->FirstUnicastAddress; unicast; unicast = unicast->Next) {
            const sockaddr* sa = unicast->Address.lpSockaddr;
            std::string text;
            socklen_t length = 0;
            if (usable_test_candidate(sa, text, length)
                && unicast->Address.iSockaddrLength >= static_cast<int>(length)
                && has_local_udp(sa, length)) {
                family = sa->sa_family;
                return text;
            }
        }
    }
    return {};
#else
    ifaddrs* addresses = nullptr;
    if (getifaddrs(&addresses) != 0) {
        return {};
    }
    std::string result;
    for (auto* addr = addresses; addr; addr = addr->ifa_next) {
        if (!addr->ifa_addr || (addr->ifa_flags & (IFF_UP | IFF_LOOPBACK)) != IFF_UP) {
            continue;
        }
        std::string text;
        socklen_t length = 0;
        if (usable_test_candidate(addr->ifa_addr, text, length)
            && has_local_udp(addr->ifa_addr, length)) {
            family = addr->ifa_addr->sa_family;
            result = std::move(text);
            break;
        }
    }
    freeifaddrs(addresses);
    return result;
#endif
}

}  // namespace ice_test

#endif
