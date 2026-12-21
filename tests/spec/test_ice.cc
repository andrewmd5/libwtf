#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <gtest/gtest.h>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#ifdef __APPLE__
    #include <CommonCrypto/CommonHMAC.h>
#elif defined(_WIN32)
    #ifndef NOMINMAX
        #define NOMINMAX
    #endif
    #ifndef WIN32_LEAN_AND_MEAN
        #define WIN32_LEAN_AND_MEAN
    #endif
    #include <windows.h>
    #include <bcrypt.h>
#else
    #include <openssl/hmac.h>
#endif

#include "../ice/udp_fixture.h"
#include "wtf_ice.h"

namespace {
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;
using Bytes = std::vector<uint8_t>;
using TransactionId = std::array<uint8_t, 12>;
using Digest = std::array<uint8_t, 20>;

constexpr uint16_t binding_request = 0x0001;
constexpr uint16_t binding_success = 0x0101;
constexpr uint16_t binding_error = 0x0111;
constexpr uint16_t username = 0x0006;
constexpr uint16_t message_integrity = 0x0008;
constexpr uint16_t error_code = 0x0009;
constexpr uint16_t xor_mapped_address = 0x0020;
constexpr uint16_t priority = 0x0024;
constexpr uint16_t use_candidate = 0x0025;
constexpr uint16_t fingerprint = 0x8028;
constexpr uint16_t ice_controlled = 0x8029;
constexpr uint16_t ice_controlling = 0x802a;
constexpr uint32_t magic_cookie = 0x2112a442;
constexpr size_t stun_header_size = 20;
constexpr char peer_ufrag[] = "peer";
constexpr char peer_password[] = "scriptedPeerPassphrase0123";

uint16_t read16(std::span<const uint8_t> bytes, size_t pos)
{
    return uint16_t((bytes[pos] << 8) | bytes[pos + 1]);
}

uint32_t read32(std::span<const uint8_t> bytes, size_t pos)
{
    return (uint32_t(read16(bytes, pos)) << 16) | read16(bytes, pos + 2);
}

void set_length(Bytes& bytes, size_t size)
{
    const auto length = size - stun_header_size;
    bytes[2] = uint8_t(length >> 8);
    bytes[3] = uint8_t(length);
}

void append16(Bytes& bytes, uint16_t value)
{
    bytes.push_back(uint8_t(value >> 8));
    bytes.push_back(uint8_t(value));
}

void append32(Bytes& bytes, uint32_t value)
{
    append16(bytes, uint16_t(value >> 16));
    append16(bytes, uint16_t(value));
}

void append_attribute(Bytes& bytes, uint16_t type, std::span<const uint8_t> value)
{
    append16(bytes, type);
    append16(bytes, uint16_t(value.size()));
    bytes.insert(bytes.end(), value.begin(), value.end());
    bytes.resize((bytes.size() + 3) & ~size_t(3));
}

struct Attribute {
    size_t offset;
    std::span<const uint8_t> value;
};

std::optional<Attribute> get_attribute(std::span<const uint8_t> bytes, uint16_t type)
{
    for (size_t pos = stun_header_size; pos + 4 <= bytes.size();) {
        const auto length = read16(bytes, pos + 2);
        if (pos + 4 + length > bytes.size()) {
            break;
        }
        if (read16(bytes, pos) == type) {
            return Attribute {pos, bytes.subspan(pos + 4, length)};
        }
        pos += 4 + ((length + 3) & ~size_t(3));
    }
    return std::nullopt;
}

// RFC 8489 §14.5. Hash bytes preceding MESSAGE-INTEGRITY with the header length set
// as though MESSAGE-INTEGRITY were the last attribute. Use a different HMAC provider
// from the ICE agent so a shared STUN encoder cannot make these assertions pass.
Digest integrity(Bytes prefix, std::string_view key)
{
    Digest digest {};
    set_length(prefix, prefix.size() + 4 + digest.size());
#ifdef __APPLE__
    CCHmac(kCCHmacAlgSHA1, key.data(), key.size(), prefix.data(), prefix.size(), digest.data());
#elif defined(_WIN32)
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    ASSERT_EQ(0, BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA1_ALGORITHM, nullptr,
                                             BCRYPT_ALG_HANDLE_HMAC_FLAG));
    ASSERT_EQ(0,
              BCryptCreateHash(alg, &hash, nullptr, 0,
                               reinterpret_cast<PUCHAR>(const_cast<char*>(key.data())),
                               static_cast<ULONG>(key.size()), 0));
    ASSERT_EQ(0, BCryptHashData(hash, prefix.data(), static_cast<ULONG>(prefix.size()), 0));
    ASSERT_EQ(0, BCryptFinishHash(hash, digest.data(), static_cast<ULONG>(digest.size()), 0));
    BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(alg, 0);
#else
    unsigned size = 0;
    auto* result = HMAC(EVP_sha1(), key.data(), int(key.size()), prefix.data(), prefix.size(),
                        digest.data(), &size);
    EXPECT_NE(nullptr, result);
    EXPECT_EQ(digest.size(), size);
#endif
    return digest;
}

// RFC 8489 §14.7. IEEE CRC-32 over the bytes before FINGERPRINT, XORed with "STUN".
uint32_t stun_fingerprint(std::span<const uint8_t> bytes)
{
    uint32_t crc = UINT32_MAX;
    for (uint8_t byte : bytes) {
        crc ^= byte;
        for (int bit = 0; bit < 8; ++bit) {
            const uint32_t mask = 0u - (crc & 1u);
            crc = (crc >> 1) ^ (0xedb88320u & mask);
        }
    }
    return ~crc ^ 0x5354554eu;
}

struct Datagram {
    Bytes bytes;
    sockaddr_storage peer {};
    socklen_t peer_length = sizeof(peer);

    TransactionId transaction() const
    {
        TransactionId id {};
        std::copy_n(bytes.begin() + 8, id.size(), id.begin());
        return id;
    }
};

bool matches_endpoint(const wtf_ice_endpoint_t& endpoint, const sockaddr_storage& address)
{
    if (address.ss_family == AF_INET) {
        const auto& ipv4 = reinterpret_cast<const sockaddr_in&>(address);
        return endpoint.family == WTF_ICE_ADDRESS_IPV4 && endpoint.port == ntohs(ipv4.sin_port)
            && memcmp(endpoint.address, &ipv4.sin_addr, 4) == 0;
    }
    const auto& ipv6 = reinterpret_cast<const sockaddr_in6&>(address);
    return endpoint.family == WTF_ICE_ADDRESS_IPV6 && endpoint.port == ntohs(ipv6.sin6_port)
        && memcmp(endpoint.address, &ipv6.sin6_addr, 16) == 0;
}

void expect_binding_request(const Datagram& packet)
{
    const auto& bytes = packet.bytes;
    // RFC 8489 §§5 and 6. A Binding request has a valid header, cookie and padded length.
    ASSERT_GE(bytes.size(), stun_header_size);
    EXPECT_EQ(binding_request, read16(bytes, 0));
    EXPECT_EQ(bytes.size() - stun_header_size, read16(bytes, 2));
    EXPECT_EQ(0u, read16(bytes, 2) % 4);
    EXPECT_EQ(magic_cookie, read32(bytes, 4));

    // RFC 8489 §14.7. When present, FINGERPRINT covers the correct wire prefix and is last.
    if (auto attr = get_attribute(bytes, fingerprint)) {
        ASSERT_EQ(4u, attr->value.size());
        EXPECT_EQ(bytes.size(), attr->offset + 8);
        EXPECT_EQ(read32(attr->value, 0), stun_fingerprint(std::span(bytes).first(attr->offset)));
    }
}

void expect_integrity(const Datagram& packet, std::string_view key)
{
    const auto attr = get_attribute(packet.bytes, message_integrity);
    ASSERT_TRUE(attr) << "RFC 8489 §14.5 MESSAGE-INTEGRITY missing";
    ASSERT_EQ(Digest {}.size(), attr->value.size());
    const auto digest = integrity(Bytes(packet.bytes.begin(), packet.bytes.begin() + attr->offset),
                                  key);
    EXPECT_TRUE(std::ranges::equal(digest, attr->value)) << "RFC 8489 §14.5 HMAC-SHA1 mismatch";
}

Bytes binding_response(TransactionId id, const sockaddr_storage& mapped, std::string_view key)
{
    Bytes bytes;
    append16(bytes, binding_success);
    append16(bytes, 0);
    append32(bytes, magic_cookie);
    bytes.insert(bytes.end(), id.begin(), id.end());

    // RFC 8489 §14.2. Network-byte-order port and IP are XORed with the cookie
    // and, for IPv6, the transaction ID. The reply keeps the request's transaction ID.
    Bytes value {0};
    std::span<const uint8_t> address_bytes;
    uint16_t port;
    if (mapped.ss_family == AF_INET) {
        const auto& address = reinterpret_cast<const sockaddr_in&>(mapped);
        value.push_back(1);
        port = ntohs(address.sin_port);
        address_bytes = {reinterpret_cast<const uint8_t*>(&address.sin_addr), 4};
    } else {
        const auto& address = reinterpret_cast<const sockaddr_in6&>(mapped);
        value.push_back(2);
        port = ntohs(address.sin6_port);
        address_bytes = {reinterpret_cast<const uint8_t*>(&address.sin6_addr), 16};
    }
    append16(value, port ^ uint16_t(magic_cookie >> 16));
    for (size_t i = 0; i < address_bytes.size(); ++i) {
        value.push_back(address_bytes[i] ^ bytes[4 + i]);
    }
    append_attribute(bytes, xor_mapped_address, value);
    if (!key.empty()) {
        const auto digest = integrity(bytes, key);
        append_attribute(bytes, message_integrity, digest);
    }
    set_length(bytes, bytes.size() + 8);
    Bytes crc;
    append32(crc, stun_fingerprint(bytes));
    append_attribute(bytes, fingerprint, crc);
    return bytes;
}

Bytes stun_server_error(TransactionId id)
{
    // RFC 8489 §§6.3.1.1 and 14.8. Encode an error response with code 500.
    Bytes bytes;
    append16(bytes, binding_error);
    append16(bytes, 0);
    append32(bytes, magic_cookie);
    bytes.insert(bytes.end(), id.begin(), id.end());
    constexpr std::array<uint8_t, 4> server_error {0, 0, 5, 0};
    append_attribute(bytes, error_code, server_error);
    set_length(bytes, bytes.size());
    return bytes;
}

class IceWireSpec : public testing::Test {
  protected:
    enum class Peer {
        Ice,
        StunServer
    };

    void SetUp() override
    {
        int family = AF_UNSPEC;
        address = ice_test::test_address(family);
        if (address.empty()) {
            GTEST_SKIP() << "Requires a non-loopback interface that can deliver local UDP";
        }
        sockaddr_storage socket_address {};
        socklen_t length = set_address(socket_address, address, family, 0);
        ASSERT_NE(0u, length);
        port = ice_test::bind_ephemeral(socket_address, length, socket_fd);
        ASSERT_NE(0u, port);
        address_family = family;
        wtf_context_config_t config {};
        ASSERT_EQ(WTF_SUCCESS, wtf_context_create(&config, &context));
    }

    void TearDown() override
    {
        wtf_ice_close(ice);
        wtf_context_destroy(context);
        wtf_ice_unref(ice);
        ice_test::close_socket(socket_fd);
        ice_test::close_socket(alternate_fd);
    }

    void start(Peer peer = Peer::Ice)
    {
        start(wtf_ice_config_t {.bind_address = address.c_str()}, peer);
    }

    void start(wtf_ice_config_t config, Peer peer = Peer::Ice)
    {
        config.role = WTF_ICE_CONTROLLING;
        config.user_context = this;
        if (peer == Peer::StunServer) {
            config.stun_host = address.c_str();
            config.stun_port = uint16_t(port);
        }
        config.on_signal = [](wtf_ice_t*, const wtf_ice_signal_t* signal, void* user) {
            auto& test = *static_cast<IceWireSpec*>(user);
            {
                std::lock_guard lock(test.mutex);
                test.signal_order.push_back(signal->type);
                if (signal->type == WTF_ICE_DESCRIPTION) {
                    test.local_ufrag = signal->ufrag;
                    test.local_password = signal->password;
                } else if (signal->type == WTF_ICE_CANDIDATE) {
                    test.candidates.emplace_back(signal->candidate);
                    if (signal->candidate_info) {
                        test.candidate_info.push_back(*signal->candidate_info);
                    }
                }
            }
            test.changed.notify_all();
        };
        config.on_state = [](wtf_ice_t*, wtf_ice_state_t state, wtf_result_t result, void* user) {
            auto& test = *static_cast<IceWireSpec*>(user);
            {
                std::lock_guard lock(test.mutex);
                test.state = state;
                test.result = result;
                test.transition_at = Clock::now();
            }
            test.changed.notify_all();
        };
        config.on_gathering_state = [](wtf_ice_t*, wtf_ice_gathering_state_t state, void* user) {
            auto& test = *static_cast<IceWireSpec*>(user);
            {
                std::lock_guard lock(test.mutex);
                test.gathering_states.push_back(state);
            }
            test.changed.notify_all();
        };
        config.on_gathering_error =
            [](wtf_ice_t*, const wtf_ice_gathering_error_t* error, void* user) {
            auto& test = *static_cast<IceWireSpec*>(user);
            {
                std::lock_guard lock(test.mutex);
                test.gathering_errors.push_back(*error);
            }
            test.changed.notify_all();
        };
        ASSERT_EQ(WTF_SUCCESS, wtf_ice_create(context, &config, &ice));
        wtf_ice_status_t before {};
        ASSERT_EQ(WTF_SUCCESS, wtf_ice_get_status(ice, &before));
        EXPECT_EQ(WTF_ICE_NEW, before.state);
        EXPECT_EQ(WTF_ICE_GATHERING_NEW, before.gathering);
        ASSERT_EQ(WTF_SUCCESS, wtf_ice_start(ice));
        ASSERT_TRUE(await([&] {
            return !local_ufrag.empty();
        }, 3s));
    }

    wtf_result_t describe_peer(const char* ufrag = peer_ufrag, const char* password = peer_password)
    {
        const wtf_ice_signal_t signal {
            .type = WTF_ICE_DESCRIPTION, .ufrag = ufrag, .password = password};
        return wtf_ice_apply_remote_signal(ice, &signal);
    }

    wtf_result_t signal_peer_candidate(unsigned candidate_port, uint32_t priority)
    {
        const auto candidate = "candidate:1 1 UDP " + std::to_string(priority) + " " + address + " "
            + std::to_string(candidate_port) + " typ host";
        const wtf_ice_signal_t signal {
            .type = WTF_ICE_CANDIDATE, .ufrag = peer_ufrag, .candidate = candidate.c_str()};
        return wtf_ice_apply_remote_signal(ice, &signal);
    }

    wtf_result_t signal_peer_candidate() { return signal_peer_candidate(port, 2130706431); }

    wtf_result_t signal_peer_end()
    {
        const wtf_ice_signal_t signal {.type = WTF_ICE_END_OF_CANDIDATES, .ufrag = peer_ufrag};
        return wtf_ice_apply_remote_signal(ice, &signal);
    }

    std::optional<Datagram> receive(std::chrono::milliseconds timeout = 3s)
    {
        return receive_from(socket_fd, timeout);
    }

    static std::optional<Datagram> receive_from(ice_test::socket_handle fd,
                                                std::chrono::milliseconds timeout)
    {
        const auto deadline = Clock::now() + timeout;
        int status = 0;
        bool interrupted = false;
        do {
            const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(
                deadline - Clock::now());
            status = ice_test::poll_readable(fd, int(std::max<int64_t>(remaining.count(), 0)),
                                             interrupted);
        } while (status < 0 && interrupted && Clock::now() < deadline);
        if (status == 0) {
            return std::nullopt;
        }
        if (status < 0) {
            ADD_FAILURE() << "Could not poll the scripted peer's UDP socket";
            return std::nullopt;
        }

        Datagram packet;
        packet.bytes.resize(4096);
        const auto size = ice_test::recv_datagram(fd, packet.bytes.data(), packet.bytes.size(),
                                                  reinterpret_cast<sockaddr*>(&packet.peer),
                                                  &packet.peer_length);
        if (size < static_cast<ptrdiff_t>(stun_header_size)) {
            ADD_FAILURE() << "Received a truncated STUN header";
            return std::nullopt;
        }
        packet.bytes.resize(size_t(size));
        return packet;
    }

    void reply(const Datagram& request, const Bytes& bytes)
    {
        reply_from(socket_fd, request, bytes);
    }

    static void reply_from(ice_test::socket_handle fd, const Datagram& request, const Bytes& bytes)
    {
        ASSERT_EQ(static_cast<ptrdiff_t>(bytes.size()),
                  ice_test::send_datagram(fd, bytes.data(), bytes.size(),
                                          reinterpret_cast<const sockaddr*>(&request.peer),
                                          request.peer_length));
    }

    void nominate()
    {
        ASSERT_EQ(WTF_SUCCESS, describe_peer());
        ASSERT_EQ(WTF_SUCCESS, signal_peer_candidate());
        ASSERT_EQ(WTF_SUCCESS, signal_peer_end());
        const auto check = receive();
        ASSERT_TRUE(check);
        ASSERT_NO_FATAL_FAILURE(expect_binding_request(*check));
        ASSERT_NO_FATAL_FAILURE(
            reply(*check, binding_response(check->transaction(), check->peer, peer_password)));
        const auto nomination = receive();
        ASSERT_TRUE(nomination);
        ASSERT_NE(check->transaction(), nomination->transaction());
        ASSERT_TRUE(get_attribute(nomination->bytes, use_candidate));
        last_valid_response = Clock::now();
        ASSERT_NO_FATAL_FAILURE(
            reply(*nomination,
                  binding_response(nomination->transaction(), nomination->peer, peer_password)));
        ASSERT_TRUE(await([&] {
            return state == WTF_ICE_COMPLETED;
        }, 3s));
    }

    template <class Predicate> bool await(Predicate predicate, std::chrono::milliseconds timeout)
    {
        std::unique_lock lock(mutex);
        return changed.wait_for(lock, timeout, predicate);
    }

    static socklen_t set_address(sockaddr_storage& storage, const std::string& host, int family,
                                 uint16_t port)
    {
        if (family == AF_INET) {
            auto& address = reinterpret_cast<sockaddr_in&>(storage);
            address.sin_family = AF_INET;
            address.sin_port = htons(port);
            if (inet_pton(AF_INET, host.c_str(), &address.sin_addr) == 1) {
                return sizeof(address);
            }
        } else if (family == AF_INET6) {
            auto& address = reinterpret_cast<sockaddr_in6&>(storage);
            address.sin6_family = AF_INET6;
            address.sin6_port = htons(port);
            if (inet_pton(AF_INET6, host.c_str(), &address.sin6_addr) == 1) {
                return sizeof(address);
            }
        }
        return 0;
    }

    std::mutex mutex;
    std::condition_variable changed;
    std::string address;
    int address_family = AF_UNSPEC;
    unsigned port = 0;
    ice_test::socket_handle socket_fd = ice_test::invalid_socket;
    ice_test::socket_handle alternate_fd = ice_test::invalid_socket;
    wtf_context_t* context = nullptr;
    wtf_ice_t* ice = nullptr;
    std::vector<wtf_ice_signal_type_t> signal_order;
    std::vector<std::string> candidates;
    std::vector<wtf_ice_candidate_t> candidate_info;
    std::vector<wtf_ice_gathering_state_t> gathering_states;
    std::vector<wtf_ice_gathering_error_t> gathering_errors;
    std::string local_ufrag;
    std::string local_password;
    wtf_ice_state_t state = WTF_ICE_NEW;
    wtf_result_t result = WTF_SUCCESS;
    Clock::time_point transition_at;
    Clock::time_point last_valid_response;
};

TEST_F(IceWireSpec, Rfc8445AuthenticatesChecksAndNominatesAfterSuccess)
{
    ASSERT_NO_FATAL_FAILURE(start());
    ASSERT_EQ(WTF_SUCCESS, describe_peer());
    ASSERT_EQ(WTF_SUCCESS, signal_peer_candidate());
    ASSERT_EQ(WTF_SUCCESS, signal_peer_end());

    const auto first = receive();
    ASSERT_TRUE(first);
    ASSERT_NO_FATAL_FAILURE(expect_binding_request(*first));

    // RFC 8445 §§7.1.1–7.1.3 and §7.2.2. The first check declares the
    // controlling role and peer-reflexive priority, with the peer's credential first.
    const auto user = get_attribute(first->bytes, username);
    ASSERT_TRUE(user);
    EXPECT_EQ(std::string(peer_ufrag) + ":" + local_ufrag,
              std::string(user->value.begin(), user->value.end()));
    const auto controlling = get_attribute(first->bytes, ice_controlling);
    ASSERT_TRUE(controlling);
    EXPECT_EQ(8u, controlling->value.size());
    EXPECT_FALSE(get_attribute(first->bytes, ice_controlled));
    const auto prio = get_attribute(first->bytes, priority);
    ASSERT_TRUE(prio);
    ASSERT_EQ(4u, prio->value.size());
    EXPECT_GT(read32(prio->value, 0), 0u);
    EXPECT_LE(read32(prio->value, 0), 0x7fffffffu);
    EXPECT_FALSE(get_attribute(first->bytes, use_candidate));
    // RFC 8445 §7.2.4 requires FINGERPRINT on a connectivity check.
    EXPECT_TRUE(get_attribute(first->bytes, fingerprint));
    ASSERT_NO_FATAL_FAILURE(expect_integrity(*first, peer_password));

    // RFC 8489 §§5, 6.3, and 9.1.4. Neither a different transaction nor an
    // invalid HMAC can advance the pair. The next packet is the original check's retry.
    auto unrelated = first->transaction();
    unrelated.front() ^= 0x80;
    ASSERT_NO_FATAL_FAILURE(reply(*first, binding_response(unrelated, first->peer, peer_password)));
    ASSERT_NO_FATAL_FAILURE(reply(
        *first, binding_response(first->transaction(), first->peer, "aDifferentTestPassword0123")));
    const auto retry = receive();
    ASSERT_TRUE(retry);
    ASSERT_EQ(first->transaction(), retry->transaction());
    EXPECT_FALSE(get_attribute(retry->bytes, use_candidate));
    wtf_ice_stats_t stats {};
    ASSERT_EQ(WTF_SUCCESS, wtf_ice_get_stats(ice, &stats));
    EXPECT_EQ(2u, stats.checks_sent);
    EXPECT_EQ(0u, stats.check_responses_received);
    EXPECT_EQ(WTF_ICE_STAT_UNAVAILABLE, stats.last_rtt_us);
    wtf_ice_pair_info_t pair {};
    EXPECT_EQ(WTF_ERROR_NOT_FOUND, wtf_ice_get_nominated_pair(ice, &pair));

    // RFC 8445 §§7.2.5.3.4 and 8.1.1. A successful check precedes the
    // USE-CANDIDATE request, and successful nomination opens the path.
    ASSERT_NO_FATAL_FAILURE(
        reply(*retry, binding_response(retry->transaction(), retry->peer, peer_password)));
    const auto nomination = receive();
    ASSERT_TRUE(nomination);
    ASSERT_NO_FATAL_FAILURE(expect_binding_request(*nomination));
    EXPECT_TRUE(get_attribute(nomination->bytes, fingerprint));
    EXPECT_NE(retry->transaction(), nomination->transaction());
    const auto use = get_attribute(nomination->bytes, use_candidate);
    ASSERT_TRUE(use);
    EXPECT_TRUE(use->value.empty());
    ASSERT_NO_FATAL_FAILURE(expect_integrity(*nomination, peer_password));
    ASSERT_TRUE(await([&] {
        return state == WTF_ICE_CONNECTED;
    }, 1s));
    ASSERT_EQ(WTF_SUCCESS, wtf_ice_get_stats(ice, &stats));
    EXPECT_EQ(1u, stats.check_responses_received);
    EXPECT_EQ(WTF_ICE_STAT_UNAVAILABLE, stats.last_rtt_us);
    ASSERT_NO_FATAL_FAILURE(reply(
        *nomination, binding_response(nomination->transaction(), nomination->peer, peer_password)));
    ASSERT_TRUE(await([&] {
        return state == WTF_ICE_COMPLETED;
    }, 3s));
    ASSERT_EQ(WTF_SUCCESS, wtf_ice_get_nominated_pair(ice, &pair));
    EXPECT_TRUE(matches_endpoint(pair.local_endpoint, nomination->peer));
    EXPECT_EQ(port, pair.remote_endpoint.port);
    EXPECT_EQ(2130706431u, pair.remote_candidate.priority);
    unsigned checked_priority;
    {
        std::lock_guard lock(mutex);
        ASSERT_EQ(1u, candidate_info.size());
        checked_priority = candidate_info.front().priority;
    }
    EXPECT_EQ((110u << 24) | (checked_priority & 0xffffffu), read32(prio->value, 0));
    // RFC 8445 §6.1.2.3. Independently calculate the selected pair's 64-bit rank.
    const uint64_t controlling_priority = pair.local_candidate.priority;
    const uint64_t controlled_priority = pair.remote_candidate.priority;
    EXPECT_EQ((std::min(controlling_priority, controlled_priority) << 32)
                  + 2 * std::max(controlling_priority, controlled_priority)
                  + (controlling_priority > controlled_priority),
              pair.priority);
    ASSERT_EQ(WTF_SUCCESS, wtf_ice_get_stats(ice, &stats));
    EXPECT_EQ(3u, stats.checks_sent);
    EXPECT_EQ(2u, stats.check_responses_received);
    EXPECT_NE(WTF_ICE_STAT_UNAVAILABLE, stats.last_rtt_us);
    EXPECT_NE(WTF_ICE_STAT_UNAVAILABLE, stats.consent_age_us);
}

TEST_F(IceWireSpec, Rfc8489XorMappedAddressBecomesServerReflexiveCandidate)
{
    ASSERT_NO_FATAL_FAILURE(start(Peer::StunServer));
    const auto request = receive();
    ASSERT_TRUE(request);
    ASSERT_NO_FATAL_FAILURE(expect_binding_request(*request));

    // RFC 8445 §5.1.1.2 and RFC 8489 §§6.3.3 and 14.2. The advertised
    // server-reflexive address must match the decoded mapping supplied by STUN.
    sockaddr_storage mapped {};
    std::string mapped_ip = "192.0.2.123";
    if (address_family == AF_INET6) {
        mapped_ip = "2001:db8::123";
    }
    constexpr uint16_t mapped_port = 42424;
    ASSERT_NE(0u, set_address(mapped, mapped_ip, address_family, mapped_port));
    EXPECT_FALSE(get_attribute(request->bytes, username));
    EXPECT_FALSE(get_attribute(request->bytes, message_integrity));
    ASSERT_NO_FATAL_FAILURE(reply(*request, binding_response(request->transaction(), mapped, {})));

    ASSERT_TRUE(await([&] {
        return !signal_order.empty() && signal_order.back() == WTF_ICE_END_OF_CANDIDATES;
    }, 3s));
    std::lock_guard lock(mutex);
    EXPECT_EQ((std::vector<wtf_ice_signal_type_t> {WTF_ICE_DESCRIPTION, WTF_ICE_CANDIDATE,
                                                   WTF_ICE_CANDIDATE, WTF_ICE_END_OF_CANDIDATES}),
              signal_order);
    const auto expected = " " + mapped_ip + " " + std::to_string(mapped_port) + " typ srflx";
    EXPECT_TRUE(std::ranges::any_of(candidates, [&](const auto& candidate) {
        return candidate.find(expected) != std::string::npos;
    }));
    ASSERT_EQ(2u, candidate_info.size());
    EXPECT_EQ(WTF_ICE_CANDIDATE_SERVER_REFLEXIVE, candidate_info.back().type);
    EXPECT_EQ(mapped_port, candidate_info.back().endpoint.port);
    EXPECT_TRUE(matches_endpoint(candidate_info.back().related, request->peer));
    wtf_ice_candidate_t parsed {};
    ASSERT_EQ(WTF_SUCCESS, wtf_ice_parse_candidate(candidates.back().c_str(), &parsed));
    EXPECT_EQ(candidate_info.back().priority, parsed.priority);
    EXPECT_TRUE(matches_endpoint(parsed.endpoint, mapped));
    EXPECT_TRUE(matches_endpoint(parsed.related, request->peer));
}

TEST_F(IceWireSpec, Rfc8489ReportsStunErrorWhenGatheringOutlastsNomination)
{
    ASSERT_NO_FATAL_FAILURE(start(Peer::StunServer));
    const auto gathering = receive();
    ASSERT_TRUE(gathering);
    EXPECT_FALSE(get_attribute(gathering->bytes, username));

    ASSERT_NO_FATAL_FAILURE(nominate());
    wtf_ice_status_t status {};
    ASSERT_EQ(WTF_SUCCESS, wtf_ice_get_status(ice, &status));
    EXPECT_EQ(WTF_ICE_COMPLETED, status.state);
    EXPECT_EQ(WTF_ICE_GATHERING_ACTIVE, status.gathering);

    // RFC 8489 §§6.3.4 and 14.8. The discovery transaction fails independently of the pair.
    ASSERT_NO_FATAL_FAILURE(reply(*gathering, stun_server_error(gathering->transaction())));
    ASSERT_TRUE(await([&] {
        return !signal_order.empty() && signal_order.back() == WTF_ICE_END_OF_CANDIDATES;
    }, 3s));
    ASSERT_EQ(WTF_SUCCESS, wtf_ice_get_status(ice, &status));
    EXPECT_EQ(WTF_ICE_GATHERING_COMPLETE, status.gathering);
    EXPECT_EQ(WTF_ICE_FAILURE_NONE, status.failure);
    std::lock_guard lock(mutex);
    EXPECT_EQ((std::vector<wtf_ice_gathering_state_t> {WTF_ICE_GATHERING_ACTIVE,
                                                       WTF_ICE_GATHERING_COMPLETE}),
              gathering_states);
    ASSERT_EQ(1u, gathering_errors.size());
    const auto& error = gathering_errors.front();
    EXPECT_EQ(WTF_ICE_GATHERING_STUN_REJECTED, error.issue);
    EXPECT_EQ(WTF_ERROR_REJECTED, error.result);
    EXPECT_EQ(500u, error.stun_error_code);
    EXPECT_EQ(port, error.server.port);
    EXPECT_TRUE(matches_endpoint(error.local, gathering->peer));
}

TEST_F(IceWireSpec, Rfc8445ChecklistLimitKeepsTheHigherPriorityPair)
{
    wtf_ice_config_t config {.bind_address = address.c_str(), .max_candidate_pairs = 1};
    ASSERT_NO_FATAL_FAILURE(start(config));
    sockaddr_storage alternate {};
    const auto length = set_address(alternate, address, address_family, 0);
    const unsigned alternate_port = ice_test::bind_ephemeral(alternate, length, alternate_fd);
    ASSERT_NE(0u, alternate_port);
    ASSERT_EQ(WTF_SUCCESS, describe_peer());
    ASSERT_EQ(WTF_SUCCESS, signal_peer_candidate(port, 1000000));
    const auto lower = receive();
    ASSERT_TRUE(lower);
    ASSERT_EQ(WTF_SUCCESS, signal_peer_candidate(alternate_port, 2130706431));
    ASSERT_EQ(WTF_SUCCESS, signal_peer_end());
    // RFC 8445 §6.1.2.5 and RFC 8838 §11. A trickled higher-ranked pair replaces the low slot.
    ASSERT_NO_FATAL_FAILURE(
        reply(*lower, binding_response(lower->transaction(), lower->peer, peer_password)));
    const auto higher = receive_from(alternate_fd, 3s);
    ASSERT_TRUE(higher);
    ASSERT_NO_FATAL_FAILURE(
        reply_from(alternate_fd, *higher,
                   binding_response(higher->transaction(), higher->peer, peer_password)));
    const auto nomination = receive_from(alternate_fd, 3s);
    ASSERT_TRUE(nomination);
    ASSERT_TRUE(get_attribute(nomination->bytes, use_candidate));
    ASSERT_NO_FATAL_FAILURE(
        reply_from(alternate_fd, *nomination,
                   binding_response(nomination->transaction(), nomination->peer, peer_password)));
    ASSERT_TRUE(await([&] {
        return state == WTF_ICE_COMPLETED;
    }, 3s));
    wtf_ice_pair_info_t pair {};
    ASSERT_EQ(WTF_SUCCESS, wtf_ice_get_nominated_pair(ice, &pair));
    EXPECT_EQ(alternate_port, pair.remote_endpoint.port);
    wtf_ice_stats_t stats {};
    ASSERT_EQ(WTF_SUCCESS, wtf_ice_get_stats(ice, &stats));
    EXPECT_EQ(2u, stats.check_responses_received);
}

TEST_F(IceWireSpec, Rfc8445ChecksRankedBasesAndRejectsAnAsymmetricResponse)
{
    // Use the wildcard binding so that multiple same-family bases share one UDP port.
    ASSERT_NO_FATAL_FAILURE(start(wtf_ice_config_t {}));
    ASSERT_TRUE(await([&] {
        return !signal_order.empty() && signal_order.back() == WTF_ICE_END_OF_CANDIDATES;
    }, 3s));
    std::vector<wtf_ice_candidate_t> hosts;
    {
        std::lock_guard lock(mutex);
        hosts = candidate_info;
    }
    size_t ipv6_count = std::ranges::count_if(hosts, [](const auto& host) {
        return host.endpoint.family == WTF_ICE_ADDRESS_IPV6;
    });
    // RFC 8421 §4. The default policy alternates families while both queues have candidates.
    const auto mixed_count = 2 * std::min(ipv6_count, hosts.size() - ipv6_count);
    for (size_t i = 1; i < mixed_count; ++i) {
        EXPECT_NE(hosts[i - 1].endpoint.family, hosts[i].endpoint.family);
    }
    std::erase_if(hosts, [&](const auto& host) {
        if (address_family == AF_INET6) {
            return host.endpoint.family != WTF_ICE_ADDRESS_IPV6;
        }
        return host.endpoint.family != WTF_ICE_ADDRESS_IPV4;
    });
    if (hosts.size() < 2) {
        GTEST_SKIP() << "Requires two advertised bases in the scripted peer's address family";
    }

    ASSERT_EQ(WTF_SUCCESS, describe_peer());
    ASSERT_EQ(WTF_SUCCESS, signal_peer_candidate());
    ASSERT_EQ(WTF_SUCCESS, signal_peer_end());
    const auto highest = receive();
    const auto fallback = receive();
    ASSERT_TRUE(highest);
    ASSERT_TRUE(fallback);
    if (matches_endpoint(hosts.front().endpoint, fallback->peer)
        || memcmp(&highest->peer, &fallback->peer, highest->peer_length) == 0) {
        GTEST_SKIP() << "Requires both base addresses to deliver local UDP";
    }
    // RFC 8445 §§6.1.2.2, 6.1.2.3 and 7.2.4. Check the actual source of each request.
    EXPECT_TRUE(matches_endpoint(hosts[0].endpoint, highest->peer));
    EXPECT_TRUE(matches_endpoint(hosts[1].endpoint, fallback->peer));
    ASSERT_NE(highest->transaction(), fallback->transaction());

    // RFC 8445 §7.2.5.2.1. Answer the highest-priority check on the other local base.
    ASSERT_NO_FATAL_FAILURE(
        reply(*fallback, binding_response(highest->transaction(), highest->peer, peer_password)));
    ASSERT_NO_FATAL_FAILURE(
        reply(*fallback, binding_response(fallback->transaction(), fallback->peer, peer_password)));
    std::optional<Datagram> nomination;
    const auto deadline = Clock::now() + 3s;
    while (Clock::now() < deadline) {
        const auto packet = receive(100ms);
        if (packet && get_attribute(packet->bytes, use_candidate)) {
            nomination = packet;
            break;
        }
    }
    ASSERT_TRUE(nomination);
    EXPECT_TRUE(matches_endpoint(hosts[1].endpoint, nomination->peer));
    EXPECT_NE(fallback->transaction(), nomination->transaction());
    wtf_ice_pair_info_t pair {};
    EXPECT_EQ(WTF_ERROR_NOT_FOUND, wtf_ice_get_nominated_pair(ice, &pair));
    wtf_ice_stats_t stats {};
    ASSERT_EQ(WTF_SUCCESS, wtf_ice_get_stats(ice, &stats));
    EXPECT_EQ(1u, stats.check_responses_received);
}

TEST_F(IceWireSpec, Rfc8838IgnoresCandidateAfterRemoteEndMarker)
{
    ASSERT_NO_FATAL_FAILURE(start());
    ASSERT_EQ(WTF_SUCCESS, describe_peer());
    ASSERT_EQ(WTF_SUCCESS, signal_peer_end());

    // RFC 8838 §14. A late candidate must not create a check after the end marker.
    ASSERT_EQ(WTF_SUCCESS, signal_peer_candidate());
    EXPECT_FALSE(receive(400ms));
    std::lock_guard lock(mutex);
    EXPECT_EQ(WTF_ICE_CHECKING, state);
}

TEST_F(IceWireSpec, Rfc8839ValidatesCredentialSyntaxOnSignalingBoundary)
{
    ASSERT_NO_FATAL_FAILURE(start());

    // RFC 8839 §5.4. The ufrag uses 4–256 ice-char and the password uses
    // 22–256. Rejected inputs must leave the generation able to accept valid credentials.
    const auto valid = [](std::string_view value, size_t minimum) {
        return value.size() >= minimum && value.size() <= 256
            && value.find_first_not_of(
                   "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
            == std::string_view::npos;
    };
    {
        std::lock_guard lock(mutex);
        EXPECT_TRUE(valid(local_ufrag, 4));
        EXPECT_TRUE(valid(local_password, 22));
    }
    EXPECT_EQ(WTF_ERROR_INVALID_PARAMETER, describe_peer("abc"));
    EXPECT_EQ(WTF_ERROR_INVALID_PARAMETER, describe_peer("bad:fragment"));
    EXPECT_EQ(WTF_ERROR_INVALID_PARAMETER, describe_peer(std::string(257, 'a').c_str()));
    EXPECT_EQ(WTF_ERROR_INVALID_PARAMETER, describe_peer(peer_ufrag, std::string(21, 'a').c_str()));
    EXPECT_EQ(WTF_ERROR_INVALID_PARAMETER,
              describe_peer(peer_ufrag, std::string(257, 'a').c_str()));
    EXPECT_EQ(WTF_ERROR_INVALID_PARAMETER, describe_peer(peer_ufrag, "contains-invalid-character"));
    EXPECT_EQ(WTF_SUCCESS, describe_peer());
}

TEST_F(IceWireSpec, Rfc8863PacStartsWithCredentialsAndDefersEmptyChecklistFailure)
{
    ASSERT_NO_FATAL_FAILURE(start());
    ASSERT_TRUE(await([&] {
        return !signal_order.empty() && signal_order.back() == WTF_ICE_END_OF_CANDIDATES;
    }, 3s));
    EXPECT_FALSE(await([&] {
        return state == WTF_ICE_FAILED;
    }, 250ms));

    // RFC 8863 §4. Deliver the remote credentials after local gathering.
    // The empty checklist must stay running through libwtf's 39.5-second PAC interval.
    const auto credentials_sent = Clock::now();
    ASSERT_EQ(WTF_SUCCESS, describe_peer());
    ASSERT_EQ(WTF_SUCCESS, signal_peer_end());
    ASSERT_TRUE(await([&] {
        return state == WTF_ICE_FAILED;
    }, 42s));
    std::lock_guard lock(mutex);
    EXPECT_GE(transition_at - credentials_sent, 39490ms);
    EXPECT_EQ(WTF_ERROR_CONNECTION_ABORTED, result);
    wtf_ice_status_t status {};
    ASSERT_EQ(WTF_SUCCESS, wtf_ice_get_status(ice, &status));
    EXPECT_EQ(WTF_ICE_FAILURE_CHECKLIST_EXHAUSTED, status.failure);
}

TEST_F(IceWireSpec, Rfc7675ConsentUsesFreshRequestsAndExpiresWithoutValidResponses)
{
    ASSERT_NO_FATAL_FAILURE(start());
    ASSERT_NO_FATAL_FAILURE(nominate());

    // RFC 7675 §5.1. Requests are authenticated, freshly identified and paced
    // within the default 4–6 second interval on the nominated UDP tuple.
    const auto first = receive(7s);
    const auto first_at = Clock::now();
    ASSERT_TRUE(first);
    ASSERT_NO_FATAL_FAILURE(expect_binding_request(*first));
    ASSERT_NO_FATAL_FAILURE(expect_integrity(*first, peer_password));
    EXPECT_GE(first_at - last_valid_response, 3900ms);
    EXPECT_LE(first_at - last_valid_response, 6600ms);
    last_valid_response = Clock::now();
    ASSERT_NO_FATAL_FAILURE(
        reply(*first, binding_response(first->transaction(), first->peer, peer_password)));
    const auto second = receive(7s);
    const auto second_at = Clock::now();
    ASSERT_TRUE(second);
    ASSERT_NO_FATAL_FAILURE(expect_binding_request(*second));
    ASSERT_NO_FATAL_FAILURE(expect_integrity(*second, peer_password));
    EXPECT_NE(first->transaction(), second->transaction());
    EXPECT_EQ(first->peer_length, second->peer_length);
    EXPECT_EQ(0, memcmp(&first->peer, &second->peer, first->peer_length));
    EXPECT_GE(second_at - first_at, 3900ms);
    EXPECT_LE(second_at - first_at, 6600ms);

    // RFC 7675 §5.1 and RFC 8489 §9.1.4. A response with a bad HMAC
    // cannot refresh consent. Time expiry from the last authenticated response.
    ASSERT_NO_FATAL_FAILURE(
        reply(*second,
              binding_response(second->transaction(), second->peer, "aDifferentTestPassword0123")));
    ASSERT_TRUE(await([&] {
        return state == WTF_ICE_FAILED;
    }, 27s));
    {
        std::lock_guard lock(mutex);
        EXPECT_GE(transition_at - last_valid_response, 29800ms);
        EXPECT_LE(transition_at - last_valid_response, 31s);
        EXPECT_EQ(WTF_ERROR_CONNECTION_ABORTED, result);
    }
    wtf_interface_info_t interface {};
    EXPECT_EQ(WTF_ERROR_INVALID_STATE, wtf_ice_get_local_interface(ice, &interface));
    wtf_ice_status_t status {};
    ASSERT_EQ(WTF_SUCCESS, wtf_ice_get_status(ice, &status));
    EXPECT_EQ(WTF_ICE_FAILURE_CONSENT_EXPIRED, status.failure);
    wtf_ice_stats_t stats {};
    ASSERT_EQ(WTF_SUCCESS, wtf_ice_get_stats(ice, &stats));
    EXPECT_GE(stats.consent_requests_sent, 2u);
    EXPECT_EQ(1u, stats.consent_responses_received);
    EXPECT_GE(stats.consent_age_us, 29800000u);
}

}  // namespace
