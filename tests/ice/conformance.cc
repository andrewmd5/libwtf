#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <deque>
#include <gtest/gtest.h>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "udp_fixture.h"
#include "wtf_ice.h"

namespace {
using namespace std::chrono_literals;
using ice_test::bind_ephemeral;
using ice_test::test_address;

struct Leg;

struct Signal {
    Leg* destination;
    wtf_ice_signal_type_t type;
    std::string ufrag;
    std::string payload;
};

struct Bus {
    std::mutex mutex;
    std::deque<Signal> queue;
};

struct Leg {
    Bus* bus = nullptr;
    Leg* remote = nullptr;
    wtf_ice_t* ice = nullptr;
    std::atomic<wtf_ice_state_t> state {WTF_ICE_NEW};
    std::atomic<wtf_result_t> result {WTF_SUCCESS};
    std::vector<wtf_ice_signal_type_t> emitted;
    std::vector<wtf_ice_state_t> transitions;
    std::string ufrag;
    unsigned candidate_port = 0;
};

struct Pair {
    Leg client;
    Leg server;
};

struct Watch {
    wtf_ice_role_t role = WTF_ICE_CONTROLLING;
    std::atomic<wtf_session_state_t> state {WTF_SESSION_HANDSHAKING};
    std::atomic<unsigned> migrations {0};
    std::atomic<wtf_result_t> migration_result {WTF_ERROR_INTERNAL};
    std::atomic<unsigned> validated_ice {0};
    std::mutex mutex;
    std::vector<wtf_session_t*> accepted;
    std::string stream_bytes;
    std::atomic<unsigned> streams_opened {0};
};

#ifdef WTF_ENABLE_LOGGING
struct LogWatch {
    std::atomic<unsigned> binding_errors {0};
    std::atomic<unsigned> invalid_candidates {0};
};

static void on_log(wtf_log_level_t level, const char* component, const char* file, int line,
                   const char* message, void* context)
{
    if (strcmp(component, "ice") != 0) {
        return;
    }
    auto& logs = *static_cast<LogWatch*>(context);
    if (level == WTF_LOG_LEVEL_WARN && strstr(message, "Address already in use")) {
        ++logs.binding_errors;
    } else if (level == WTF_LOG_LEVEL_ERROR && strstr(file, "agent.c") && line > 0
               && strcmp(message, "Failed to parse remote ICE candidate") == 0) {
        ++logs.invalid_candidates;
    }
}
#endif

static void on_signal(wtf_ice_t*, const wtf_ice_signal_t* signal, void* context)
{
    auto& leg = *static_cast<Leg*>(context);
    std::lock_guard guard(leg.bus->mutex);
    std::string payload;
    if (signal->type == WTF_ICE_DESCRIPTION) {
        payload = signal->password;
    }
    if (signal->type == WTF_ICE_CANDIDATE) {
        payload = signal->candidate;
        std::istringstream parts(payload);
        std::string foundation, protocol, ip;
        unsigned component, priority, port;
        if (parts >> foundation >> component >> protocol >> priority >> ip >> port) {
            leg.candidate_port = port;
        }
    }
    leg.emitted.push_back(signal->type);
    leg.ufrag = signal->ufrag;
    leg.bus->queue.push_back({leg.remote, signal->type, signal->ufrag, std::move(payload)});
}

static void on_state(wtf_ice_t*, wtf_ice_state_t state, wtf_result_t result, void* context)
{
    auto& leg = *static_cast<Leg*>(context);
    std::lock_guard guard(leg.bus->mutex);
    leg.transitions.push_back(state);
    leg.result = result;
    leg.state = state;
}

static void on_stream(const wtf_stream_event_t* event)
{
    if (event->type != WTF_STREAM_EVENT_DATA_RECEIVED) {
        return;
    }
    auto& watch = *static_cast<Watch*>(event->user_context);
    std::lock_guard guard(watch.mutex);
    for (uint32_t i = 0; i < event->data_received.buffer_count; ++i) {
        const auto& bytes = event->data_received.buffers[i];
        watch.stream_bytes.append(reinterpret_cast<const char*>(bytes.data), bytes.length);
    }
}

static void on_session(const wtf_session_event_t* event)
{
    auto& watch = *static_cast<Watch*>(event->user_context);
    if (event->type == WTF_SESSION_EVENT_CONNECTED) {
        if (watch.role == WTF_ICE_CONTROLLED) {
            wtf_session_ref(event->session);
            std::lock_guard guard(watch.mutex);
            watch.accepted.push_back(event->session);
        }
        watch.state = WTF_SESSION_CONNECTED;
    } else if (event->type == WTF_SESSION_EVENT_DISCONNECTED) {
        watch.state = WTF_SESSION_CLOSED;
    } else if (event->type == WTF_SESSION_EVENT_ICE_MIGRATION_COMPLETE) {
        watch.migration_result = event->ice_migration_complete.result;
        ++watch.migrations;
    } else if (event->type == WTF_SESSION_EVENT_STREAM_OPENED && watch.role == WTF_ICE_CONTROLLED) {
        ++watch.streams_opened;
        auto* stream = event->stream_opened.stream;
        wtf_stream_set_context(stream, &watch);
        wtf_stream_set_callback(stream, on_stream);
    }
}

static wtf_connection_decision_t on_connect(const wtf_connection_request_t* request,
                                            wtf_connection_response_t*, void* context)
{
    auto& watch = *static_cast<Watch*>(context);
    wtf_ice_t* ice = nullptr;
    if (wtf_connection_request_get_ice(request, &ice) != WTF_SUCCESS) {
        return WTF_CONNECTION_REJECT;
    }
    ++watch.validated_ice;
    wtf_ice_unref(ice);
    return WTF_CONNECTION_ACCEPT;
}

class IceConformance : public testing::Test {
  protected:
    std::string address;
    int address_family = AF_UNSPEC;
    Bus bus;
    Watch client_watch, second_watch, server_watch;
#ifdef WTF_ENABLE_LOGGING
    LogWatch server_logs, client_logs, second_logs;
#endif
    std::vector<std::unique_ptr<Pair>> pairs;
    std::vector<wtf_session_t*> sessions;
    std::vector<wtf_stream_t*> streams;
    wtf_context_t* client_ctx = nullptr;
    wtf_context_t* second_ctx = nullptr;
    wtf_context_t* server_ctx = nullptr;
    wtf_server_t* server = nullptr;

    void SetUp() override
    {
        address = test_address(address_family);
        if (address.empty()) {
            GTEST_SKIP() << "Needs a non-loopback interface that can deliver local UDP";
        }
        wtf_context_config_t context {};
        context.log_level = WTF_LOG_LEVEL_ERROR;
#ifdef WTF_ENABLE_LOGGING
        context.log_level = WTF_LOG_LEVEL_WARN;
        context.log_callback = on_log;
        context.log_user_context = &server_logs;
#endif
        ASSERT_EQ(WTF_SUCCESS, wtf_context_create(&context, &server_ctx));
#ifdef WTF_ENABLE_LOGGING
        context.log_user_context = &client_logs;
#endif
        ASSERT_EQ(WTF_SUCCESS, wtf_context_create(&context, &client_ctx));
#ifdef WTF_ENABLE_LOGGING
        context.log_user_context = &second_logs;
#endif
        ASSERT_EQ(WTF_SUCCESS, wtf_context_create(&context, &second_ctx));
        server_watch.role = WTF_ICE_CONTROLLED;
        wtf_certificate_config_t cert {};
        cert.cert_type = WTF_CERT_TYPE_FILE;
        cert.cert_data.file.cert_path = WTF_TEST_CERT_DIR "/localhost.crt";
        cert.cert_data.file.key_path = WTF_TEST_CERT_DIR "/localhost.key";
        wtf_server_config_t config {};
        config.host = "127.0.0.1";
        config.port = 0;
        config.cert_config = &cert;
        config.draft = WTF_WEBTRANSPORT_DRAFT_07;
        config.enable_migration = true;
        config.session_callback = on_session;
        config.connection_validator = on_connect;
        config.user_context = &server_watch;
        ASSERT_EQ(WTF_SUCCESS, wtf_server_create(server_ctx, &config, &server));
        ASSERT_EQ(WTF_SUCCESS, wtf_server_start(server));
    }

    void TearDown() override
    {
        for (auto* stream : streams) {
            wtf_stream_unref(stream);
        }
        for (auto* session : sessions) {
            wtf_session_unref(session);
        }
        for (auto& pair : pairs) {
            wtf_ice_close(pair->client.ice);
            wtf_ice_close(pair->server.ice);
        }
        wtf_context_destroy(client_ctx);
        wtf_context_destroy(second_ctx);
        wtf_context_destroy(server_ctx);
        for (auto* session : server_watch.accepted) {
            wtf_session_unref(session);
        }
        for (auto& pair : pairs) {
            wtf_ice_unref(pair->client.ice);
            wtf_ice_unref(pair->server.ice);
        }
    }

    wtf_ice_config_t config(Leg& leg, wtf_ice_role_t role)
    {
        wtf_ice_config_t cfg {};
        cfg.role = role;
        cfg.bind_address = address.c_str();
        cfg.on_signal = on_signal;
        cfg.on_state = on_state;
        cfg.user_context = &leg;
        return cfg;
    }

    Pair& pair()
    {
        auto& p = *pairs.emplace_back(std::make_unique<Pair>());
        p.client.bus = p.server.bus = &bus;
        p.client.remote = &p.server;
        p.server.remote = &p.client;
        return p;
    }

    void pump(bool descriptions_only = false)
    {
        for (;;) {
            Signal copied {};
            {
                std::lock_guard guard(bus.mutex);
                auto next = std::find_if(bus.queue.begin(), bus.queue.end(), [&](const auto& s) {
                    return !descriptions_only || s.type == WTF_ICE_DESCRIPTION;
                });
                if (next == bus.queue.end()) {
                    return;
                }
                copied = std::move(*next);
                bus.queue.erase(next);
            }
            wtf_ice_signal_t signal {};
            signal.type = copied.type;
            signal.ufrag = copied.ufrag.c_str();
            if (signal.type == WTF_ICE_DESCRIPTION) {
                signal.password = copied.payload.c_str();
            } else if (signal.type == WTF_ICE_CANDIDATE) {
                signal.candidate = copied.payload.c_str();
            }
            if (copied.destination->state != WTF_ICE_CLOSED
                && copied.destination->state != WTF_ICE_FAILED) {
                EXPECT_EQ(WTF_SUCCESS,
                          wtf_ice_apply_remote_signal(copied.destination->ice, &signal));
            }
        }
    }

    template <class Predicate>
    bool wait(Predicate done, bool descriptions_only = false,
              std::chrono::milliseconds timeout = 8s)
    {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        while (std::chrono::steady_clock::now() < deadline) {
            pump(descriptions_only);
            if (done()) {
                return true;
            }
            std::this_thread::sleep_for(2ms);
        }
        return done();
    }

    bool gathered(const Pair& p)
    {
        std::lock_guard guard(bus.mutex);
        return p.client.candidate_port && p.server.candidate_port && !p.client.emitted.empty()
            && p.client.emitted.back() == WTF_ICE_END_OF_CANDIDATES && !p.server.emitted.empty()
            && p.server.emitted.back() == WTF_ICE_END_OF_CANDIDATES;
    }

    void start(Pair& p, wtf_context_t* ctx = nullptr, uint16_t port_min = 0, uint16_t port_max = 0,
               wtf_ice_socket_mode_t mode = WTF_ICE_PER_PEER_SOCKET)
    {
        auto a = config(p.client, WTF_ICE_CONTROLLING);
        auto b = config(p.server, WTF_ICE_CONTROLLED);
        b.socket_mode = mode;
        b.port_min = port_min;
        b.port_max = port_max;
        if (!ctx) {
            ctx = client_ctx;
        }
        ASSERT_EQ(WTF_SUCCESS, wtf_ice_create(ctx, &a, &p.client.ice));
        ASSERT_EQ(WTF_SUCCESS, wtf_ice_create(server_ctx, &b, &p.server.ice));
        ASSERT_EQ(WTF_SUCCESS, wtf_server_attach_ice(server, p.server.ice));
        ASSERT_EQ(WTF_SUCCESS, wtf_ice_start(p.server.ice));
        ASSERT_EQ(WTF_SUCCESS, wtf_ice_start(p.client.ice));
    }

    wtf_client_t* open(Pair& p, Watch& watch, wtf_context_t* ctx)
    {
        wtf_client_config_t cfg {};
        // ICE supplies the UDP port. The URL hostname is used for certificate verification.
        cfg.url = "https://localhost:1/session";
        cfg.pinned_server_certificate_file = WTF_TEST_CERT_DIR "/localhost.crt";
        cfg.draft = WTF_WEBTRANSPORT_DRAFT_07;
        cfg.enable_migration = true;
        cfg.session_callback = on_session;
        cfg.user_context = &watch;
        wtf_client_t* client = nullptr;
        if (wtf_client_create_ice(ctx, &cfg, p.client.ice, &client) != WTF_SUCCESS) {
            return nullptr;
        }
        wtf_session_t* session = nullptr;
        if (wtf_client_open(client, &session) != WTF_SUCCESS) {
            return nullptr;
        }
        sessions.push_back(session);
        return client;
    }

    bool ready(const Pair& p)
    {
        return wait([&] {
            return p.client.state == WTF_ICE_FAILED || p.server.state == WTF_ICE_FAILED
                || (p.client.state == WTF_ICE_COMPLETED && p.server.state == WTF_ICE_COMPLETED);
        }) && p.client.state == WTF_ICE_COMPLETED
            && p.server.state == WTF_ICE_COMPLETED;
    }

    void prepare(Pair& replacement, wtf_session_t* client_session, wtf_session_t* server_session)
    {
        auto client = config(replacement.client, WTF_ICE_CONTROLLING);
        auto server = config(replacement.server, WTF_ICE_CONTROLLED);
        ASSERT_EQ(
            WTF_SUCCESS,
            wtf_session_prepare_ice_migration(client_session, &client, &replacement.client.ice));
        ASSERT_EQ(
            WTF_SUCCESS,
            wtf_session_prepare_ice_migration(server_session, &server, &replacement.server.ice));
        ASSERT_EQ(WTF_SUCCESS, wtf_ice_start(replacement.server.ice));
        ASSERT_EQ(WTF_SUCCESS, wtf_ice_start(replacement.client.ice));
        ASSERT_TRUE(ready(replacement));
    }
};

class IceApiSpec : public IceConformance {};

static uint16_t session_peer_port(wtf_session_t* session)
{
    sockaddr_storage address {};
    size_t size = sizeof(address);
    const auto result = wtf_session_get_peer_address(session, &address, &size);
    EXPECT_EQ(WTF_SUCCESS, result);
    if (result != WTF_SUCCESS) {
        return 0;
    }
    if (address.ss_family == AF_INET) {
        return ntohs(reinterpret_cast<const sockaddr_in*>(&address)->sin_port);
    }
    if (address.ss_family == AF_INET6) {
        return ntohs(reinterpret_cast<const sockaddr_in6*>(&address)->sin6_port);
    }
    ADD_FAILURE() << "Unexpected peer address family " << address.ss_family;
    return 0;
}

TEST_F(IceApiSpec, OrderedTrickleAndGenerationValidation)
{
    auto& initial = pair();
    start(initial);
    ASSERT_TRUE(wait([&] {
        return gathered(initial);
    }, true));
    pump(true);
    EXPECT_EQ(WTF_ICE_CHECKING, initial.client.state);
    EXPECT_EQ(WTF_ICE_CHECKING, initial.server.state);

    // RFC 8838 §§9 and 13. Preserve description/candidate/end order within one generation.
    {
        std::lock_guard guard(bus.mutex);
        EXPECT_EQ(WTF_ICE_DESCRIPTION, initial.client.emitted.front());
        EXPECT_EQ(WTF_ICE_DESCRIPTION, initial.server.emitted.front());
        EXPECT_NE(0u, initial.client.candidate_port);
    }
    // RFC 8838 §§9 and 15. A different username fragment identifies a different generation.
    const wtf_ice_signal_t stray {.type = WTF_ICE_END_OF_CANDIDATES, .ufrag = "stale1"};
    EXPECT_EQ(WTF_ERROR_INVALID_STATE, wtf_ice_apply_remote_signal(initial.client.ice, &stray));
    std::string remote_ufrag;
    {
        std::lock_guard guard(bus.mutex);
        remote_ufrag = initial.server.ufrag;
    }
    // RFC 8839 §5.1 candidate syntax and RFC 8445 §5.1.2 priority bounds.
    const char* invalid_candidates[] = {
        "candidate:1 1 UDP 4294967296 192.0.2.1 4000 typ host",
        "candidate:1 1 UDP 2147483648 192.0.2.1 4000 typ host",
        "candidate:1 1 UDP 2114977791 192.0.2.1 65536 typ host",
        "candidate:1 1 UDP 2114977791 192.0.2.1 +4000 typ host",
        "candidate:1 1 UDP 2114977791 169.254.1.1 4000 typ host",
        "candidate:1 1 UDP 2114977791 fe80::1 4000 typ host",
        "candidate:1 1 UDP 2114977791 192.0.2.1 4000 typ host\r\na=end-of-candidates"};
    for (const char* candidate : invalid_candidates) {
        const wtf_ice_signal_t signal {
            .type = WTF_ICE_CANDIDATE, .ufrag = remote_ufrag.c_str(), .candidate = candidate};
        EXPECT_EQ(WTF_ERROR_INVALID_PARAMETER,
                  wtf_ice_apply_remote_signal(initial.client.ice, &signal));
    }
    ASSERT_TRUE(ready(initial)) << initial.client.result << ", " << initial.server.result;
    {
        std::lock_guard guard(bus.mutex);
        const std::vector<wtf_ice_state_t> expected {WTF_ICE_CHECKING, WTF_ICE_CONNECTED,
                                                     WTF_ICE_COMPLETED};
        EXPECT_EQ(expected, initial.client.transitions);
        EXPECT_EQ(expected, initial.server.transitions);
    }
    ASSERT_NE(nullptr, open(initial, client_watch, client_ctx));
    ASSERT_TRUE(wait([&] {
        return client_watch.state == WTF_SESSION_CONNECTED;
    }));
    EXPECT_EQ(1u, server_watch.validated_ice);
    wtf_interface_info_t interface {};
    EXPECT_EQ(WTF_SUCCESS, wtf_ice_get_local_interface(initial.client.ice, &interface));
    EXPECT_NE(0u, interface.index);
}

TEST_F(IceApiSpec, LiveMigrationPreservesSessionAndStream)
{
    auto& initial = pair();
    start(initial);
    ASSERT_TRUE(ready(initial));
    auto* client = open(initial, client_watch, client_ctx);
    ASSERT_NE(nullptr, client);
    ASSERT_TRUE(wait([&] {
        return client_watch.state == WTF_SESSION_CONNECTED
            && server_watch.state == WTF_SESSION_CONNECTED;
    }));
    auto* client_session = sessions.front();
    auto* server_session = server_watch.accepted.front();
    const auto original_client_port = session_peer_port(server_session);
    const auto original_server_port = session_peer_port(client_session);
    wtf_ice_pair_info_t original_path {};
    ASSERT_EQ(WTF_SUCCESS, wtf_session_get_ice_path(client_session, &original_path));
    EXPECT_EQ(original_client_port, original_path.local_endpoint.port);
    EXPECT_EQ(original_server_port, original_path.remote_endpoint.port);

    wtf_stream_t* stream = nullptr;
    ASSERT_EQ(WTF_SUCCESS,
              wtf_session_create_stream(client_session, WTF_STREAM_BIDIRECTIONAL, nullptr, nullptr,
                                        &stream));
    streams.push_back(stream);
    ASSERT_EQ(WTF_SUCCESS, wtf_stream_send_copy(stream, "before", 6, false));
    ASSERT_TRUE(wait([&] {
        std::lock_guard guard(server_watch.mutex);
        return server_watch.stream_bytes == "before";
    }));

    auto& replacement = pair();
    ASSERT_NO_FATAL_FAILURE(prepare(replacement, client_session, server_session));
    wtf_ice_pair_info_t prepared_path {}, active_path {};
    ASSERT_EQ(WTF_SUCCESS, wtf_ice_get_nominated_pair(replacement.client.ice, &prepared_path));
    ASSERT_EQ(WTF_SUCCESS, wtf_session_get_ice_path(client_session, &active_path));
    EXPECT_NE(original_path.generation, prepared_path.generation);
    EXPECT_EQ(original_path.generation, active_path.generation);
    unsigned replacement_client_port;
    {
        std::lock_guard guard(bus.mutex);
        replacement_client_port = replacement.client.candidate_port;
        EXPECT_EQ(original_client_port, initial.client.candidate_port);
        EXPECT_EQ(original_server_port, initial.server.candidate_port);
        EXPECT_EQ(original_server_port, replacement.server.candidate_port);
        EXPECT_NE(original_client_port, replacement_client_port);
        EXPECT_NE(initial.client.ufrag, replacement.client.ufrag);
        EXPECT_NE(initial.server.ufrag, replacement.server.ufrag);
    }
    // RFC 9000 §§8.2, 9.1. A replacement path can be checked and activated
    // without re-opening the WebTransport session or its existing streams.
    ASSERT_EQ(WTF_SUCCESS, wtf_client_migrate_ice(client, replacement.client.ice));
    ASSERT_TRUE(wait([&] {
        return client_watch.migrations.load() != 0;
    }));
    ASSERT_EQ(WTF_SUCCESS, client_watch.migration_result);
    ASSERT_TRUE(wait([&] {
        return server_watch.migrations.load() != 0;
    }));
    EXPECT_EQ(WTF_SUCCESS, server_watch.migration_result);
    EXPECT_EQ(replacement_client_port, session_peer_port(server_session));
    EXPECT_EQ(original_server_port, session_peer_port(client_session));
    ASSERT_EQ(WTF_SUCCESS, wtf_session_get_ice_path(client_session, &active_path));
    EXPECT_EQ(prepared_path.generation, active_path.generation);
    EXPECT_EQ(replacement_client_port, active_path.local_endpoint.port);
    EXPECT_EQ(original_server_port, active_path.remote_endpoint.port);
    EXPECT_EQ(WTF_ERROR_INVALID_STATE,
              wtf_session_cancel_ice_migration(client_session, replacement.client.ice));
    EXPECT_EQ(WTF_SESSION_CONNECTED, wtf_session_get_state(client_session));

    ASSERT_EQ(WTF_SUCCESS, wtf_stream_send_copy(stream, "after", 5, false));
    ASSERT_TRUE(wait([&] {
        std::lock_guard guard(server_watch.mutex);
        return server_watch.stream_bytes == "beforeafter";
    }));
    EXPECT_EQ(1u, server_watch.streams_opened);
}

TEST_F(IceConformance, CancelPreparedMigrationKeepsCurrentConnection)
{
    auto& initial = pair();
    start(initial);
    ASSERT_TRUE(ready(initial));
    auto* client = open(initial, client_watch, client_ctx);
    ASSERT_NE(nullptr, client);
    ASSERT_TRUE(wait([&] {
        return client_watch.state == WTF_SESSION_CONNECTED
            && server_watch.state == WTF_SESSION_CONNECTED;
    }));

    auto& next = pair();
    auto a = config(next.client, WTF_ICE_CONTROLLING);
    auto b = config(next.server, WTF_ICE_CONTROLLED);
    auto* client_session = sessions.front();
    auto* server_session = server_watch.accepted.front();
    ASSERT_EQ(WTF_SUCCESS, wtf_session_prepare_ice_migration(client_session, &a, &next.client.ice));
    ASSERT_EQ(WTF_SUCCESS, wtf_session_prepare_ice_migration(server_session, &b, &next.server.ice));
    ASSERT_EQ(WTF_SUCCESS, wtf_session_cancel_ice_migration(client_session, next.client.ice));
    ASSERT_EQ(WTF_SUCCESS, wtf_session_cancel_ice_migration(server_session, next.server.ice));
    EXPECT_EQ(WTF_ERROR_INVALID_STATE, wtf_client_migrate_ice(client, next.client.ice));

    wtf_stream_t* stream = nullptr;
    ASSERT_EQ(WTF_SUCCESS,
              wtf_session_create_stream(client_session, WTF_STREAM_BIDIRECTIONAL, nullptr, nullptr,
                                        &stream));
    streams.push_back(stream);
    ASSERT_EQ(WTF_SUCCESS, wtf_stream_send_copy(stream, "active", 6, false));
    ASSERT_TRUE(wait([&] {
        std::lock_guard guard(server_watch.mutex);
        return server_watch.stream_bytes == "active";
    }));
    EXPECT_EQ(0u, client_watch.migrations);
}

// RFC 9000 §8.2.4. Abandon an unanswered probe and keep the old path usable.
TEST_F(IceApiSpec, SubmittedMigrationReportsPathValidationTimeout)
{
    auto& initial = pair();
    start(initial);
    ASSERT_TRUE(ready(initial));
    auto* client = open(initial, client_watch, client_ctx);
    ASSERT_NE(nullptr, client);
    ASSERT_TRUE(wait([&] {
        return client_watch.state == WTF_SESSION_CONNECTED
            && server_watch.state == WTF_SESSION_CONNECTED;
    }));

    auto* client_session = sessions.front();
    auto* server_session = server_watch.accepted.front();
    const auto original_client_port = session_peer_port(server_session);
    auto& replacement = pair();
    ASSERT_NO_FATAL_FAILURE(prepare(replacement, client_session, server_session));
    ASSERT_EQ(WTF_SUCCESS,
              wtf_session_cancel_ice_migration(server_session, replacement.server.ice));
    ASSERT_EQ(WTF_SUCCESS, wtf_client_migrate_ice(client, replacement.client.ice));
    ASSERT_TRUE(wait([&] {
        return client_watch.migrations.load() != 0;
    }));
    EXPECT_EQ(1u, client_watch.migrations);
    EXPECT_EQ(WTF_ERROR_TIMEOUT, client_watch.migration_result);
    EXPECT_EQ(WTF_SESSION_CONNECTED, wtf_session_get_state(client_session));

    wtf_stream_t* stream = nullptr;
    ASSERT_EQ(WTF_SUCCESS,
              wtf_session_create_stream(client_session, WTF_STREAM_BIDIRECTIONAL, nullptr, nullptr,
                                        &stream));
    streams.push_back(stream);
    ASSERT_EQ(WTF_SUCCESS, wtf_stream_send_copy(stream, "active", 6, false));
    ASSERT_TRUE(wait([&] {
        std::lock_guard guard(server_watch.mutex);
        return server_watch.stream_bytes == "active";
    }));
    EXPECT_EQ(original_client_port, session_peer_port(server_session));
}

TEST_F(IceConformance, PerPeerPortsAreDistinct)
{
    auto& first = pair();
    auto& second = pair();
    start(first);
    ASSERT_TRUE(ready(first));
    uint16_t first_port;
    {
        std::lock_guard guard(bus.mutex);
        first_port = first.server.candidate_port;
    }
    uint16_t port_min = first_port;
    uint16_t port_max = first_port;
    if (first_port <= UINT16_MAX - 4) {
        port_max += 4;
    } else {
        port_min -= 4;
    }
    start(second, second_ctx, port_min, port_max);
    ASSERT_TRUE(ready(second));
    std::lock_guard guard(bus.mutex);
    EXPECT_NE(first.server.candidate_port, second.server.candidate_port);
    EXPECT_GE(second.server.candidate_port, port_min);
    EXPECT_LE(second.server.candidate_port, port_max);
}

TEST_F(IceConformance, InterfacePolicyExcludesTheBoundBase)
{
    auto& initial = pair();
    start(initial);
    ASSERT_TRUE(ready(initial));
    wtf_ice_pair_info_t selected {};
    ASSERT_EQ(WTF_SUCCESS, wtf_ice_get_nominated_pair(initial.client.ice, &selected));

    auto& excluded = pair();
    wtf_ice_interface_rule_t rule {selected.local_interface.type, WTF_ICE_INTERFACE_EXCLUDE};
    auto settings = config(excluded.client, WTF_ICE_CONTROLLING);
    settings.interface_rules = &rule;
    settings.interface_rule_count = 1;
    ASSERT_EQ(WTF_SUCCESS, wtf_ice_create(second_ctx, &settings, &excluded.client.ice));
    rule.preference = WTF_ICE_INTERFACE_DEFAULT;  // Creation must have copied the rule.
    EXPECT_EQ(WTF_ERROR_NOT_FOUND, wtf_ice_start(excluded.client.ice));
    wtf_ice_status_t status {};
    ASSERT_EQ(WTF_SUCCESS, wtf_ice_get_status(excluded.client.ice, &status));
    EXPECT_EQ(WTF_ICE_FAILED, status.state);
    EXPECT_EQ(WTF_ICE_GATHERING_COMPLETE, status.gathering);
    EXPECT_EQ(WTF_ICE_FAILURE_NO_LOCAL_CANDIDATES, status.failure);
    wtf_ice_pair_info_t absent {};
    EXPECT_EQ(WTF_ERROR_NOT_FOUND, wtf_ice_get_nominated_pair(excluded.client.ice, &absent));
}

TEST_F(IceConformance, ExhaustedUdpRangeReportsAddressInUse)
{
    auto& occupied = pair();
    start(occupied);
    ASSERT_TRUE(ready(occupied));

    auto& attempt = pair();
    auto settings = config(attempt.server, WTF_ICE_CONTROLLED);
    {
        std::lock_guard guard(bus.mutex);
        settings.port_min = settings.port_max = occupied.server.candidate_port;
    }
    ASSERT_EQ(WTF_SUCCESS, wtf_ice_create(server_ctx, &settings, &attempt.server.ice));
    ASSERT_EQ(WTF_SUCCESS, wtf_server_attach_ice(server, attempt.server.ice));
    EXPECT_EQ(WTF_ERROR_ADDRESS_IN_USE, wtf_ice_start(attempt.server.ice));
    ASSERT_TRUE(wait([&] {
        return attempt.server.state == WTF_ICE_FAILED;
    }));
    EXPECT_EQ(WTF_ERROR_ADDRESS_IN_USE, attempt.server.result);
#ifdef WTF_ENABLE_LOGGING
    EXPECT_EQ(1u, server_logs.binding_errors);
#endif
}

#ifdef WTF_ENABLE_LOGGING
TEST_F(IceConformance, LibjuiceLogsUseTheOwningContextAndItsLogLevel)
{
    auto& initial = pair();
    start(initial);
    ASSERT_TRUE(wait([&] {
        return gathered(initial);
    }, true));
    pump(true);
    std::string client_ufrag;
    {
        std::lock_guard guard(bus.mutex);
        client_ufrag = initial.client.ufrag;
    }
    const wtf_ice_signal_t signal {
        .type = WTF_ICE_CANDIDATE, .ufrag = client_ufrag.c_str(), .candidate = "candidate:1"};
    EXPECT_EQ(WTF_ERROR_INVALID_PARAMETER,
              wtf_ice_apply_remote_signal(initial.server.ice, &signal));
    ASSERT_TRUE(wait([&] {
        return server_logs.invalid_candidates.load() == 1;
    }, true));

    ASSERT_EQ(WTF_SUCCESS, wtf_context_set_log_level(server_ctx, WTF_LOG_LEVEL_NONE));
    EXPECT_EQ(WTF_ERROR_INVALID_PARAMETER,
              wtf_ice_apply_remote_signal(initial.server.ice, &signal));
    wtf_ice_close(initial.server.ice);
    ASSERT_TRUE(wait([&] {
        return initial.server.state == WTF_ICE_CLOSED;
    }, true));
    EXPECT_EQ(1u, server_logs.invalid_candidates);
    EXPECT_EQ(0u, client_logs.invalid_candidates);
    EXPECT_EQ(0u, second_logs.invalid_candidates);
}
#endif

TEST_F(IceConformance, SharedPortAcceptsTwoIndependentPeers)
{
    // Reserve a currently available UDP port for the test's fixed binding.
    sockaddr_storage local {};
    local.ss_family = address_family;
    void* numeric = &reinterpret_cast<sockaddr_in6*>(&local)->sin6_addr;
    socklen_t length = sizeof(sockaddr_in6);
    if (address_family == AF_INET) {
        numeric = &reinterpret_cast<sockaddr_in*>(&local)->sin_addr;
        length = sizeof(sockaddr_in);
    }
    ASSERT_EQ(1, inet_pton(address_family, address.c_str(), numeric));
    ice_test::socket_handle temporary = ice_test::invalid_socket;
    const unsigned port = bind_ephemeral(local, length, temporary);
    ice_test::close_socket(temporary);
    ASSERT_NE(0u, port);

    auto& first = pair();
    auto& second = pair();
    start(first, client_ctx, port, port, WTF_ICE_SHARED_SOCKET);
    start(second, second_ctx, port, port, WTF_ICE_SHARED_SOCKET);
    ASSERT_TRUE(ready(first));
    ASSERT_TRUE(ready(second));
    for (unsigned i = 0; i < 12; ++i) {
        auto& additional = pair();
        ASSERT_NO_FATAL_FAILURE(start(additional, client_ctx, port, port, WTF_ICE_SHARED_SOCKET));
        ASSERT_TRUE(ready(additional));
        std::lock_guard guard(bus.mutex);
        EXPECT_EQ(port, additional.server.candidate_port);
    }
    {
        std::lock_guard guard(bus.mutex);
        EXPECT_EQ(port, first.server.candidate_port);
        EXPECT_EQ(port, second.server.candidate_port);
        EXPECT_NE(first.server.ufrag, second.server.ufrag);
    }
    ASSERT_NE(nullptr, open(first, client_watch, client_ctx));
    ASSERT_NE(nullptr, open(second, second_watch, second_ctx));
    ASSERT_TRUE(wait([&] {
        return client_watch.state == WTF_SESSION_CONNECTED
            && second_watch.state == WTF_SESSION_CONNECTED;
    }));
    EXPECT_EQ(2u, server_watch.validated_ice);
}

TEST_F(IceConformance, RollingPortRangeWrapsAndExhaustsCleanly)
{
    auto try_bind_port = [&](uint16_t port) {
        sockaddr_storage addr {};
        addr.ss_family = address_family;
        socklen_t len = sizeof(sockaddr_in6);
        void* numeric = &reinterpret_cast<sockaddr_in6*>(&addr)->sin6_addr;
        if (address_family == AF_INET) {
            numeric = &reinterpret_cast<sockaddr_in*>(&addr)->sin_addr;
            reinterpret_cast<sockaddr_in*>(&addr)->sin_port = htons(port);
            len = sizeof(sockaddr_in);
        } else {
            reinterpret_cast<sockaddr_in6*>(&addr)->sin6_port = htons(port);
        }
        if (inet_pton(address_family, address.c_str(), numeric) != 1) {
            return false;
        }
        ice_test::socket_handle fd = ice_test::invalid_socket;
        const unsigned bound = bind_ephemeral(addr, len, fd);
        ice_test::close_socket(fd);
        return bound == port;
    };

    uint16_t base_port = 0;
    for (int attempt = 0; attempt < 32; ++attempt) {
        sockaddr_storage probe {};
        probe.ss_family = address_family;
        socklen_t len = sizeof(sockaddr_in6);
        void* numeric = &reinterpret_cast<sockaddr_in6*>(&probe)->sin6_addr;
        if (address_family == AF_INET) {
            numeric = &reinterpret_cast<sockaddr_in*>(&probe)->sin_addr;
            len = sizeof(sockaddr_in);
        }
        ASSERT_EQ(1, inet_pton(address_family, address.c_str(), numeric));
        ice_test::socket_handle fd = ice_test::invalid_socket;
        const unsigned candidate = bind_ephemeral(probe, len, fd);
        if (candidate > 0 && candidate < UINT16_MAX) {
            const uint16_t next = static_cast<uint16_t>(candidate + 1);
            if (try_bind_port(next)) {
                base_port = static_cast<uint16_t>(candidate);
                ice_test::close_socket(fd);
                break;
            }
        }
        ice_test::close_socket(fd);
    }
    if (base_port == 0) {
        GTEST_SKIP() << "Could not reserve two consecutive free UDP ports";
    }
    const uint16_t port_min = base_port;
    const uint16_t port_max = static_cast<uint16_t>(base_port + 1);

    auto& first = pair();
    auto& second = pair();
    start(first, client_ctx, port_min, port_max);
    ASSERT_TRUE(ready(first));
    start(second, second_ctx, port_min, port_max);
    ASSERT_TRUE(ready(second));

    uint16_t first_port = 0, second_port = 0;
    {
        std::lock_guard guard(bus.mutex);
        first_port = static_cast<uint16_t>(first.server.candidate_port);
        second_port = static_cast<uint16_t>(second.server.candidate_port);
    }
    EXPECT_NE(first_port, second_port);
    EXPECT_GE(first_port, port_min);
    EXPECT_LE(first_port, port_max);
    EXPECT_GE(second_port, port_min);
    EXPECT_LE(second_port, port_max);

    auto& exhausted = pair();
    auto exhausted_cfg = config(exhausted.server, WTF_ICE_CONTROLLED);
    exhausted_cfg.port_min = port_min;
    exhausted_cfg.port_max = port_max;
    ASSERT_EQ(WTF_SUCCESS, wtf_ice_create(server_ctx, &exhausted_cfg, &exhausted.server.ice));
    ASSERT_EQ(WTF_SUCCESS, wtf_server_attach_ice(server, exhausted.server.ice));
    EXPECT_EQ(WTF_ERROR_ADDRESS_IN_USE, wtf_ice_start(exhausted.server.ice));

    // Close the first generation and wait for its UDP binding to release, then wrap around.
    wtf_ice_close(first.client.ice);
    wtf_ice_close(first.server.ice);
    ASSERT_TRUE(wait([&] {
        return first.server.state == WTF_ICE_CLOSED && try_bind_port(first_port);
    }));

    auto& wrapped = pair();
    start(wrapped, client_ctx, port_min, port_max);
    ASSERT_TRUE(ready(wrapped));
    std::lock_guard guard(bus.mutex);
    EXPECT_EQ(first_port, wrapped.server.candidate_port);
}

}  // namespace
