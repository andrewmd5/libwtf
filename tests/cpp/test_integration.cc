#include "wtf.hpp"

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <deque>
#include <mutex>
#include <semaphore>
#include <string>
#include <thread>
#include <utility>

#ifdef WTF_EXPERIMENTAL_ICE
#include "../ice/udp_fixture.h"
#endif


TEST(CppIntegration, EchoStreamsAndDatagramsWithOwnedSends) {
    using namespace std::chrono_literals;

    auto server_context = wtf::Context::Create({
        .log_level = WTF_LOG_LEVEL_NONE,
    });
    auto client_context = wtf::Context::Create({
        .log_level = WTF_LOG_LEVEL_NONE,
    });
    ASSERT_TRUE(server_context);
    ASSERT_TRUE(client_context);

    wtf::ServerOptions server_options{
        .host = "127.0.0.1",
        .port = 44445,
        .certificate = {
            .identity = wtf::Certificate::PemFiles{
                .certificate = WTF_TEST_CERT_DIR "/localhost.crt",
                .key = WTF_TEST_CERT_DIR "/localhost.key",
            },
        },
        .transport = {
            .draft = wtf::Draft::k07,
            .enable_migration = true,
            .send_buffering = wtf::SendBuffering::kDisabled,
        },
    };
    wtf::SessionHandlers server_handlers{
        .on_stream = [](wtf::SessionView, wtf::StreamView) noexcept {
            return wtf::StreamHandlers{
                .on_data = [](wtf::StreamView stream, wtf::BufferSequence data) noexcept {
                    for (auto chunk : data.chunks()) {
                        if (!stream.SendCopy(chunk)) {
                            static_cast<void>(stream.Abort(1));
                            return;
                        }
                    }
                },
                .on_peer_closed = [](wtf::StreamView stream) noexcept {
                    static_cast<void>(stream.Close());
                },
            };
        },
        .on_datagram = [](wtf::SessionView session, wtf::Bytes data) noexcept {
            static_cast<void>(session.SendDatagramCopy(data));
        },
    };
    auto server = wtf::Server::Create(
        *server_context,
        server_options,
        std::move(server_handlers)
    );
    ASSERT_TRUE(server);
    ASSERT_TRUE(server->Start());

    std::binary_semaphore stream_echo(0);
    std::binary_semaphore datagram_echo(0);
    std::binary_semaphore sent(0);
    std::binary_semaphore datagram_sent(0);
    std::string received;

    wtf::ClientOptions client_options{
        .url = "https://127.0.0.1:44445/",
        .transport = {
            .draft = wtf::Draft::k07,
            .enable_migration = true,
            .send_buffering = wtf::SendBuffering::kDisabled,
        },
        .skip_certificate_validation = true,
    };
    wtf::SessionHandlers client_handlers{
        .on_connected = [&](wtf::SessionView session, wtf::ConnectResponse) noexcept {
            auto stream = session.OpenBidirectionalStream({
                .on_data = [&](wtf::StreamView, wtf::BufferSequence data) noexcept {
                    for (auto chunk : data.chunks()) {
                        received.append(reinterpret_cast<const char*>(chunk.data()), chunk.size());
                    }
                },
                .on_peer_closed = [&](wtf::StreamView) noexcept {
                    stream_echo.release();
                },
            });
            if (!stream) {
                return;
            }

            wtf::ByteBuffer payload(256 * 1024, std::byte{0x5a});
            static_cast<void>(stream->Send(std::move(payload), {
                .fin = true,
                .on_complete = [&](wtf::SendCompletion completion) noexcept {
                    if (!completion.cancelled) {
                        sent.release();
                    }
                },
            }));
            static_cast<void>(session.SendDatagram(
                wtf::ByteBuffer(32, std::byte{0x2a}),
                {
                    .on_complete = [&](wtf::DatagramCompletion completion) noexcept {
                        EXPECT_TRUE(completion.final());
#ifdef WTF_QUIC_BACKEND_NETWORK
                        EXPECT_EQ(WTF_DATAGRAM_SEND_UNTRACKED, completion.state);
#endif
                        datagram_sent.release();
                    },
                }
            ));
        },
        .on_datagram = [&](wtf::SessionView, wtf::Bytes data) noexcept {
            if (data.size() == 32 && data.front() == std::byte{0x2a}) {
                datagram_echo.release();
            }
        },
    };
    auto client = wtf::Client::Create(
        *client_context,
        client_options,
        std::move(client_handlers)
    );
    ASSERT_TRUE(client);
    auto session = client->Open();
    ASSERT_TRUE(session);
    ASSERT_TRUE(session->SetStat("app.frames", 7));
    EXPECT_EQ(7u, session->view().GetStat("app.frames").value_or(0));
    EXPECT_TRUE(session->RemoveStat("app.frames"));
    auto missing = session->GetStat("app.frames");
    ASSERT_FALSE(missing);
    EXPECT_EQ(WTF_ERROR_NOT_FOUND, missing.error().code);
    ASSERT_TRUE(stream_echo.try_acquire_for(5s));
    ASSERT_TRUE(datagram_echo.try_acquire_for(5s));
    ASSERT_TRUE(sent.try_acquire_for(5s));
    ASSERT_TRUE(datagram_sent.try_acquire_for(5s));
    EXPECT_EQ(std::string(256 * 1024, '\x5a'), received);
}

#ifdef WTF_EXPERIMENTAL_ICE
TEST(CppIntegration, IceConnectsEchoesAndMigratesLive) {
    using namespace std::chrono_literals;

    int family = AF_UNSPEC;
    const std::string bind_address = ice_test::test_address(family);
    if (bind_address.empty()) {
        GTEST_SKIP() << "Needs a non-loopback interface that can deliver local UDP";
    }

    struct QueuedSignal {
        wtf::Ice* target;
        wtf::IceSignalType type;
        std::string ufrag;
        std::string payload;
    };
    // Declare callback-referenced state before Context/Endpoint/Ice owners so
    // contexts drain and join worker threads before this state goes out of scope.
    std::mutex bus_mutex;
    std::deque<QueuedSignal> bus;
    std::mutex state_mutex;
    std::string server_stream_bytes;
    std::string sample_candidate;
    std::atomic<unsigned> validated_ice{0};
    std::atomic<unsigned> server_migrations{0};
    std::atomic<unsigned> client_migrations{0};
    std::atomic<bool> client_connected{false};
    std::atomic<bool> server_connected{false};
    std::atomic<wtf::IceState> client_ice_state{wtf::IceState::kNew};
    std::atomic<wtf::IceState> server_ice_state{wtf::IceState::kNew};
    std::atomic<wtf::IceState> next_client_state{wtf::IceState::kNew};
    std::atomic<wtf::IceState> next_server_state{wtf::IceState::kNew};

    auto server_context = wtf::Context::Create({.log_level = WTF_LOG_LEVEL_NONE});
    auto client_context = wtf::Context::Create({.log_level = WTF_LOG_LEVEL_NONE});
    ASSERT_TRUE(server_context);
    ASSERT_TRUE(client_context);

    wtf::Session server_session;
    wtf::Ice client_migrated_ice;
    wtf::Ice client_ice;
    wtf::Ice server_ice;
    wtf::Ice next_client_ice;
    wtf::Ice next_server_ice;

    auto pump = [&] {
        for (;;) {
            QueuedSignal next{};
            {
                std::lock_guard lock(bus_mutex);
                if (bus.empty()) {
                    return;
                }
                next = std::move(bus.front());
                bus.pop_front();
            }
            wtf::IceSignal sig{
                .type = next.type,
                .ufrag = next.ufrag,
                .payload = next.payload,
            };
            EXPECT_TRUE(next.target->ApplyRemoteSignal(sig));
        }
    };
    auto wait_for = [&](auto predicate) {
        const auto deadline = std::chrono::steady_clock::now() + 8s;
        while (std::chrono::steady_clock::now() < deadline) {
            pump();
            if (predicate()) {
                return true;
            }
            std::this_thread::sleep_for(2ms);
        }
        return predicate();
    };

    auto server = wtf::Server::Create(
        *server_context,
        {
            .host = "127.0.0.1",
            .port = 0,
            .certificate = {
                .identity = wtf::Certificate::PemFiles{
                    .certificate = WTF_TEST_CERT_DIR "/localhost.crt",
                    .key = WTF_TEST_CERT_DIR "/localhost.key",
                },
            },
            .transport = {
                .draft = wtf::Draft::k07,
                .enable_migration = true,
            },
        },
        {
            .on_connected = [&](wtf::SessionView session, wtf::ConnectResponse) noexcept {
                std::lock_guard lock(state_mutex);
                server_session = session.Retain();
                server_connected.store(true, std::memory_order_release);
            },
            .on_stream = [&](wtf::SessionView, wtf::StreamView) noexcept {
                return wtf::StreamHandlers{
                    .on_data = [&](wtf::StreamView, wtf::BufferSequence data) noexcept {
                        std::lock_guard lock(state_mutex);
                        for (auto chunk : data.chunks()) {
                            server_stream_bytes.append(
                                reinterpret_cast<const char*>(chunk.data()), chunk.size()
                            );
                        }
                    },
                };
            },
            .on_ice_migration_complete = [&](
                wtf::SessionView, wtf::IceView, wtf::Result<> res
            ) noexcept {
                EXPECT_TRUE(res);
                ++server_migrations;
            },
        },
        [&](wtf::ConnectionRequest& request) noexcept {
            auto ice = request.ice();
            if (!ice) {
                request.Reject();
                return;
            }
            ++validated_ice;
        }
    );
    ASSERT_TRUE(server);
    ASSERT_TRUE(server->Start());

    auto make_handlers = [&](wtf::Ice* remote, std::atomic<wtf::IceState>& state_out) {
        return wtf::IceHandlers{
            .on_signal = [&, remote](wtf::IceView, const wtf::IceSignal& signal) noexcept {
                std::lock_guard lock(bus_mutex);
                if (signal.type == wtf::IceSignalType::kCandidate && sample_candidate.empty()) {
                    sample_candidate = std::string(signal.payload);
                }
                bus.push_back({
                    .target = remote,
                    .type = signal.type,
                    .ufrag = std::string(signal.ufrag),
                    .payload = std::string(signal.payload),
                });
            },
            .on_state = [&state_out](wtf::IceView, wtf::IceState state, wtf::Result<>) noexcept {
                state_out.store(state, std::memory_order_release);
            },
        };
    };

    auto created_client_ice = wtf::Ice::Create(
        *client_context,
        {.role = wtf::IceRole::kControlling, .bind_address = bind_address},
        make_handlers(&server_ice, client_ice_state)
    );
    auto created_server_ice = wtf::Ice::Create(
        *server_context,
        {.role = wtf::IceRole::kControlled, .bind_address = bind_address},
        make_handlers(&client_ice, server_ice_state)
    );
    ASSERT_TRUE(created_client_ice);
    ASSERT_TRUE(created_server_ice);
    client_ice = std::move(*created_client_ice);
    server_ice = std::move(*created_server_ice);

    ASSERT_TRUE(server->AttachIce(server_ice));
    ASSERT_TRUE(server_ice.Start());
    ASSERT_TRUE(client_ice.Start());
    ASSERT_TRUE(wait_for([&] {
        return client_ice_state.load(std::memory_order_acquire) == wtf::IceState::kCompleted
            && server_ice_state.load(std::memory_order_acquire) == wtf::IceState::kCompleted;
    }));

    ASSERT_FALSE(sample_candidate.empty());
    auto parsed = wtf::Ice::ParseCandidate(sample_candidate);
    ASSERT_TRUE(parsed);
    EXPECT_EQ(wtf::IceCandidateType::kHost, parsed->type);

    auto initial_pair = client_ice.NominatedPair();
    ASSERT_TRUE(initial_pair);
    auto status = client_ice.Status();
    ASSERT_TRUE(status);
    EXPECT_EQ(wtf::IceState::kCompleted, status->state);
    auto stats = client_ice.Stats();
    ASSERT_TRUE(stats);
    EXPECT_GT(stats->checks_sent, 0u);
    auto local_if = client_ice.LocalInterface();
    ASSERT_TRUE(local_if);
    EXPECT_TRUE(local_if->index.has_value());

    auto client = wtf::Client::CreateIce(
        *client_context,
        {
            .url = "https://localhost:1/session",
            .transport = {
                .draft = wtf::Draft::k07,
                .enable_migration = true,
            },
            .pinned_server_certificate_file = WTF_TEST_CERT_DIR "/localhost.crt",
        },
        client_ice,
        {
            .on_connected = [&](wtf::SessionView, wtf::ConnectResponse) noexcept {
                client_connected.store(true, std::memory_order_release);
            },
            .on_ice_migration_complete = [&](
                wtf::SessionView, wtf::IceView next, wtf::Result<> res
            ) noexcept {
                EXPECT_TRUE(res);
                client_migrated_ice = next.Retain();
                ++client_migrations;
            },
        }
    );
    ASSERT_TRUE(client);
    auto client_session = client->Open();
    ASSERT_TRUE(client_session);
    ASSERT_TRUE(wait_for([&] {
        return client_connected.load(std::memory_order_acquire)
            && server_connected.load(std::memory_order_acquire);
    }));
    EXPECT_EQ(1u, validated_ice.load());

    auto active_path = client_session->IcePath();
    ASSERT_TRUE(active_path);
    EXPECT_EQ(initial_pair->generation, active_path->generation);
    auto session_if = client_session->LocalInterface();
    ASSERT_TRUE(session_if);
    EXPECT_EQ(local_if->index, session_if->index);

    auto stream = client_session->OpenBidirectionalStream();
    ASSERT_TRUE(stream);
    ASSERT_TRUE(stream->SendCopy("before"));
    ASSERT_TRUE(wait_for([&] {
        std::lock_guard lock(state_mutex);
        return server_stream_bytes == "before";
    }));

    auto prepared_client = client_session->PrepareIceMigration(
        {.role = wtf::IceRole::kControlling, .bind_address = bind_address},
        make_handlers(&next_server_ice, next_client_state)
    );
    auto prepared_server = server_session.PrepareIceMigration(
        {.role = wtf::IceRole::kControlled, .bind_address = bind_address},
        make_handlers(&next_client_ice, next_server_state)
    );
    ASSERT_TRUE(prepared_client);
    ASSERT_TRUE(prepared_server);
    next_client_ice = std::move(*prepared_client);
    next_server_ice = std::move(*prepared_server);

    ASSERT_TRUE(next_server_ice.Start());
    ASSERT_TRUE(next_client_ice.Start());
    ASSERT_TRUE(wait_for([&] {
        return next_client_state.load(std::memory_order_acquire) == wtf::IceState::kCompleted
            && next_server_state.load(std::memory_order_acquire) == wtf::IceState::kCompleted;
    }));

    auto next_pair = next_client_ice.NominatedPair();
    ASSERT_TRUE(next_pair);
    EXPECT_NE(initial_pair->generation, next_pair->generation);

    ASSERT_TRUE(client->MigrateIce(next_client_ice));
    ASSERT_TRUE(wait_for([&] {
        return client_migrations.load() == 1 && server_migrations.load() == 1;
    }));
    EXPECT_EQ(next_client_ice.native_handle(), client_migrated_ice.native_handle());

    auto migrated_path = client_session->IcePath();
    ASSERT_TRUE(migrated_path);
    EXPECT_EQ(next_pair->generation, migrated_path->generation);

    ASSERT_TRUE(stream->SendCopy("after"));
    ASSERT_TRUE(wait_for([&] {
        std::lock_guard lock(state_mutex);
        return server_stream_bytes == "beforeafter";
    }));

    next_client_ice.Close();
    next_server_ice.Close();
    client_ice.Close();
    server_ice.Close();
}
#endif
