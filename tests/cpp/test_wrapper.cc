#include "wtf.hpp"

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

wtf::Result<wtf::Client> CreateCppHeaderClient(
    const wtf::Context& context,
    wtf::SessionHandlers handlers
);
#ifdef WTF_EXPERIMENTAL_ICE
wtf::Result<wtf::Ice> CreateCppHeaderIce(
    const wtf::Context& context,
    wtf::IceHandlers handlers
);
#endif

struct wtf_context {
    wtf_context_config_t config;
};
struct wtf_stream;
struct wtf_session {
    unsigned refs = 1;
    wtf_session_state_t state = WTF_SESSION_HANDSHAKING;
    wtf_session_callback_t callback = nullptr;
    void* context = nullptr;
    std::vector<wtf_stream*> streams;
};
struct wtf_stream {
    unsigned refs = 1;
    wtf_stream_state_t state = WTF_STREAM_OPEN;
    wtf_stream_type_t type = WTF_STREAM_BIDIRECTIONAL;
    wtf_stream_callback_t callback = nullptr;
    void* context = nullptr;
    std::uint64_t id = 0;
};
struct wtf_client {
    wtf_client_config_t config;
    std::vector<wtf_session*> sessions;
};
struct wtf_server {
    wtf_server_config_t config;
};
struct wtf_connection_request_handle {
    unsigned refs = 1;
    bool completed = false;
};
#ifdef WTF_EXPERIMENTAL_ICE
struct wtf_ice {
    unsigned refs = 1;
    wtf_ice_config_t config{};
    bool closed = false;
    bool started = false;
};
#endif

namespace {

struct StreamSend {
    wtf_stream_t* stream;
    std::vector<wtf_buffer_t> buffers;
    void* context;
};
struct DatagramSend {
    wtf_session_t* session;
    std::vector<wtf_buffer_t> buffers;
    void* context;
};
struct Mock {
    unsigned contexts = 0;
    unsigned clients = 0;
    unsigned servers = 0;
    unsigned sessions = 0;
    unsigned streams = 0;
    unsigned requests = 0;
    unsigned accepted = 0;
    unsigned rejected = 0;
    wtf_result_t create_result = WTF_SUCCESS;
    wtf_result_t send_result = WTF_SUCCESS;
    bool inline_receive = false;
    bool inline_complete = false;
    bool suppress_close_callbacks = false;
    std::vector<StreamSend> sends;
    std::vector<DatagramSend> datagrams;
    std::string url;
    std::optional<std::string> origin;
    std::string header_name;
    std::string header_value;
    wtf_client_config_t client_config{};
    wtf_server_config_t server_config{};
    wtf_certificate_type_t certificate_type = WTF_CERT_TYPE_NONE;
#ifdef WTF_EXPERIMENTAL_ICE
    unsigned ice_generations = 0;
    unsigned ice_attached = 0;
    unsigned ice_migrations = 0;
    unsigned ice_cancels = 0;
    wtf_ice_config_t ice_config{};
    std::optional<std::string> ice_bind_address;
    std::optional<std::string> ice_stun_host;
    std::vector<wtf_ice_interface_rule_t> ice_rules;
    wtf_ice_signal_type_t last_signal_type = WTF_ICE_END_OF_CANDIDATES;
    std::string last_signal_ufrag;
    std::optional<std::string> last_signal_payload;
    wtf_ice_t* request_ice = nullptr;
    wtf_ice_t* client_ice = nullptr;
    wtf_ice_t* migrated_ice = nullptr;
    wtf_ice_status_t ice_status{};
    wtf_ice_stats_t ice_stats{
        .checks_sent = 0,
        .check_responses_received = 0,
        .consent_requests_sent = 0,
        .consent_responses_received = 0,
        .last_rtt_us = WTF_ICE_STAT_UNAVAILABLE,
        .consent_age_us = WTF_ICE_STAT_UNAVAILABLE,
    };
    wtf_ice_pair_info_t ice_pair{};
    wtf_interface_info_t interface_info{};
    wtf_ice_candidate_t parsed_candidate{};
#endif
} mock;

void Receive(wtf_stream_t* stream) {
    std::uint8_t first[] = {'a', 'b'};
    std::uint8_t second[] = {'c'};
    wtf_buffer_t buffers[] = {
        {
            .length = 2,
            .data = first,
        },
        {
            .length = 1,
            .data = second,
        },
    };
    wtf_stream_event_t event{};
    event.type = WTF_STREAM_EVENT_DATA_RECEIVED;
    event.stream = stream;
    event.user_context = stream->context;
    event.data_received = {buffers, 2};
    stream->callback(&event);
}

void CloseStream(wtf_stream_t* stream) {
    stream->state = WTF_STREAM_CLOSED;
    if (stream->callback && !mock.suppress_close_callbacks) {
        wtf_stream_event_t event{};
        event.type = WTF_STREAM_EVENT_CLOSED;
        event.stream = stream;
        event.user_context = stream->context;
        stream->callback(&event);
    }
}

void CompleteSend(bool cancelled = false) {
    auto send = std::move(mock.sends.front());
    mock.sends.erase(mock.sends.begin());
    wtf_stream_event_t event{};
    event.type = WTF_STREAM_EVENT_SEND_COMPLETE;
    event.stream = send.stream;
    event.user_context = send.stream->context;
    event.send_complete = {
        .buffers = send.buffers.data(),
        .buffer_count = static_cast<std::uint32_t>(send.buffers.size()),
        .cancelled = cancelled,
        .operation_context = send.context,
    };
    send.stream->callback(&event);
}

void CompleteDatagram(wtf_datagram_send_state_t state) {
    const auto& send = mock.datagrams.front();
    wtf_session_event_t event{};
    event.type = WTF_SESSION_EVENT_DATAGRAM_SEND_STATE_CHANGE;
    event.session = send.session;
    event.user_context = send.session->context;
    event.datagram_send_state_changed = {
        .buffers = send.buffers.data(),
        .buffer_count = static_cast<std::uint32_t>(send.buffers.size()),
        .state = state,
        .operation_context = send.context,
    };
    send.session->callback(&event);
    if (WTF_DATAGRAM_SEND_STATE_IS_FINAL(state)) {
        mock.datagrams.erase(mock.datagrams.begin());
    }
}

class CppWrapper : public ::testing::Test {
  protected:
    void SetUp() override {
        mock = Mock{};
    }
    void TearDown() override {
        EXPECT_EQ(0u, mock.contexts);
        EXPECT_EQ(0u, mock.clients);
        EXPECT_EQ(0u, mock.servers);
        EXPECT_EQ(0u, mock.sessions);
        EXPECT_EQ(0u, mock.streams);
        EXPECT_EQ(0u, mock.requests);
        EXPECT_TRUE(mock.sends.empty());
        EXPECT_TRUE(mock.datagrams.empty());
#ifdef WTF_EXPERIMENTAL_ICE
        EXPECT_EQ(0u, mock.ice_generations);
#endif
    }

    wtf::Context Context() {
        auto context = wtf::Context::Create();
        EXPECT_TRUE(context);
        return std::move(*context);
    }
    wtf::Client Client(
        const wtf::Context& context,
        wtf::SessionHandlers handlers = {}
    ) {
        auto client = CreateCppHeaderClient(context, std::move(handlers));
        EXPECT_TRUE(client);
        return std::move(*client);
    }
};

TEST_F(CppWrapper, MoveOnlyOwnersKeepTheContextAliveForChildren) {
    static_assert(!std::is_copy_constructible_v<wtf::Context>);
    static_assert(!std::is_copy_constructible_v<wtf::Client>);
    static_assert(!std::is_copy_constructible_v<wtf::Server>);
    static_assert(std::is_nothrow_move_constructible_v<wtf::Client>);
    static_assert(std::is_nothrow_move_assignable_v<wtf::Server>);
    static_assert(std::is_copy_constructible_v<wtf::Session>);
    static_assert(std::is_nothrow_move_constructible_v<wtf::Stream>);

    auto context = Context();
    auto client = Client(context);
    auto moved = std::move(client);
    EXPECT_FALSE(client);
    context = {};
    EXPECT_EQ(1u, mock.contexts);
    moved.Reset();
    EXPECT_EQ(0u, mock.contexts);
}

TEST_F(CppWrapper, RetainedHandlesRemainValidAfterEndpointShutdown) {
    auto context = Context();
    auto client = Client(context);
    auto session = client.Open();
    ASSERT_TRUE(session);
    auto stream = session->OpenBidirectionalStream();
    ASSERT_TRUE(stream);
    auto copy = *stream;
    auto session_copy = *session;
    auto moved = std::move(copy);
    EXPECT_FALSE(copy);
    EXPECT_EQ(3u, stream->native_handle()->refs);
    client.Reset();
    context = {};
    EXPECT_EQ(wtf::StreamState::kClosed, moved.state());
    EXPECT_FALSE(moved.type());
    EXPECT_EQ(wtf::SessionState::kClosed, session_copy.state());
    EXPECT_EQ(1u, mock.contexts);
}

TEST_F(CppWrapper, HandlersExistBeforeCreationReturnsAndSurviveMoves) {
    mock.inline_receive = true;
    auto context = Context();
    auto client = Client(context);
    auto session = client.Open();
    ASSERT_TRUE(session);
    std::string received;

    auto stream = session->OpenBidirectionalStream({
        .on_data = [value = std::make_unique<int>(7), &received](
            wtf::StreamView stream,
            wtf::BufferSequence buffers
        ) noexcept {
            EXPECT_EQ(7, *value);
            EXPECT_TRUE(stream);
            EXPECT_EQ(3u, buffers.size_bytes());
            for (auto chunk : buffers.chunks()) {
                received.append(reinterpret_cast<const char*>(chunk.data()), chunk.size());
            }
        },
    });
    ASSERT_TRUE(stream);
    EXPECT_EQ("abc", received);
    auto moved = std::move(*stream);
    Receive(moved.native_handle());
    EXPECT_EQ("abcabc", received);
}

TEST_F(CppWrapper, IncomingStreamsInstallTheirOwnHandlers) {
    auto context = Context();
    unsigned receives = 0;
    wtf::Stream retained;
    auto client = Client(context, {
        .on_stream = [&receives, &retained](wtf::SessionView, wtf::StreamView stream) noexcept {
            retained = stream.Retain();
            return wtf::StreamHandlers{
                .on_data = [&receives](wtf::StreamView, wtf::BufferSequence) noexcept {
                    ++receives;
                },
            };
        },
    });
    auto session = client.Open();
    ASSERT_TRUE(session);
    auto* incoming = new wtf_stream;
    ++mock.streams;
    incoming->context = session->native_handle()->context;
    session->native_handle()->streams.push_back(incoming);
    wtf_session_event_t event{
        .type = WTF_SESSION_EVENT_STREAM_OPENED,
        .session = session->native_handle(),
        .user_context = session->native_handle()->context,
        .stream_opened = {
            .stream = incoming,
            .stream_type = WTF_STREAM_BIDIRECTIONAL,
        },
    };
    session->native_handle()->callback(&event);
    Receive(incoming);
    EXPECT_EQ(1u, receives);
    EXPECT_EQ(incoming, retained.native_handle());
}

TEST_F(CppWrapper, OwnedSendMovesPayloadAndRetainsItUntilCompletion) {
    auto context = Context();
    auto client = Client(context);
    auto session = client.Open();
    auto stream = session->OpenBidirectionalStream();
    unsigned completions = 0;
    wtf::ByteBuffer payload(1024, std::byte{0x5a});
    auto* address = payload.data();
    auto lifetime = std::make_shared<int>(1);
    std::weak_ptr weak = lifetime;

    ASSERT_TRUE(stream->Send(std::move(payload), {
        .fin = true,
        .on_complete = [keep = std::move(lifetime), &completions](
            wtf::SendCompletion completion
        ) noexcept {
            EXPECT_FALSE(completion.cancelled);
            ++completions;
        },
    }));
    ASSERT_EQ(1u, mock.sends.size());
    EXPECT_EQ(address, reinterpret_cast<const std::byte*>(mock.sends[0].buffers[0].data));
    EXPECT_EQ(0x5a, mock.sends[0].buffers[0].data[1023]);
    EXPECT_FALSE(weak.expired());
    CompleteSend();
    EXPECT_EQ(1u, completions);
    EXPECT_TRUE(weak.expired());
}

TEST_F(CppWrapper, InlineSendCompletionDoesNotUseDestroyedOperationState) {
    mock.inline_complete = true;
    auto context = Context();
    auto client = Client(context);
    auto session = client.Open();
    auto stream = session->OpenUnidirectionalStream();
    unsigned completions = 0;
    EXPECT_TRUE(stream->Send(wtf::ByteBuffer(16, std::byte{0x2a}), {
        .on_complete = [&completions](wtf::SendCompletion) noexcept {
            ++completions;
        },
    }));
    EXPECT_EQ(1u, completions);
    EXPECT_TRUE(mock.sends.empty());
}

TEST_F(CppWrapper, ImmediateSendFailureReleasesOwnershipWithoutCompletion) {
    auto context = Context();
    auto client = Client(context);
    auto session = client.Open();
    auto stream = session->OpenBidirectionalStream();
    mock.send_result = WTF_ERROR_FLOW_CONTROL;
    auto lifetime = std::make_shared<int>(1);
    std::weak_ptr weak = lifetime;
    auto result = stream->Send(wtf::ByteBuffer(16), {
        .on_complete = [keep = std::move(lifetime)](wtf::SendCompletion) noexcept {
            ADD_FAILURE() << "Immediate failure must not report completion";
        },
    });
    ASSERT_FALSE(result);
    EXPECT_EQ(WTF_ERROR_FLOW_CONTROL, result.error().code);
    EXPECT_TRUE(weak.expired());
}

TEST_F(CppWrapper, BorrowedScatterGatherPreservesPointersAndUserToken) {
    auto context = Context();
    void* token = &context;
    unsigned completions = 0;
    auto client = Client(context);
    auto session = client.Open();
    auto stream = session->OpenBidirectionalStream({
        .on_send_complete = [&](wtf::StreamView, wtf::SendCompletion completion) noexcept {
            EXPECT_EQ(token, completion.context);
            ++completions;
        },
    });
    std::uint8_t first[] = {1, 2};
    std::uint8_t second[] = {3};
    wtf_buffer_t buffers[] = {
        {
            .length = 2,
            .data = first,
        },
        {
            .length = 1,
            .data = second,
        },
    };
    ASSERT_TRUE(stream->SendBorrowed(buffers, {
        .context = token,
    }));
    ASSERT_EQ(2u, mock.sends[0].buffers.size());
    EXPECT_EQ(first, mock.sends[0].buffers[0].data);
    EXPECT_EQ(second, mock.sends[0].buffers[1].data);
    CompleteSend();
    EXPECT_EQ(1u, completions);
}

TEST_F(CppWrapper, DatagramOwnershipSurvivesIntermediateStates) {
    auto context = Context();
    unsigned states = 0;
    unsigned completions = 0;
    void* token = &context;
    auto client = Client(context, {
        .on_datagram_send_state = [&](wtf::SessionView, wtf::DatagramCompletion event) noexcept {
            EXPECT_EQ(token, event.context);
            ++states;
        },
    });
    auto session = client.Open();
    auto lifetime = std::make_shared<int>(1);
    std::weak_ptr weak = lifetime;
    ASSERT_TRUE(session->SendDatagram(wtf::ByteBuffer(32, std::byte{0x33}), {
        .context = token,
        .on_complete = [keep = std::move(lifetime), &completions](
            wtf::DatagramCompletion event
        ) noexcept {
            EXPECT_TRUE(event.final());
            ++completions;
        },
    }));
    CompleteDatagram(WTF_DATAGRAM_SEND_SENT);
    EXPECT_FALSE(weak.expired());
    EXPECT_EQ(0u, completions);
    EXPECT_EQ(0x33, mock.datagrams[0].buffers[0].data[31]);
    CompleteDatagram(WTF_DATAGRAM_SEND_ACKNOWLEDGED);
    EXPECT_TRUE(weak.expired());
    EXPECT_EQ(2u, states);
    EXPECT_EQ(1u, completions);
}

TEST_F(CppWrapper, UntrackedDatagramCompletionReleasesOwnedSendState) {
    auto context = Context();
    unsigned states = 0;
    unsigned completions = 0;
    void* token = &context;
    auto client = Client(context, {
        .on_datagram_send_state = [&](wtf::SessionView, wtf::DatagramCompletion event) noexcept {
            EXPECT_EQ(WTF_DATAGRAM_SEND_UNTRACKED, event.state);
            EXPECT_TRUE(event.final());
            EXPECT_EQ(token, event.context);
            ++states;
        },
    });
    auto session = client.Open();
    auto lifetime = std::make_shared<int>(1);
    std::weak_ptr weak = lifetime;
    ASSERT_TRUE(session->SendDatagram(wtf::ByteBuffer(32, std::byte{0x5a}), {
        .context = token,
        .on_complete = [keep = std::move(lifetime), token, &completions](
            wtf::DatagramCompletion event
        ) noexcept {
            EXPECT_EQ(WTF_DATAGRAM_SEND_UNTRACKED, event.state);
            EXPECT_TRUE(event.final());
            EXPECT_EQ(token, event.context);
            ++completions;
        },
    }));
    EXPECT_FALSE(weak.expired());
    ASSERT_EQ(1u, mock.datagrams.size());
    EXPECT_EQ(0x5a, mock.datagrams[0].buffers[0].data[31]);
    CompleteDatagram(WTF_DATAGRAM_SEND_UNTRACKED);
    EXPECT_TRUE(weak.expired());
    EXPECT_TRUE(mock.datagrams.empty());
    EXPECT_EQ(1u, states);
    EXPECT_EQ(1u, completions);
    client.Reset();
    EXPECT_EQ(1u, completions);
}

TEST_F(CppWrapper, ShutdownCancelsOwnedSendsWhenNativeCallbacksAreSuppressed) {
    auto context = Context();
    unsigned cancelled = 0;
    unsigned datagrams_cancelled = 0;
    auto client = Client(context);
    auto session = client.Open();
    auto stream = session->OpenBidirectionalStream();
    EXPECT_TRUE(stream->Send(wtf::ByteBuffer(32, std::byte{0x11}), {
        .on_complete = [&cancelled](wtf::SendCompletion event) noexcept {
            EXPECT_TRUE(event.cancelled);
            ++cancelled;
        },
    }));
    EXPECT_TRUE(session->SendDatagram(wtf::ByteBuffer(32), {
        .on_complete = [&datagrams_cancelled](wtf::DatagramCompletion event) noexcept {
            EXPECT_EQ(WTF_DATAGRAM_SEND_CANCELED, event.state);
            ++datagrams_cancelled;
        },
    }));
    mock.suppress_close_callbacks = true;
    client.Reset();
    EXPECT_EQ(1u, cancelled);
    EXPECT_EQ(1u, datagrams_cancelled);
}

TEST_F(CppWrapper, ReentrantStreamCloseKeepsTheExecutingHandlerAlive) {
    auto context = Context();
    auto client = Client(context);
    auto session = client.Open();
    unsigned received = 0;
    auto stream = session->OpenBidirectionalStream({
        .on_data = [value = std::make_unique<int>(9), &received](
            wtf::StreamView stream,
            wtf::BufferSequence
        ) noexcept {
            CloseStream(stream.native_handle());
            EXPECT_EQ(9, *value);
            ++received;
        },
    });
    Receive(stream->native_handle());
    EXPECT_EQ(1u, received);
}

TEST_F(CppWrapper, ConfigurationUsesOwnedStringsAndRejectsInvalidDurations) {
    auto context = Context();
    wtf::ClientOptions options{
        .url = "https://localhost:4433/game",
        .origin = "https://game.example",
        .headers = {
            {
                .name = "x-game",
                .value = "doom",
            },
        },
        .transport = {
            .draft = wtf::Draft::k07,
            .max_sessions_per_connection = 3,
            .max_streams_per_session = 64,
            .max_data_per_session = 1024,
            .stream_recv_window = 4096,
            .conn_flow_control_window = 65536,
            .idle_timeout = std::chrono::milliseconds(1200),
            .handshake_timeout = std::chrono::milliseconds(500),
            .enable_0rtt = true,
            .enable_migration = true,
            .send_buffering = wtf::SendBuffering::kDisabled,
        },
        .allow_pooling = true,
        .congestion_control = wtf::CongestionControl::kThroughput,
        .skip_certificate_validation = true,
    };
    auto client = wtf::Client::Create(context, options);
    ASSERT_TRUE(client);
    EXPECT_EQ(options.url, mock.url);
    EXPECT_EQ("x-game", mock.header_name);
    EXPECT_EQ("doom", mock.header_value);
    EXPECT_EQ(WTF_WEBTRANSPORT_DRAFT_07, mock.client_config.draft);
    EXPECT_EQ(64u, mock.client_config.max_streams_per_session);
    EXPECT_EQ(1200u, mock.client_config.idle_timeout_ms);
    EXPECT_EQ(500u, mock.client_config.handshake_timeout_ms);
    EXPECT_EQ(WTF_SEND_BUFFERING_DISABLED, mock.client_config.send_buffering);
    EXPECT_TRUE(mock.client_config.enable_0rtt);
    EXPECT_TRUE(mock.client_config.enable_migration);
    EXPECT_EQ(WTF_CONGESTION_CONTROL_THROUGHPUT, mock.client_config.congestion_control);
    options.transport.idle_timeout = std::chrono::milliseconds(-1);
    EXPECT_FALSE(wtf::Client::Create(context, options));
}

TEST_F(CppWrapper, FailedFactoriesReleaseCallbackCaptures) {
    auto context = Context();
    auto lifetime = std::make_shared<int>(1);
    std::weak_ptr weak = lifetime;
    mock.create_result = WTF_ERROR_OUT_OF_MEMORY;
    auto client = wtf::Client::Create(
        context,
        {
            .url = "https://localhost:4433/",
        },
        {
            .on_connected = [keep = std::move(lifetime)](
                wtf::SessionView,
                wtf::ConnectResponse
            ) noexcept {
            },
        }
    );
    ASSERT_FALSE(client);
    EXPECT_EQ(WTF_ERROR_OUT_OF_MEMORY, client.error().code);
    EXPECT_TRUE(weak.expired());
}

TEST_F(CppWrapper, UnsupportedBackendOptionsPreserveTheNativeError) {
    auto context = Context();
    mock.create_result = WTF_ERROR_NOT_SUPPORTED;
    auto client = wtf::Client::Create(
        context,
        {
            .url = "https://localhost:4433/",
            .congestion_control = wtf::CongestionControl::kThroughput,
        }
    );
    ASSERT_FALSE(client);
    EXPECT_EQ(WTF_ERROR_NOT_SUPPORTED, client.error().code);

    auto server = wtf::Server::Create(
        context,
        {
            .transport = {
                .enable_0rtt = true,
            },
        }
    );
    ASSERT_FALSE(server);
    EXPECT_EQ(WTF_ERROR_NOT_SUPPORTED, server.error().code);
}

TEST_F(CppWrapper, DeferredRequestsCompleteOnceAndRejectWhenDropped) {
    auto context = Context();
    std::optional<wtf::DeferredRequest> pending;
    auto server = wtf::Server::Create(
        context,
        {},
        {},
        [&](wtf::ConnectionRequest& request) noexcept {
            EXPECT_EQ("/game", request.path());
            EXPECT_TRUE(request.AddHeader("x-test", "ok"));
            auto deferred = request.Defer();
            ASSERT_TRUE(deferred);
            pending.emplace(std::move(*deferred));
        }
    );
    ASSERT_TRUE(server);
    for (unsigned attempt = 0; attempt < 2; ++attempt) {
        auto* handle = new wtf_connection_request_handle;
        ++mock.requests;
        wtf_connection_request_t request{};
        request.path = "/game";
        request.handle = handle;
        wtf_connection_response_t response{};
        auto* native = server->native_handle();
        EXPECT_EQ(WTF_CONNECTION_DEFER,
                  native->config.connection_validator(&request,
                                                      &response,
                                                      native->config.user_context));
        ASSERT_TRUE(pending);
        if (attempt == 0) {
            EXPECT_TRUE(pending->Accept());
            EXPECT_FALSE(pending->Reject());
        }
        pending.reset();
    }
    EXPECT_EQ(1u, mock.accepted);
    EXPECT_EQ(1u, mock.rejected);
}

TEST_F(CppWrapper, CertificateVariantsUseTheCorrespondingCRepresentation) {
    auto context = Context();
    wtf::ServerOptions options{
        .certificate = {
            .identity = wtf::Certificate::PemFiles{
                .certificate = "cert.pem",
                .key = "key.pem",
            },
        },
    };
    auto server = wtf::Server::Create(context, options);
    ASSERT_TRUE(server);
    EXPECT_EQ(WTF_CERT_TYPE_FILE, mock.certificate_type);
    server->Reset();
    options.certificate = {
        .identity = wtf::Certificate::Pkcs12Data{
            .data = wtf::ByteBuffer(8),
            .password = "password",
        },
    };
    server = wtf::Server::Create(context, options);
    ASSERT_TRUE(server);
    EXPECT_EQ(WTF_CERT_TYPE_PKCS12, mock.certificate_type);
}

TEST_F(CppWrapper, OptionalConfigurationPreservesAbsentAndEmptyStrings) {
    auto context = Context();
    wtf::ClientOptions options{
        .url = "https://localhost:4433/",
    };
    auto absent = wtf::Client::Create(context, options);
    ASSERT_TRUE(absent);
    EXPECT_FALSE(mock.origin.has_value());
    absent->Reset();
    options.origin = std::string{};
    auto empty = wtf::Client::Create(context, options);
    ASSERT_TRUE(empty);
    ASSERT_TRUE(mock.origin.has_value());
    EXPECT_TRUE(mock.origin->empty());
    wtf::Certificate certificate{
        .identity = wtf::Certificate::Pkcs12Data{
            .data = wtf::ByteBuffer(8),
        },
    };
    EXPECT_EQ(nullptr, certificate.native_config().principal);
    EXPECT_EQ(nullptr, certificate.native_config().cert_data.pkcs12.password);
    certificate.principal = std::string{};
    ASSERT_NE(nullptr, certificate.native_config().principal);
    EXPECT_STREQ("", certificate.native_config().principal);
}

TEST_F(CppWrapper, NullableCallbackMetadataDoesNotInventEmptyValues) {
    auto context = Context();
    unsigned calls = 0;
    auto client = Client(context, {
        .on_disconnected = [&calls](wtf::SessionView, wtf::DisconnectInfo info) noexcept {
            if (calls == 0) {
                EXPECT_FALSE(info.reason.has_value());
                EXPECT_FALSE(info.response.has_value());
            } else {
                ASSERT_TRUE(info.reason.has_value());
                EXPECT_TRUE(info.reason->empty());
                ASSERT_TRUE(info.response.has_value());
                EXPECT_EQ(403, info.response->status_code);
            }
            ++calls;
        },
    });
    auto session = client.Open();
    ASSERT_TRUE(session);
    auto* handle = session->native_handle();
    wtf_session_event_t event{
        .type = WTF_SESSION_EVENT_DISCONNECTED,
        .session = handle,
        .user_context = handle->context,
        .disconnected = {},
    };
    handle->callback(&event);
    event.disconnected.reason = "";
    event.disconnected.status_code = 403;
    handle->callback(&event);
    EXPECT_EQ(2u, calls);
}

TEST_F(CppWrapper, NullableLogFieldsRemainOptional) {
    unsigned calls = 0;
    auto context = wtf::Context::Create({
        .on_log = [&calls](const wtf::LogMessage& entry) noexcept {
            if (calls == 0) {
                EXPECT_FALSE(entry.component);
                EXPECT_FALSE(entry.file);
                EXPECT_FALSE(entry.line);
                EXPECT_FALSE(entry.message);
            } else {
                ASSERT_TRUE(entry.component);
                EXPECT_TRUE(entry.component->empty());
                ASSERT_TRUE(entry.file);
                EXPECT_TRUE(entry.file->empty());
                ASSERT_TRUE(entry.message);
                EXPECT_TRUE(entry.message->empty());
                EXPECT_EQ(10, entry.line);
            }
            ++calls;
        },
    });
    ASSERT_TRUE(context);
    auto* native = context->native_handle();
    native->config.log_callback(WTF_LOG_LEVEL_INFO,
                                nullptr,
                                nullptr,
                                0,
                                nullptr,
                                native->config.log_user_context);
    native->config.log_callback(WTF_LOG_LEVEL_INFO,
                                "",
                                "",
                                10,
                                "",
                                native->config.log_user_context);
    EXPECT_EQ(2u, calls);
}

TEST_F(CppWrapper, EmptyHandlesAndPendingIdsHaveNoInventedState) {
    wtf::Stream empty_stream;
    wtf::Session empty_session;
    EXPECT_FALSE(empty_stream.state());
    EXPECT_FALSE(empty_stream.type());
    EXPECT_FALSE(empty_stream.id());
    EXPECT_FALSE(empty_session.state());
    EXPECT_FALSE(empty_session.max_datagram_size());
    auto context = Context();
    auto client = Client(context);
    auto session = client.Open();
    auto stream = session->OpenBidirectionalStream();
    stream->native_handle()->id = std::numeric_limits<std::uint64_t>::max();
    auto pending_id = stream->id();
    ASSERT_TRUE(pending_id);
    EXPECT_FALSE(pending_id->has_value());
    EXPECT_FALSE(session->FindStreamById(999));
}

TEST_F(CppWrapper, ExplicitZeroLimitsAreRejectedInsteadOfSelectingDefaults) {
    auto context = Context();
    auto client = wtf::Client::Create(context, {
        .url = "https://localhost:4433/",
        .transport = {
            .max_streams_per_session = 0,
        },
    });
    ASSERT_FALSE(client);
    EXPECT_EQ(WTF_ERROR_INVALID_PARAMETER, client.error().code);
}

TEST_F(CppWrapper, ResetReleasesHandlersWhileClosedHandlesRemainRetained) {
    auto context = Context();
    auto lifetime = std::make_shared<int>(1);
    std::weak_ptr weak = lifetime;
    auto client = Client(context, {
        .on_connected = [keep = std::move(lifetime)](
            wtf::SessionView,
            wtf::ConnectResponse
        ) noexcept {
        },
    });
    auto session = client.Open();
    ASSERT_TRUE(session);
    EXPECT_FALSE(weak.expired());
    client.Reset();
    EXPECT_TRUE(weak.expired());
    EXPECT_TRUE(session);
}

#ifdef WTF_EXPERIMENTAL_ICE
TEST_F(CppWrapper, IceHandlesRetainContextAndReleaseHandlersOnTerminalState) {
    static_assert(std::is_copy_constructible_v<wtf::Ice>);
    static_assert(std::is_nothrow_move_constructible_v<wtf::Ice>);
    static_assert(std::is_trivially_copyable_v<wtf::IceView>);

    auto context = Context();
    auto lifetime = std::make_shared<int>(1);
    std::weak_ptr weak = lifetime;
    unsigned states = 0;
    unsigned gathering = 0;

    auto ice = CreateCppHeaderIce(context, {
        .on_signal = [keep = std::move(lifetime)](wtf::IceView, const wtf::IceSignal&) noexcept {
        },
        .on_state = [&states](wtf::IceView view, wtf::IceState state, wtf::Result<> res) noexcept {
            EXPECT_TRUE(view);
            if (state == wtf::IceState::kFailed) {
                ASSERT_FALSE(res);
                EXPECT_EQ(WTF_ERROR_TIMEOUT, res.error().code);
            } else {
                EXPECT_TRUE(res);
            }
            ++states;
        },
        .on_gathering_state = [&gathering](wtf::IceView, wtf::IceGatheringState) noexcept {
            ++gathering;
        },
    });
    ASSERT_TRUE(ice);
    auto copy = *ice;
    auto moved = std::move(copy);
    EXPECT_FALSE(copy);
    EXPECT_EQ(2u, ice->native_handle()->refs);

    auto* native = ice->native_handle();
    wtf_ice_ref(native);  // Simulate the ICE runtime's queued event reference.
    ice = {};
    moved = {};
    EXPECT_FALSE(weak.expired());

    native->config.on_gathering_state(native, WTF_ICE_GATHERING_ACTIVE, native->config.user_context);
    native->config.on_state(native, WTF_ICE_FAILED, WTF_ERROR_TIMEOUT, native->config.user_context);
    EXPECT_FALSE(weak.expired());  // Gathering completion still pending.
    native->config.on_gathering_state(
        native, WTF_ICE_GATHERING_COMPLETE, native->config.user_context
    );
    EXPECT_TRUE(weak.expired());
    EXPECT_EQ(1u, states);
    EXPECT_EQ(2u, gathering);
    wtf_ice_unref(native);

    // Terminal state without active gathering releases handlers immediately.
    auto second_life = std::make_shared<int>(2);
    std::weak_ptr second_weak = second_life;
    auto second = wtf::Ice::Create(context, {}, {
        .on_signal = [keep = std::move(second_life)](wtf::IceView, const wtf::IceSignal&) noexcept {
        },
    });
    ASSERT_TRUE(second);
    auto* second_native = second->native_handle();
    second_native->config.on_state(
        second_native, WTF_ICE_CLOSED, WTF_SUCCESS, second_native->config.user_context
    );
    EXPECT_TRUE(second_weak.expired());

    // Retained Ice keeps Context alive after Context owner resets.
    context = {};
    EXPECT_EQ(1u, mock.contexts);
    second = {};
    EXPECT_EQ(0u, mock.contexts);
}

TEST_F(CppWrapper, IceOptionsValidationAndFailedFactoriesReleaseCaptures) {
    auto context = Context();
    auto check_rejected = [&](const wtf::IceOptions& opts, bool with_signal = true) {
        auto life = std::make_shared<int>(1);
        std::weak_ptr weak = life;
        wtf::IceHandlers handlers;
        if (with_signal) {
            handlers.on_signal = [keep = std::move(life)](
                wtf::IceView, const wtf::IceSignal&
            ) noexcept {};
        } else {
            handlers.on_state = [keep = std::move(life)](
                wtf::IceView, wtf::IceState, wtf::Result<>
            ) noexcept {};
        }
        auto res = wtf::Ice::Create(context, opts, std::move(handlers));
        ASSERT_FALSE(res);
        EXPECT_EQ(WTF_ERROR_INVALID_PARAMETER, res.error().code);
        EXPECT_TRUE(weak.expired());
    };

    check_rejected({}, false);
    check_rejected({.stun_port = 0});
    check_rejected({.max_candidate_pairs = 0});
    check_rejected({.bind_address = std::string("1.2.3.4\0x", 9)});
    check_rejected({.stun_host = std::string("stun\0x", 6)});

    wtf::IceOptions opts{
        .role = wtf::IceRole::kControlled,
        .socket_mode = wtf::IceSocketMode::kSharedSocket,
        .bind_address = std::string{},
        .port_min = 5000,
        .port_max = 5000,
        .stun_host = "stun.example",
        .stun_port = 3479,
        .interface_rules = {
            {.type = wtf::InterfaceType::kEthernet, .preference = wtf::IceInterfacePreference::kPrefer},
            {.type = wtf::InterfaceType::kTunnel, .preference = wtf::IceInterfacePreference::kExclude},
        },
        .max_candidate_pairs = 64,
    };
    auto ice = wtf::Ice::Create(context, opts, {
        .on_signal = [](wtf::IceView, const wtf::IceSignal&) noexcept {},
    });
    ASSERT_TRUE(ice);
    EXPECT_EQ(WTF_ICE_CONTROLLED, mock.ice_config.role);
    EXPECT_EQ(WTF_ICE_SHARED_SOCKET, mock.ice_config.socket_mode);
    ASSERT_TRUE(mock.ice_bind_address.has_value());
    EXPECT_TRUE(mock.ice_bind_address->empty());
    ASSERT_TRUE(mock.ice_stun_host.has_value());
    EXPECT_EQ("stun.example", *mock.ice_stun_host);
    EXPECT_EQ(3479u, mock.ice_config.stun_port);
    EXPECT_EQ(64u, mock.ice_config.max_candidate_pairs);
    ASSERT_EQ(2u, mock.ice_rules.size());
    EXPECT_EQ(WTF_INTERFACE_ETHERNET, mock.ice_rules[0].type);
    EXPECT_EQ(WTF_ICE_INTERFACE_PREFER, mock.ice_rules[0].preference);
    EXPECT_EQ(WTF_INTERFACE_TUNNEL, mock.ice_rules[1].type);
    EXPECT_EQ(WTF_ICE_INTERFACE_EXCLUDE, mock.ice_rules[1].preference);
    EXPECT_EQ(nullptr, mock.ice_config.on_gathering_error);

    auto fail_life = std::make_shared<int>(1);
    std::weak_ptr fail_weak = fail_life;
    mock.create_result = WTF_ERROR_OUT_OF_MEMORY;
    auto failed = wtf::Ice::Create(context, {}, {
        .on_signal = [keep = std::move(fail_life)](wtf::IceView, const wtf::IceSignal&) noexcept {},
    });
    ASSERT_FALSE(failed);
    EXPECT_EQ(WTF_ERROR_OUT_OF_MEMORY, failed.error().code);
    EXPECT_TRUE(fail_weak.expired());
}

TEST_F(CppWrapper, IceSignalsQueriesAndCandidateParsingMapNullableFields) {
    auto context = Context();
    std::vector<wtf::IceSignalType> seen_signals;
    std::optional<wtf::IceCandidate> seen_candidate;
    unsigned gathering_errors = 0;

    auto ice = wtf::Ice::Create(context, {}, {
        .on_signal = [&](wtf::IceView, const wtf::IceSignal& signal) noexcept {
            seen_signals.push_back(signal.type);
            if (signal.type == wtf::IceSignalType::kDescription) {
                EXPECT_EQ("ufrag1", signal.ufrag);
                EXPECT_EQ("pass1", signal.password());
                EXPECT_FALSE(signal.candidate().has_value());
            } else if (signal.type == wtf::IceSignalType::kCandidate) {
                EXPECT_EQ("candidate:1", signal.candidate());
                EXPECT_FALSE(signal.password().has_value());
                seen_candidate = signal.candidate_info;
            }
        },
        .on_gathering_error = [&](wtf::IceView, const wtf::IceGatheringError& err) noexcept {
            ++gathering_errors;
            EXPECT_EQ(wtf::IceGatheringIssue::kStunRejected, err.issue);
            EXPECT_EQ(WTF_ERROR_REJECTED, err.error.code);
            EXPECT_FALSE(err.stun_host.has_value());
            EXPECT_EQ(500u, err.stun_error_code);
            EXPECT_FALSE(err.local.has_value());
            ASSERT_TRUE(err.server.has_value());
            EXPECT_EQ(3478u, err.server->port);
        },
    });
    ASSERT_TRUE(ice);
    ASSERT_TRUE(ice->Start());

    auto* native = ice->native_handle();
    wtf_ice_signal_t desc{.type = WTF_ICE_DESCRIPTION, .ufrag = "ufrag1"};
    desc.password = "pass1";
    native->config.on_signal(native, &desc, native->config.user_context);

    wtf_ice_candidate_t raw_cand{};
    raw_cand.type = WTF_ICE_CANDIDATE_SERVER_REFLEXIVE;
    raw_cand.priority = 1234;
    std::strcpy(raw_cand.foundation, "f1");
    raw_cand.endpoint.family = WTF_ICE_ADDRESS_IPV4;
    raw_cand.endpoint.port = 4000;
    raw_cand.related.family = WTF_ICE_ADDRESS_NONE;
    wtf_ice_signal_t cand{.type = WTF_ICE_CANDIDATE, .ufrag = "ufrag1"};
    cand.candidate = "candidate:1";
    cand.candidate_info = &raw_cand;
    native->config.on_signal(native, &cand, native->config.user_context);

    wtf_ice_signal_t end{.type = WTF_ICE_END_OF_CANDIDATES, .ufrag = "ufrag1"};
    native->config.on_signal(native, &end, native->config.user_context);

    ASSERT_EQ(3u, seen_signals.size());
    ASSERT_TRUE(seen_candidate.has_value());
    EXPECT_EQ(wtf::IceCandidateType::kServerReflexive, seen_candidate->type);
    EXPECT_EQ("f1", seen_candidate->foundation);
    EXPECT_FALSE(seen_candidate->related.has_value());

    wtf_ice_gathering_error_t raw_err{};
    raw_err.issue = WTF_ICE_GATHERING_STUN_REJECTED;
    raw_err.result = WTF_ERROR_REJECTED;
    raw_err.stun_error_code = 500;
    raw_err.server.family = WTF_ICE_ADDRESS_IPV4;
    raw_err.server.port = 3478;
    native->config.on_gathering_error(native, &raw_err, native->config.user_context);
    EXPECT_EQ(1u, gathering_errors);

    ASSERT_TRUE(ice->ApplyRemoteSignal(wtf::IceSignal::Description("peer", "secret")));
    EXPECT_EQ(WTF_ICE_DESCRIPTION, mock.last_signal_type);
    EXPECT_EQ("peer", mock.last_signal_ufrag);
    EXPECT_EQ("secret", mock.last_signal_payload);
    ASSERT_TRUE(ice->ApplyRemoteSignal(wtf::IceSignal::EndOfCandidates("peer")));
    EXPECT_EQ(WTF_ICE_END_OF_CANDIDATES, mock.last_signal_type);
    EXPECT_FALSE(mock.last_signal_payload.has_value());
    EXPECT_FALSE(ice->ApplyRemoteSignal(wtf::IceSignal::Description(std::string("a\0b", 3), "pw")));

    mock.ice_status = {
        .generation = 3,
        .role = WTF_ICE_CONTROLLING,
        .state = WTF_ICE_COMPLETED,
        .gathering = WTF_ICE_GATHERING_COMPLETE,
        .failure = WTF_ICE_FAILURE_NONE,
        .result = WTF_SUCCESS,
    };
    auto status = ice->Status();
    ASSERT_TRUE(status);
    EXPECT_EQ(3u, status->generation);
    EXPECT_EQ(wtf::IceState::kCompleted, status->state);
    EXPECT_FALSE(status->error.has_value());

    auto stats_unavail = ice->Stats();
    ASSERT_TRUE(stats_unavail);
    EXPECT_FALSE(stats_unavail->last_rtt.has_value());
    EXPECT_FALSE(stats_unavail->consent_age.has_value());
    mock.ice_stats.last_rtt_us = 2500;
    mock.ice_stats.consent_age_us = 10000;
    auto stats_ready = ice->Stats();
    ASSERT_TRUE(stats_ready);
    EXPECT_EQ(std::chrono::microseconds(2500), stats_ready->last_rtt);
    EXPECT_EQ(std::chrono::microseconds(10000), stats_ready->consent_age);

    mock.interface_info = {.index = 0, .type = WTF_INTERFACE_WIFI};
    auto iface = ice->LocalInterface();
    ASSERT_TRUE(iface);
    EXPECT_FALSE(iface->index.has_value());
    EXPECT_EQ(wtf::InterfaceType::kWifi, iface->type);

    mock.parsed_candidate = raw_cand;
    auto parsed = wtf::Ice::ParseCandidate("candidate:1");
    ASSERT_TRUE(parsed);
    EXPECT_EQ(4000u, parsed->endpoint.port);
    EXPECT_FALSE(wtf::Ice::ParseCandidate(std::string("cand\0x", 6)));
}

TEST_F(CppWrapper, IceEndpointsConnectAndMigrateThroughCppWrappers) {
    auto context = Context();
    auto server_ice = wtf::Ice::Create(context, {.role = wtf::IceRole::kControlled}, {
        .on_signal = [](wtf::IceView, const wtf::IceSignal&) noexcept {},
    });
    ASSERT_TRUE(server_ice);

    wtf::Ice observed_request_ice;
    auto server = wtf::Server::Create(
        context,
        {},
        {},
        [&](wtf::ConnectionRequest& request) noexcept {
            auto associated = request.ice();
            ASSERT_TRUE(associated);
            observed_request_ice = std::move(*associated);
        }
    );
    ASSERT_TRUE(server);
    ASSERT_TRUE(server->AttachIce(*server_ice));
    EXPECT_EQ(1u, mock.ice_attached);

    mock.request_ice = server_ice->native_handle();
    wtf_connection_request_t req{};
    wtf_connection_response_t resp{};
    auto* native_server = server->native_handle();
    EXPECT_EQ(
        WTF_CONNECTION_ACCEPT,
        native_server->config.connection_validator(&req, &resp, native_server->config.user_context)
    );
    EXPECT_EQ(server_ice->native_handle(), observed_request_ice.native_handle());

    auto client_ice = wtf::Ice::Create(context, {.role = wtf::IceRole::kControlling}, {
        .on_signal = [](wtf::IceView, const wtf::IceSignal&) noexcept {},
    });
    ASSERT_TRUE(client_ice);

    wtf::Ice migrated_retained;
    wtf::Result<> migration_result = std::unexpected(wtf::Error{.code = WTF_ERROR_INTERNAL});
    auto client = wtf::Client::CreateIce(
        context,
        {.url = "https://localhost:1/session"},
        *client_ice,
        {
            .on_ice_migration_complete = [&](
                wtf::SessionView, wtf::IceView next, wtf::Result<> res
            ) noexcept {
                migrated_retained = next.Retain();
                migration_result = res;
            },
        }
    );
    ASSERT_TRUE(client);
    EXPECT_EQ(client_ice->native_handle(), mock.client_ice);

    auto session = client->Open();
    ASSERT_TRUE(session);

    auto next_ice = session->PrepareIceMigration({.role = wtf::IceRole::kControlling}, {
        .on_signal = [](wtf::IceView, const wtf::IceSignal&) noexcept {},
    });
    ASSERT_TRUE(next_ice);
    ASSERT_TRUE(client->MigrateIce(*next_ice));
    EXPECT_EQ(1u, mock.ice_migrations);
    EXPECT_EQ(next_ice->native_handle(), mock.migrated_ice);

    wtf_session_event_t ev{};
    ev.type = WTF_SESSION_EVENT_ICE_MIGRATION_COMPLETE;
    ev.session = session->native_handle();
    ev.user_context = session->native_handle()->context;
    ev.ice_migration_complete = {.ice = next_ice->native_handle(), .result = WTF_SUCCESS};
    session->native_handle()->callback(&ev);
    EXPECT_TRUE(migration_result);
    EXPECT_EQ(next_ice->native_handle(), migrated_retained.native_handle());

    ASSERT_TRUE(session->CancelIceMigration(*next_ice));
    EXPECT_EQ(1u, mock.ice_cancels);

    mock.ice_pair.generation = 9;
    auto path = session->IcePath();
    ASSERT_TRUE(path);
    EXPECT_EQ(9u, path->generation);

    mock.interface_info = {.index = 7, .type = WTF_INTERFACE_ETHERNET};
    auto iface = session->LocalInterface();
    ASSERT_TRUE(iface);
    EXPECT_EQ(7u, iface->index);
    EXPECT_EQ(wtf::InterfaceType::kEthernet, iface->type);
}
#endif

}  // namespace

extern "C" {
wtf_result_t wtf_context_create(
    const wtf_context_config_t* config,
    wtf_context_t** out
) {
    if (mock.create_result != WTF_SUCCESS) {
        return mock.create_result;
    }
    *out = new wtf_context{
        .config = *config,
    };
    ++mock.contexts;
    return WTF_SUCCESS;
}
void wtf_context_destroy(wtf_context_t* context) {
    if (context) {
        --mock.contexts;
        delete context;
    }
}
wtf_result_t wtf_context_set_log_level(wtf_context_t*, wtf_log_level_t) {
    return WTF_SUCCESS;
}
const char* wtf_result_to_string(wtf_result_t) {
    return "mock error";
}

wtf_result_t wtf_client_create(
    wtf_context_t*,
    const wtf_client_config_t* config,
    wtf_client_t** out
) {
    if (mock.create_result != WTF_SUCCESS) {
        return mock.create_result;
    }
    *out = new wtf_client{
        .config = *config,
        .sessions = {},
    };
    mock.client_config = *config;
    mock.url = config->url;
    if (config->origin != nullptr) {
        mock.origin = std::string(config->origin);
    } else {
        mock.origin = std::nullopt;
    }
    if (config->header_count) {
        mock.header_name = config->headers[0].name;
        mock.header_value = config->headers[0].value;
    }
    ++mock.clients;
    return WTF_SUCCESS;
}
wtf_result_t wtf_client_open(wtf_client_t* client, wtf_session_t** out) {
    auto* session = new wtf_session;
    ++mock.sessions;
    session->callback = client->config.session_callback;
    session->context = client->config.user_context;
    session->state = WTF_SESSION_CONNECTED;
    client->sessions.push_back(session);
    wtf_session_ref(session);
    *out = session;
    wtf_session_event_t event{};
    event.type = WTF_SESSION_EVENT_CONNECTED;
    event.session = session;
    event.user_context = session->context;
    session->callback(&event);
    return WTF_SUCCESS;
}
void wtf_client_destroy(wtf_client_t* client) {
    if (!client) {
        return;
    }
    // Pending bytes must survive until the underlying endpoint is destroyed.
    if (!mock.sends.empty() && mock.sends.front().buffers[0].length) {
        EXPECT_NE(nullptr, mock.sends.front().buffers[0].data);
        const volatile auto first_byte = mock.sends.front().buffers[0].data[0];
        static_cast<void>(first_byte);
    }
    if (mock.suppress_close_callbacks) {
        mock.sends.clear();
        mock.datagrams.clear();
    } else {
        while (!mock.sends.empty()) {
            CompleteSend(true);
        }
        while (!mock.datagrams.empty()) {
            CompleteDatagram(WTF_DATAGRAM_SEND_CANCELED);
        }
    }
    for (auto* session : client->sessions) {
        session->state = WTF_SESSION_CLOSED;
        for (auto* stream : session->streams) {
            if (stream->state != WTF_STREAM_CLOSED) {
                CloseStream(stream);
            }
            wtf_stream_unref(stream);
        }
        wtf_session_unref(session);
    }
    delete client;
    --mock.clients;
}
wtf_result_t wtf_client_disconnect(wtf_client_t*, std::uint32_t, const char*) {
    return WTF_SUCCESS;
}
wtf_client_state_t wtf_client_get_state(wtf_client_t* client) {
    return client ? WTF_CLIENT_CONNECTED : WTF_CLIENT_CLOSED;
}
wtf_result_t wtf_server_create(
    wtf_context_t*,
    const wtf_server_config_t* config,
    wtf_server_t** out
) {
    if (mock.create_result != WTF_SUCCESS) {
        return mock.create_result;
    }
    *out = new wtf_server{
        .config = *config,
    };
    mock.server_config = *config;
    mock.certificate_type = config->cert_config->cert_type;
    ++mock.servers;
    return WTF_SUCCESS;
}
void wtf_server_destroy(wtf_server_t* server) {
    if (server) {
        delete server;
        --mock.servers;
    }
}
wtf_result_t wtf_server_start(wtf_server_t*) {
    return WTF_SUCCESS;
}
wtf_result_t wtf_server_stop(wtf_server_t*) {
    return WTF_SUCCESS;
}
wtf_server_state_t wtf_server_get_state(wtf_server_t*) {
    return WTF_SERVER_LISTENING;
}
void wtf_session_ref(wtf_session_t* session) {
    if (session) {
        ++session->refs;
    }
}
void wtf_session_unref(wtf_session_t* session) {
    if (session && --session->refs == 0) {
        delete session;
        --mock.sessions;
    }
}
wtf_session_state_t wtf_session_get_state(wtf_session_t* session) {
    return session ? session->state : WTF_SESSION_CLOSED;
}
wtf_result_t wtf_session_close(wtf_session_t*, std::uint32_t, const char*) {
    return WTF_SUCCESS;
}
wtf_result_t wtf_session_drain(wtf_session_t*) {
    return WTF_SUCCESS;
}
std::uint32_t wtf_session_get_max_datagram_size(wtf_session_t* session) {
    if (session == nullptr) {
        return 0;
    }
    return 1200;
}
wtf_result_t wtf_session_get_peer_address(
    wtf_session_t*,
    void* buffer,
    std::size_t* size
) {
    if (*size < 4) {
        *size = 4;
        return WTF_ERROR_BUFFER_TOO_SMALL;
    }
    std::memset(buffer, 0, 4);
    *size = 4;
    return WTF_SUCCESS;
}
wtf_result_t wtf_session_create_stream(
    wtf_session_t* session,
    wtf_stream_type_t type,
    wtf_stream_callback_t callback,
    void* context,
    wtf_stream_t** out
) {
    auto* stream = new wtf_stream;
    ++mock.streams;
    stream->type = type;
    stream->callback = callback;
    stream->context = context;
    session->streams.push_back(stream);
    wtf_stream_ref(stream);
    if (mock.inline_receive) {
        Receive(stream);
    }
    *out = stream;
    return WTF_SUCCESS;
}
wtf_stream_t* wtf_session_find_stream_by_id(
    wtf_session_t* session,
    std::uint64_t id
) {
    if (id >= session->streams.size()) {
        return nullptr;
    }
    auto* stream = session->streams[id];
    wtf_stream_ref(stream);
    return stream;
}
wtf_result_t wtf_session_send_datagram(
    wtf_session_t* session,
    const wtf_buffer_t* buffers,
    std::uint32_t count,
    void* context
) {
    if (mock.send_result != WTF_SUCCESS) {
        return mock.send_result;
    }
    mock.datagrams.push_back({
        .session = session,
        .buffers = {buffers, buffers + count},
        .context = context,
    });
    return WTF_SUCCESS;
}
wtf_result_t wtf_session_send_datagram_copy(
    wtf_session_t*,
    const void*,
    std::size_t
) {
    return WTF_SUCCESS;
}
void wtf_stream_ref(wtf_stream_t* stream) {
    if (stream) {
        ++stream->refs;
    }
}
void wtf_stream_unref(wtf_stream_t* stream) {
    if (stream && --stream->refs == 0) {
        delete stream;
        --mock.streams;
    }
}
wtf_stream_state_t wtf_stream_get_state(wtf_stream_t* stream) {
    return stream ? stream->state : WTF_STREAM_CLOSED;
}
wtf_stream_type_t wtf_stream_get_type(wtf_stream_t* stream) {
    return stream ? stream->type : WTF_STREAM_BIDIRECTIONAL;
}
void* wtf_stream_get_context(wtf_stream_t* stream) {
    return stream->context;
}
void wtf_stream_set_context(wtf_stream_t* stream, void* context) {
    stream->context = context;
}
void wtf_stream_set_callback(
    wtf_stream_t* stream,
    wtf_stream_callback_t callback
) {
    stream->callback = callback;
}
wtf_result_t wtf_stream_get_id(wtf_stream_t* stream, std::uint64_t* id) {
    if (stream == nullptr) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    *id = stream->id;
    return WTF_SUCCESS;
}
wtf_result_t wtf_stream_close(wtf_stream_t*) {
    return WTF_SUCCESS;
}
wtf_result_t wtf_stream_abort(wtf_stream_t*, std::uint32_t) {
    return WTF_SUCCESS;
}
wtf_result_t wtf_stream_set_priority(wtf_stream_t*, std::uint16_t) {
    return WTF_SUCCESS;
}
wtf_result_t wtf_stream_set_receive_enabled(wtf_stream_t*, bool) {
    return WTF_SUCCESS;
}
wtf_result_t wtf_stream_send(
    wtf_stream_t* stream,
    const wtf_buffer_t* buffers,
    std::uint32_t count,
    bool,
    void* context
) {
    if (mock.send_result != WTF_SUCCESS) {
        return mock.send_result;
    }
    mock.sends.push_back({
        .stream = stream,
        .buffers = {buffers, buffers + count},
        .context = context,
    });
    if (mock.inline_complete) {
        CompleteSend();
    }
    return WTF_SUCCESS;
}
wtf_result_t wtf_stream_send_copy(
    wtf_stream_t*,
    const void*,
    std::size_t,
    bool
) {
    return WTF_SUCCESS;
}
void wtf_connection_request_ref(wtf_connection_request_handle_t* handle) {
    if (handle) {
        ++handle->refs;
    }
}
void wtf_connection_request_unref(wtf_connection_request_handle_t* handle) {
    if (handle && --handle->refs == 0) {
        delete handle;
        --mock.requests;
    }
}
wtf_result_t wtf_connection_request_complete(
    wtf_connection_request_handle_t* handle,
    wtf_connection_decision_t decision
) {
    if (handle->completed) {
        return WTF_ERROR_INVALID_STATE;
    }
    handle->completed = true;
    if (decision == WTF_CONNECTION_ACCEPT) {
        ++mock.accepted;
    } else {
        ++mock.rejected;
    }
    wtf_connection_request_unref(handle);
    return WTF_SUCCESS;
}
wtf_result_t wtf_connection_request_add_response_header(
    wtf_connection_request_handle_t*,
    const char*,
    const char*
) {
    return WTF_SUCCESS;
}
wtf_result_t wtf_connection_response_add_header(
    wtf_connection_response_t*,
    const char*,
    const char*
) {
    return WTF_SUCCESS;
}
#ifdef WTF_EXPERIMENTAL_ICE
wtf_result_t wtf_ice_create(
    wtf_context_t*,
    const wtf_ice_config_t* config,
    wtf_ice_t** out
) {
    if (out) {
        *out = nullptr;
    }
    if (!config || !config->on_signal || !out) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    if (mock.create_result != WTF_SUCCESS) {
        return mock.create_result;
    }
    auto* ice = new wtf_ice{.config = *config};
    mock.ice_config = *config;
    mock.ice_bind_address =
        config->bind_address ? std::optional<std::string>(config->bind_address) : std::nullopt;
    mock.ice_stun_host =
        config->stun_host ? std::optional<std::string>(config->stun_host) : std::nullopt;
    mock.ice_rules.assign(config->interface_rules,
                          config->interface_rules + config->interface_rule_count);
    ++mock.ice_generations;
    *out = ice;
    return WTF_SUCCESS;
}
wtf_result_t wtf_ice_start(wtf_ice_t* ice) {
    if (!ice) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    ice->started = true;
    return WTF_SUCCESS;
}
wtf_result_t wtf_ice_apply_remote_signal(wtf_ice_t* ice, const wtf_ice_signal_t* signal) {
    if (!ice || !signal || !signal->ufrag) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    mock.last_signal_type = signal->type;
    mock.last_signal_ufrag = signal->ufrag;
    if (signal->type == WTF_ICE_DESCRIPTION && signal->password) {
        mock.last_signal_payload = std::string(signal->password);
    } else if (signal->type == WTF_ICE_CANDIDATE && signal->candidate) {
        mock.last_signal_payload = std::string(signal->candidate);
    } else {
        mock.last_signal_payload = std::nullopt;
    }
    return WTF_SUCCESS;
}
void wtf_ice_close(wtf_ice_t* ice) {
    if (ice) {
        ice->closed = true;
    }
}
void wtf_ice_ref(wtf_ice_t* ice) {
    if (ice) {
        ++ice->refs;
    }
}
void wtf_ice_unref(wtf_ice_t* ice) {
    if (ice && --ice->refs == 0) {
        delete ice;
        --mock.ice_generations;
    }
}
wtf_result_t wtf_server_attach_ice(wtf_server_t* server, wtf_ice_t* ice) {
    if (!server || !ice) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    ++mock.ice_attached;
    return WTF_SUCCESS;
}
wtf_result_t wtf_client_create_ice(
    wtf_context_t* ctx,
    const wtf_client_config_t* config,
    wtf_ice_t* ice,
    wtf_client_t** out
) {
    if (!ice) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    mock.client_ice = ice;
    return wtf_client_create(ctx, config, out);
}
wtf_result_t wtf_connection_request_get_ice(const wtf_connection_request_t*, wtf_ice_t** out) {
    if (!out) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    if (!mock.request_ice) {
        *out = nullptr;
        return WTF_ERROR_NOT_FOUND;
    }
    wtf_ice_ref(mock.request_ice);
    *out = mock.request_ice;
    return WTF_SUCCESS;
}
wtf_result_t wtf_session_prepare_ice_migration(
    wtf_session_t* session,
    const wtf_ice_config_t* config,
    wtf_ice_t** out
) {
    if (!session) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    return wtf_ice_create(nullptr, config, out);
}
wtf_result_t wtf_client_migrate_ice(wtf_client_t* client, wtf_ice_t* next) {
    if (!client || !next) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    mock.migrated_ice = next;
    ++mock.ice_migrations;
    return WTF_SUCCESS;
}
wtf_result_t wtf_session_cancel_ice_migration(wtf_session_t* session, wtf_ice_t* next) {
    if (!session || !next) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    ++mock.ice_cancels;
    return WTF_SUCCESS;
}
wtf_result_t wtf_ice_parse_candidate(const char* candidate, wtf_ice_candidate_t* info) {
    if (!candidate || !info) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    *info = mock.parsed_candidate;
    return WTF_SUCCESS;
}
wtf_result_t wtf_ice_get_status(wtf_ice_t* ice, wtf_ice_status_t* status) {
    if (!ice || !status) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    *status = mock.ice_status;
    return WTF_SUCCESS;
}
wtf_result_t wtf_ice_get_nominated_pair(wtf_ice_t* ice, wtf_ice_pair_info_t* pair) {
    if (!ice || !pair) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    *pair = mock.ice_pair;
    return WTF_SUCCESS;
}
wtf_result_t wtf_session_get_ice_path(wtf_session_t* session, wtf_ice_pair_info_t* pair) {
    if (!session || !pair) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    *pair = mock.ice_pair;
    return WTF_SUCCESS;
}
wtf_result_t wtf_ice_get_stats(wtf_ice_t* ice, wtf_ice_stats_t* stats) {
    if (!ice || !stats) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    *stats = mock.ice_stats;
    return WTF_SUCCESS;
}
wtf_result_t wtf_ice_get_local_interface(wtf_ice_t* ice, wtf_interface_info_t* info) {
    if (!ice || !info) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    *info = mock.interface_info;
    return WTF_SUCCESS;
}
wtf_result_t wtf_session_get_local_interface(wtf_session_t* session, wtf_interface_info_t* info) {
    if (!session || !info) {
        return WTF_ERROR_INVALID_PARAMETER;
    }
    *info = mock.interface_info;
    return WTF_SUCCESS;
}
#endif
}  // extern "C"
