#include "http3_spec_test.h"

#include <thread>

namespace {

// draft-ietf-webtrans-http3-15, §§3.1–3.2, 5.1, 5.5, 5.6.2, 7.1, 9.2.
class Draft15Spec : public Http3SpecTest {
protected:
    void SetUp() override
    {
        Http3SpecTest::SetUp();
        ASSERT_NE(nullptr, connection);
        connection->requested_webtransport_draft = WTF_WEBTRANSPORT_DRAFT_15;
    }
};

class Draft15ClientSpec : public Http3ClientSpecTest {};

TEST_F(Draft15ClientSpec, OneConnectStartsWithoutFlowControl)
{
    auto* first = OpenSession();
    auto* surplus = OpenSession();
    ASSERT_NE(nullptr, first);
    ASSERT_NE(nullptr, surplus);

    ReceiveSettings({{0x2c7cf000, 1}, {0x08, 1}, {0x33, 1}});
    ASSERT_EQ(WTF_SETTINGS_EXCHANGED, connection->peer_settings.state);
    EXPECT_EQ(2u, streams.size());
    EXPECT_EQ(WTF_SESSION_HANDSHAKING, first->state);
    EXPECT_EQ(WTF_SESSION_CLOSED, surplus->state);
    EXPECT_EQ(std::vector<uint32_t>({WTF_ERROR_REJECTED}), session_errors);
    EXPECT_EQ(nullptr, OpenSession(WTF_ERROR_REJECTED));
}

TEST_F(Draft15ClientSpec, QueuedOpenDoesNotReadSettingsDuringDecode)
{
    // The worker publishes SETTINGS to queued sessions only during establishment.
    std::thread worker([&] {
        connection->peer_settings.wt_initial_max_streams_bidi = 4;
        connection->peer_settings.wt_initial_max_streams_uni = 3;
        connection->peer_settings.wt_initial_max_data = 256;
    });
    auto* session = OpenSession();
    worker.join();
    ASSERT_NE(nullptr, session);
    EXPECT_EQ(0u, session->remote_max_streams_bidi);
    EXPECT_EQ(0u, session->remote_max_streams_uni);
    EXPECT_EQ(0u, session->remote_max_data);
}

TEST_F(Draft15Spec, ConnectFinRetiresBeforeAnotherShutdownEvent)
{
    ReceiveSettings({{0x2c7cf000, 1}, {0x33, 1}});
    auto& request = OpenStream(0);
    Receive(request, Connect("webtransport-h3"));
    auto* session = request.http3->webtransport_session;
    ASSERT_NE(nullptr, session);
    session->callback = [](const wtf_session_event_t* event) {
        EXPECT_EQ(WTF_SESSION_EVENT_DISCONNECTED, event->type);
    };
    Receive(request, Frame(0x00, {}), true);
    ASSERT_EQ(WTF_SESSION_CLOSED, session->state);
    EXPECT_EQ(1u, request.fin_count);
    EXPECT_EQ(0u, session_map_size(&connection->sessions));
    ReceiveDatagram({0, 42});
    auto& late = OpenStream(4);
    Receive(late, {0x40, 0x41, 0, 42});
    EXPECT_EQ(std::vector<uint64_t>({WTF_WEBTRANSPORT_BUFFERED_STREAM_REJECTED}), late.resets);
    auto& replacement = OpenStream(8);
    Receive(replacement, Connect("webtransport-h3"));
    ExpectResponse(replacement, 200);
}

TEST_F(Draft15Spec, StopSendingOnConnectTerminatesSession)
{
    ReceiveSettings({{0x2c7cf000, 1}, {0x33, 1}});
    auto& request = OpenStream(0);
    Receive(request, Connect("webtransport-h3"));
    ASSERT_NE(nullptr, request.http3->webtransport_session);
    QUIC_STREAM_EVENT event = {};
    event.Type = QUIC_STREAM_EVENT_PEER_RECEIVE_ABORTED;
    wtf_http3_stream_callback(request.http3->quic_stream, request.http3, &event);
    EXPECT_EQ(WTF_SESSION_CLOSED, request.http3->webtransport_session->state);
    EXPECT_EQ(0u, session_map_size(&connection->sessions));
    EXPECT_EQ(std::vector<uint64_t>({WTF_H3_NO_ERROR}), request.resets);
}

TEST_F(Draft15Spec, DeferredAcceptanceCannotReviveFinishedConnect)
{
    ReceiveSettings({{0x2c7cf000, 1}, {0x33, 1}});
    wtf_connection_request_handle_t* handle = nullptr;
    connection->user_context = &handle;
    connection->connection_validator = [](const wtf_connection_request_t* request,
                                           wtf_connection_response_t*, void* context) {
        *static_cast<wtf_connection_request_handle_t**>(context) = request->handle;
        return WTF_CONNECTION_DEFER;
    };
    auto& request = OpenStream(0);
    Receive(request, Connect("webtransport-h3"), true);
    ASSERT_NE(nullptr, handle);
    EXPECT_EQ(WTF_ERROR_INVALID_STATE,
              wtf_connection_request_complete(handle, WTF_CONNECTION_ACCEPT));
    EXPECT_TRUE(request.sent.empty());
    EXPECT_EQ(0u, session_map_size(&connection->sessions));
}

TEST_F(Draft15Spec, DeferredAcceptanceCannotReviveAbortedConnect)
{
    ReceiveSettings({{0x2c7cf000, 1}, {0x33, 1}});
    wtf_connection_request_handle_t* handle = nullptr;
    connection->user_context = &handle;
    connection->connection_validator = [](const wtf_connection_request_t* request,
                                           wtf_connection_response_t*, void* context) {
        *static_cast<wtf_connection_request_handle_t**>(context) = request->handle;
        return WTF_CONNECTION_DEFER;
    };
    auto& request = OpenStream(0);
    Receive(request, Connect("webtransport-h3"));
    ASSERT_NE(nullptr, handle);
    QUIC_STREAM_EVENT event = {};
    event.Type = QUIC_STREAM_EVENT_PEER_RECEIVE_ABORTED;
    wtf_http3_stream_callback(request.http3->quic_stream, request.http3, &event);
    EXPECT_EQ(WTF_ERROR_INVALID_STATE,
              wtf_connection_request_complete(handle, WTF_CONNECTION_ACCEPT));
    EXPECT_TRUE(request.sent.empty());
    EXPECT_EQ(0u, session_map_size(&connection->sessions));
}

TEST_F(Draft15Spec, QueuedConnectFinishedBeforeSettingsIsNotRevived)
{
    auto& request = OpenStream(0);
    Receive(request, Connect("webtransport-h3"), true);
    ASSERT_NE(nullptr, request.http3->pending_connect_header_block);
    ReceiveSettings({{0x2c7cf000, 1}, {0x33, 1}});
    EXPECT_EQ(nullptr, request.http3->webtransport_session);
    EXPECT_TRUE(request.sent.empty());
    EXPECT_EQ(0u, session_map_size(&connection->sessions));
}

TEST_F(Draft15Spec, NonzeroSettingAndModernConnectEstablishSession)
{
    ReceiveSettings({{0x2c7cf000, 2}, {0x33, 1}, {0x2b61, 63}, {0x2b64, 1}, {0x2b65, 3}});
    ASSERT_EQ(WTF_SETTINGS_EXCHANGED, connection->peer_settings.state);
    EXPECT_EQ(WTF_WEBTRANSPORT_DRAFT_15, connection->selected_webtransport_draft);
    EXPECT_EQ(WTF_FLOW_CONTROL_ENABLED, connection->flow_control);

    auto& request = OpenStream(0);
    Receive(request, Connect("webtransport-h3"));
    ExpectResponse(request, 200);
    auto* session = request.http3->webtransport_session;
    ASSERT_NE(nullptr, session);
    EXPECT_EQ(WTF_SESSION_CONNECTED, session->state);
    EXPECT_EQ(63u, session->remote_max_data);
    EXPECT_EQ(1u, session->remote_max_streams_uni);
    EXPECT_EQ(3u, session->remote_max_streams_bidi);

    // WT_MAX_STREAMS in an HTTP DATA frame grants credit to the indicated direction.
    Receive(request, Frame(0x00, Frame(0x190b4d40, {4})));
    EXPECT_EQ(4u, session->remote_max_streams_uni);
    EXPECT_EQ(3u, session->remote_max_streams_bidi);
}

TEST_F(Draft15Spec, OneNonzeroSettingEnablesFlowControlAndOmittedCreditDefaultsToZero)
{
    ReceiveSettings({{0x2c7cf000, 1}, {0x33, 1}, {0x2b65, 3}});
    ASSERT_EQ(WTF_SETTINGS_EXCHANGED, connection->peer_settings.state);
    ASSERT_EQ(WTF_FLOW_CONTROL_ENABLED, connection->flow_control);

    auto& request = OpenStream(0);
    Receive(request, Connect("webtransport-h3"));
    auto* session = request.http3->webtransport_session;
    ASSERT_NE(nullptr, session);
    EXPECT_EQ(0u, session->remote_max_data);
    EXPECT_EQ(0u, session->remote_max_streams_uni);
    EXPECT_EQ(3u, session->remote_max_streams_bidi);
}

TEST_F(Draft15Spec, ZeroPeerCreditDisablesFlowControlAndIgnoresCapsules)
{
    ReceiveSettings({{0x2c7cf000, 1}, {0x33, 1}, {0x2b61, 0}, {0x2b64, 0}, {0x2b65, 0}});
    ASSERT_EQ(WTF_SETTINGS_EXCHANGED, connection->peer_settings.state);
    EXPECT_EQ(WTF_FLOW_CONTROL_DISABLED, connection->flow_control);

    auto& request = OpenStream(0);
    Receive(request, Connect("webtransport-h3"));
    auto* session = request.http3->webtransport_session;
    ASSERT_NE(nullptr, session);
    Receive(request, Frame(0x00, Frame(0x190b4d3f, {4})));
    EXPECT_EQ(0u, session->remote_max_streams_bidi);
    EXPECT_EQ(WTF_SESSION_CONNECTED, session->state);
}

TEST_F(Draft15Spec, PeerCreditAloneDoesNotEnableFlowControl)
{
    connection->local_settings.wt_initial_max_streams_uni = 0;
    connection->local_settings.wt_initial_max_streams_bidi = 0;
    connection->local_settings.wt_initial_max_data = 0;
    ReceiveSettings({{0x2c7cf000, 1}, {0x33, 1}, {0x2b65, 3}});
    ASSERT_EQ(WTF_SETTINGS_EXCHANGED, connection->peer_settings.state);
    EXPECT_EQ(WTF_FLOW_CONTROL_DISABLED, connection->flow_control);
}

TEST_F(Draft15Spec, OneSessionAllowedWithoutFlowControl)
{
    ReceiveSettings({{0x2c7cf000, 1}, {0x33, 1}});
    ASSERT_EQ(WTF_SETTINGS_EXCHANGED, connection->peer_settings.state);
    auto& first = OpenStream(0);
    Receive(first, Connect("webtransport-h3"));
    ExpectResponse(first, 200);
    auto& excess = OpenStream(4);
    Receive(excess, Connect("webtransport-h3"));
    EXPECT_EQ(std::vector<uint64_t>({0x10b}), excess.resets);
    EXPECT_TRUE(connection_errors.empty());
}

TEST_F(Draft15Spec, RejectsLegacyConnectToken)
{
    ReceiveSettings({{0x2c7cf000, 1}, {0x33, 1}});
    ASSERT_EQ(WTF_SETTINGS_EXCHANGED, connection->peer_settings.state);
    auto& request = OpenStream(0);
    Receive(request, Connect("webtransport"));
    ExpectResponse(request, 400);
    EXPECT_EQ(nullptr, request.http3->webtransport_session);
}

TEST_F(Draft15Spec, ObsoleteSessionSettingDoesNotEnableDraft15)
{
    ReceiveSettings({{0x14e9cd29, 3}, {0x33, 1}});
    EXPECT_EQ(WTF_SETTINGS_PENDING, connection->peer_settings.state);
    EXPECT_EQ(WTF_WEBTRANSPORT_DRAFT_NONE, connection->selected_webtransport_draft);
}

} // namespace
