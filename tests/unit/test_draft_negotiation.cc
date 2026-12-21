#include <gtest/gtest.h>

extern "C" {
#include "draft.h"
#include "settings.h"
}

namespace {

wtf_settings PeerSettings()
{
    wtf_settings settings = {};
    wtf_settings_init(&settings);
    return settings;
}

}  // namespace

TEST(DraftNegotiationRegression, AutoPrefersDraft15WhenExplicitlyAdvertised)
{
    wtf_settings peer = PeerSettings();
    peer.capabilities |= WTF_CAP_WT_DRAFT15 | WTF_CAP_WT_DRAFT07 | WTF_CAP_WT_DRAFT02
        | WTF_CAP_H3_DATAGRAM_RFC | WTF_CAP_H3_DATAGRAM_DRAFT04;

    EXPECT_EQ(wtf_draft_select(WTF_WEBTRANSPORT_DRAFT_AUTO, &peer, true),
              WTF_WEBTRANSPORT_DRAFT_15);
}

TEST(DraftNegotiationRegression, AutoFallsBackToDraft07BeforeDraft02)
{
    wtf_settings peer = PeerSettings();
    peer.capabilities |= WTF_CAP_WT_DRAFT07 | WTF_CAP_WT_DRAFT02 | WTF_CAP_H3_DATAGRAM_RFC
        | WTF_CAP_H3_DATAGRAM_DRAFT04;

    EXPECT_EQ(wtf_draft_select(WTF_WEBTRANSPORT_DRAFT_AUTO, &peer, true),
              WTF_WEBTRANSPORT_DRAFT_07);
}

TEST(DraftNegotiationRegression, ChromeDraft02SettingsDoNotSelectDraft15)
{
    wtf_settings peer = PeerSettings();
    peer.capabilities |= WTF_CAP_WT_DRAFT02 | WTF_CAP_H3_DATAGRAM_RFC | WTF_CAP_H3_DATAGRAM_DRAFT04;

    EXPECT_EQ(wtf_draft_select(WTF_WEBTRANSPORT_DRAFT_AUTO, &peer, true),
              WTF_WEBTRANSPORT_DRAFT_02);
}

TEST(DraftNegotiationRegression, ReliableResetIsRequiredForDraft15)
{
    wtf_settings peer = PeerSettings();
    peer.capabilities |= WTF_CAP_WT_DRAFT15 | WTF_CAP_WT_DRAFT07 | WTF_CAP_H3_DATAGRAM_RFC;

    EXPECT_EQ(wtf_draft_select(WTF_WEBTRANSPORT_DRAFT_AUTO, &peer, false),
              WTF_WEBTRANSPORT_DRAFT_07);
    EXPECT_EQ(wtf_draft_select(WTF_WEBTRANSPORT_DRAFT_15, &peer, false),
              WTF_WEBTRANSPORT_DRAFT_NONE);
}

TEST(DraftNegotiationRegression, RfcDatagramsAloneDoNotSelectDraft15)
{
    wtf_settings peer = PeerSettings();
    peer.capabilities |= WTF_CAP_H3_DATAGRAM_RFC;

    EXPECT_EQ(wtf_draft_select(WTF_WEBTRANSPORT_DRAFT_AUTO, &peer, true),
              WTF_WEBTRANSPORT_DRAFT_NONE);
    EXPECT_EQ(wtf_draft_select(WTF_WEBTRANSPORT_DRAFT_15, &peer, true),
              WTF_WEBTRANSPORT_DRAFT_NONE);
}

TEST(DraftNegotiationRegression, ExplicitDraftRequiresMatchingPeerSupport)
{
    wtf_settings peer = PeerSettings();
    peer.capabilities |= WTF_CAP_WT_DRAFT02 | WTF_CAP_H3_DATAGRAM_DRAFT04;

    EXPECT_EQ(wtf_draft_select(WTF_WEBTRANSPORT_DRAFT_02, &peer, true),
              WTF_WEBTRANSPORT_DRAFT_02);
    EXPECT_EQ(wtf_draft_select(WTF_WEBTRANSPORT_DRAFT_07, &peer, true),
              WTF_WEBTRANSPORT_DRAFT_NONE);
    EXPECT_EQ(wtf_draft_select(WTF_WEBTRANSPORT_DRAFT_15, &peer, true),
              WTF_WEBTRANSPORT_DRAFT_NONE);
}

TEST(DraftNegotiationRegression, NullPeerSettingsSelectNoDraft)
{
    EXPECT_EQ(wtf_draft_select(WTF_WEBTRANSPORT_DRAFT_AUTO, nullptr, true),
              WTF_WEBTRANSPORT_DRAFT_NONE);
}
