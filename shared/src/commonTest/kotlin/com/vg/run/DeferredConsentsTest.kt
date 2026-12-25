package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The remembered "Later" answers (DeferredConsents): codec, prune, load/save, move + purge classification. */
class DeferredConsentsTest {

    private val inviteKey = "grpAAAAAAAAAAAAAAAAAAAAAA|c-one"
    private val introId = "aW50cm8taWQtMTIzNDU2"

    @Test fun tokens_areDomainSeparated_wellFormed_andHideTheId() {
        val gi = DeferredConsents.inviteToken(inviteKey)
        val ro = DeferredConsents.offerToken(introId)
        assertTrue(DeferredConsents.isToken(gi)); assertTrue(DeferredConsents.isToken(ro))
        assertEquals(gi, DeferredConsents.inviteToken(inviteKey), "deterministic")
        assertNotEquals(DeferredConsents.inviteToken(introId), DeferredConsents.offerToken(introId), "kinds never collide")
        assertFalse(gi.contains("c-one")); assertFalse(ro.contains(introId))
        // Not the referral tombstone's derivation either (a different domain).
        assertNotEquals(ReferralManager.doneTokenFor(introId), ro)
    }

    @Test fun codec_roundTrips_skipsMalformed_andIsBounded() {
        val a = DeferredConsents.inviteToken("g1|c1")
        val b = DeferredConsents.offerToken("i1")
        assertEquals(setOf(a, b), DeferredConsents.decode(DeferredConsents.encode(listOf(a, b, a))))
        assertEquals(setOf(a), DeferredConsents.decode("$a,not-a-token,,${b.dropLast(1)}"))
        assertTrue(DeferredConsents.decode(null).isEmpty())
        assertTrue(DeferredConsents.decode("").isEmpty())
        val many = (0 until DeferredConsents.MAX_TOKENS + 10).map { DeferredConsents.offerToken("i$it") }
        val kept = DeferredConsents.decode(DeferredConsents.encode(many))
        assertEquals(DeferredConsents.MAX_TOKENS, kept.size)
        assertTrue(many.last() in kept, "the newest are kept")
        assertFalse(many.first() in kept, "the oldest go first")
    }

    @Test fun liveTokens_mapInviteAndOfferRecords_andNothingElse() {
        val live = DeferredConsents.liveTokens(listOf(
            GroupV2MetaKeys.inviteKey("g1", "c1"),
            ReferralMetaKeys.OFFER_PREFIX + "i1",
            ReferralMetaKeys.ACCEPT_PREFIX + "i2",
            "grp_v2i:malformed",
            "something_else",
        ))
        assertEquals(setOf(DeferredConsents.inviteToken("g1|c1"), DeferredConsents.offerToken("i1")), live)
        // The invite key the UI uses is GroupInvite.inviteKey: the same token.
        val ui = GroupInvite(groupId = "g1", inviterContactId = "c1", inviterAlias = "A", groupName = "G").inviteKey
        assertTrue(DeferredConsents.inviteToken(ui) in live)
    }

    @Test fun prune_keepsOnlyLive_inOrder() {
        val a = DeferredConsents.offerToken("a"); val b = DeferredConsents.offerToken("b"); val c = DeferredConsents.offerToken("c")
        assertEquals(listOf(a, c), DeferredConsents.prune(linkedSetOf(a, b, c), setOf(c, a)).toList())
    }

    @Test fun deferredAmong_findsOnlyTheStoredPendingIds() {
        val tokens = DeferredConsents.addOffers(DeferredConsents.addInvites(emptySet(), listOf("g1|c1")), listOf("i1"))
        assertEquals(listOf("g1|c1"), DeferredConsents.invitesDeferredAmong(listOf("g1|c1", "g2|c1"), tokens))
        assertEquals(listOf("i1"), DeferredConsents.offersDeferredAmong(listOf("i0", "i1"), tokens))
        assertTrue(DeferredConsents.offersDeferredAmong(listOf("g1|c1"), tokens).isEmpty(), "an invite token never matches an offer id")
        val less = DeferredConsents.removeOffers(DeferredConsents.removeInvites(tokens, listOf("g1|c1")), listOf("i1"))
        assertTrue(less.isEmpty())
    }

    @Test fun load_prunesAgainstTheRecordsTheVaultHolds_andWritesBack() {
        val v = InMemoryVault()
        v.putMeta(GroupV2MetaKeys.inviteKey("g1", "c1"), "x")
        v.putMeta(ReferralMetaKeys.OFFER_PREFIX + "i1", "x")
        val stored = DeferredConsents.addOffers(DeferredConsents.addInvites(emptySet(), listOf("g1|c1", "g9|c9")), listOf("i1", "gone"))
        assertTrue(DeferredConsents.save(v, stored))

        val loaded = DeferredConsents.load(v)
        assertEquals(setOf(DeferredConsents.inviteToken("g1|c1"), DeferredConsents.offerToken("i1")), loaded)
        assertEquals(loaded, DeferredConsents.decode(v.getMeta(DeferredConsents.META_KEY)), "the pruned row is written back")

        // Everything answered while locked: the row goes.
        v.deleteMeta(GroupV2MetaKeys.inviteKey("g1", "c1"))
        v.deleteMeta(ReferralMetaKeys.OFFER_PREFIX + "i1")
        assertTrue(DeferredConsents.load(v).isEmpty())
        assertNull(v.getMeta(DeferredConsents.META_KEY))
    }

    @Test fun load_withAnUnreadableKeyList_keepsTheRowAsItIs() {
        val v = object : InMemoryVault() {
            override fun metaKeysOrNull(): List<String>? = null
        }
        val stored = DeferredConsents.addOffers(emptySet(), listOf("i1"))
        DeferredConsents.save(v, stored)
        assertEquals(stored, DeferredConsents.load(v))
        assertEquals(stored, DeferredConsents.decode(v.getMeta(DeferredConsents.META_KEY)))
    }

    @Test fun load_absentRow_isEmpty_andWritesNothing() {
        val v = InMemoryVault()
        assertTrue(DeferredConsents.load(v).isEmpty())
        assertNull(v.getMeta(DeferredConsents.META_KEY))
    }

    @Test fun save_emptySet_deletesTheRow() {
        val v = InMemoryVault()
        DeferredConsents.save(v, DeferredConsents.addOffers(emptySet(), listOf("i1")))
        DeferredConsents.save(v, emptySet())
        assertNull(v.getMeta(DeferredConsents.META_KEY))
    }

    @Test fun theRow_isNeverCarriedByAMove() {
        assertFalse(MoveMetaPolicy.isAllowedKey(DeferredConsents.META_KEY))
        assertTrue(DeferredConsents.META_KEY in MoveMetaPolicy.deniedPrefixes)
    }

    @Test fun theRow_isASingleton_unmatchedByEveryPerItemPurge() {
        val k = DeferredConsents.META_KEY
        assertFalse(isGroupMetaResidueForGroup(k, "g1")); assertFalse(isGroupMetaResidueForGroup(k, ""))
        assertFalse(isGroupMetaResidueForContact(k, "c1")); assertFalse(isGroupMetaResidueForContact(k, ""))
        assertFalse(isScreenshotNoticeResidueForGroup(k, "g1"))
        assertFalse(isScreenshotNoticeResidueForContact(k, "c1"))
        assertFalse(isReferralMetaKey(k))
        assertFalse(k in ratchetMetaKeysForContact("c1"))
        assertFalse(k.startsWith(GroupV2MetaKeys.INVITE_PREFIX))
    }

    @Test fun introductionSendOutcome() {
        assertEquals(IntroductionSendOutcome.NONE_STARTED, IntroductionSendOutcome.of(0, 0))
        assertEquals(IntroductionSendOutcome.SENT, IntroductionSendOutcome.of(2, 2))
        assertEquals(IntroductionSendOutcome.SENT_PARTLY, IntroductionSendOutcome.of(2, 1))
        assertEquals(IntroductionSendOutcome.SENT_PARTLY, IntroductionSendOutcome.of(1, 0))
    }
}
