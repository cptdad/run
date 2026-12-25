package com.vg.run

import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.test.fail

// ---------------------------------------------------------------------------
// GroupV3MemberChain — the admin's table and the member's open, as the pure
// layer decides them (build spec 3.0 section 4 with 13.6): a sealed wrap opens
// for its member and the two sides commit the same next value; after the
// install neither side's stored state opens that version again (also a copy of
// the admin's whole table: it opens versions at or above its indexes only); a
// removed member's kept value opens no later version; admin / member skew; a
// repeated g2key with a stepped value; a report ahead of the next seal is
// ignored; relay roll-back and a lying relay version; shut-out reporting; the
// table's strict stored form; wipes. Kwrap is a fixed stand-in (the curve is
// assumed broken here: the attacker is given every Kwrap).
// ---------------------------------------------------------------------------

class GroupV3ChainFlowTest {

    private val gid = GV2_GID
    private val adminPub = GV2_A_PUB
    private val pubB = GV2_B_PUB
    private val pubC = ByteArray(32) { (0x30 + it).toByte() }
    private val pubD = ByteArray(32) { (0x60 + it).toByte() }

    private fun kw(pub: ByteArray): ByteArray = sha256("kwrap".encodeToByteArray() + pub) // the attacker knows these
    private val kwrapOf: (ByteArray) -> ByteArray? = { kw(it) }
    private fun ps(tag: Int) = ByteArray(32) { (tag * 7 + it).toByte() }
    private fun header(v: Int) = GroupV2Wire.encodeRosterHeader(v, 0, adminPub)!!
    private fun bodyHash(v: Int) = sha256("body $v".encodeToByteArray())
    private fun slotOf(pub: ByteArray) = when { pub.contentEquals(adminPub) -> 0; pub.contentEquals(pubB) -> 1; pub.contentEquals(pubC) -> 2; else -> 3 }
    private fun members(vararg pubs: ByteArray) = pubs.map { GroupV2Member(slotOf(it), it) }.sortedBy { it.slot }

    /** A recorded roster version: its wraps as the relay saw them, and the content key (to check an open). */
    private class Recorded(val version: Int, val wraps: List<GroupV2Wrap>, val contentKey: ByteArray)

    private fun seal(table: GroupV3AdminChains, v: Int, vararg pubs: ByteArray): Recorded {
        val ck = generateSecureRandom(32)
        val r = table.seal(gid, v, header(v), bodyHash(v), ck, members(*pubs), kwrapOf)
        val s = r as? GroupV3AdminSealResult.Sealed ?: fail("seal of $v refused: $r")
        assertEquals(pubs.size, s.wraps.size)
        assertTrue(s.wraps.all { it.wrap.size == GroupV2Wire.WRAP_BYTES })
        assertTrue(s.nextValues.all { it.index == v + 1L })
        return Recorded(v, s.wraps, ck)
    }

    private fun open(held: GroupV3MemberChainValue, rec: Recorded, pub: ByteArray, slot: Int = slotOf(pub)): GroupV3MemberOpenResult {
        val w = rec.wraps.firstOrNull { it.slot == slot }?.wrap ?: ByteArray(GroupV2Wire.WRAP_BYTES)
        return GroupV3MemberSide.open(gid, held, rec.version, kw(pub), header(rec.version), slot, bodyHash(rec.version), w)
    }

    private fun opened(r: GroupV3MemberOpenResult): GroupV3MemberOpenResult.Opened =
        r as? GroupV3MemberOpenResult.Opened ?: fail("expected opened, got $r")

    private fun install(table: GroupV3AdminChains, v: Int, vararg keep: ByteArray): GroupV3InstallOutcome =
        table.afterInstall(gid, v) { p -> keep.any { it.contentEquals(p) } } ?: fail("install refused")

    /** Admin with its own key, plus members that joined with (0, t(0)). Returns the table and each member's own value. */
    private fun group(vararg joiners: ByteArray): Pair<GroupV3AdminChains, MutableMap<Int, GroupV3MemberChainValue>> {
        val table = GroupV3AdminChains.empty()
        assertTrue(table.startOwn(gid, adminPub, ps(0)))
        val own = HashMap<Int, GroupV3MemberChainValue>()
        own[0] = table.get(adminPub)!!
        for (p in joiners) {
            val mine = GroupV3MemberChainValue.fromPs(gid, p, ps(slotOf(p)))!!
            assertEquals(GroupV3TakeOutcome.TAKEN, table.take(gid, p, mine.encodeWire(), 1))
            own[slotOf(p)] = mine
        }
        return table to own
    }

    // --------------------------------------------------------- the happy path

    @Test
    fun sealOpenInstall_bothSidesCommitTheSameValue() {
        if (!aeadUp()) return
        val (table, own) = group(pubB, pubC)
        val v1 = seal(table, 1, adminPub, pubB, pubC)
        val sealed = table.seal(gid, 1, header(1), bodyHash(1), v1.contentKey, members(adminPub, pubB, pubC), kwrapOf) as GroupV3AdminSealResult.Sealed
        val inputBefore = own[1]!!.copy()
        val ob = opened(open(own[1]!!, v1, pubB))
        assertTrue(ob.contentKey.contentEquals(v1.contentKey))
        // A successful open leaves its input exactly as it was (index and bytes): only the install commits.
        assertEquals(0L, own[1]!!.index)
        assertTrue(own[1]!!.sameAs(inputBefore))
        assertEquals(2L, ob.commit.index)
        val oa = opened(open(own[0]!!, v1, adminPub)) // the author's own wrap
        assertTrue(oa.contentKey.contentEquals(v1.contentKey))
        install(table, 1, adminPub, pubB, pubC)
        assertTrue(table.get(pubB)!!.sameAs(ob.commit))
        assertTrue(table.get(adminPub)!!.sameAs(oa.commit))
        assertTrue(sealed.nextValues.first { it.isFor(pubB) }.sameAs(ob.commit))
        assertTrue(gv3Stepped(own[1]!!.afterInstall(gid, 1)).sameAs(ob.commit))
        // The seal changed nothing in the table before the install (never step at seal time).
        val (fresh, _) = group(pubB, pubC)
        seal(fresh, 1, adminPub, pubB, pubC)
        assertEquals(1L, fresh.get(pubB)!!.index)       // stored at installed + 1 when taken, not moved by the seal
    }

    // -------------------------------------------------------- forward secrecy

    @Test
    fun afterTheInstall_neitherSideOpensThatVersionAgain() {
        if (!aeadUp()) return
        val (table, own) = group(pubB)
        val v1 = seal(table, 1, adminPub, pubB)
        val b2 = opened(open(own[1]!!, v1, pubB)).commit
        install(table, 1, adminPub, pubB)
        assertSame(GroupV3MemberOpenResult.AlreadyPast, open(b2, v1, pubB))
        assertSame(GroupV3MemberOpenResult.AlreadyPast, open(table.get(pubB)!!, v1, pubB))
        assertSame(GroupV3MemberOpenResult.AlreadyPast, open(table.get(adminPub)!!, v1, adminPub))
        assertSame(GroupV3SecretResult.AlreadyPast, table.get(pubB)!!.secretFor(1))
        val again = table.seal(gid, 1, header(1), bodyHash(1), v1.contentKey, members(adminPub, pubB), kwrapOf)
        val shut = (again as? GroupV3AdminSealResult.ShutOut)?.members ?: fail("expected shut-out, got $again")
        assertTrue(shut.all { it.reason == GroupV3ShutOutReason.CHAIN_PAST_VERSION })
    }

    @Test
    fun aCopyOfTheAdminsTable_opensOnlyVersionsAtOrAboveItsIndexes() {
        if (!aeadUp()) return
        val (table, _) = group(pubB, pubC)
        val v1 = seal(table, 1, adminPub, pubB, pubC)
        install(table, 1, adminPub, pubB, pubC)
        val v2 = seal(table, 2, adminPub, pubB, pubC)
        install(table, 2, adminPub, pubB, pubC)
        val copy = GroupV3AdminChains.decode(table.encode())!! // the attacker's copy at this moment
        val v3 = seal(table, 3, adminPub, pubB, pubC)
        install(table, 3, adminPub, pubB, pubC)
        val v4 = seal(table, 4, adminPub, pubB, pubC)
        for (p in listOf(adminPub, pubB, pubC)) {
            val held = copy.get(p)!!
            assertEquals(3L, held.index)
            for (past in listOf(v1, v2)) {
                // Every recorded wrap of a past version, under every Kwrap the attacker may compute.
                for (w in past.wraps) {
                    val r = GroupV3MemberSide.open(gid, held, past.version, kw(p), header(past.version), w.slot, bodyHash(past.version), w.wrap)
                    assertSame(GroupV3MemberOpenResult.AlreadyPast, r)
                }
            }
            assertTrue(opened(open(held, v3, p)).contentKey.contentEquals(v3.contentKey))
            assertTrue(opened(open(held, v4, p)).contentKey.contentEquals(v4.contentKey))
        }
    }

    @Test
    fun aRemovedMembersKeptValue_opensNoLaterVersion() {
        if (!aeadUp()) return
        val (table, own) = group(pubB, pubC)
        val v1 = seal(table, 1, adminPub, pubB, pubC)
        val kept = opened(open(own[2]!!, v1, pubC)).commit // C installs v1, then is removed
        install(table, 1, adminPub, pubB, pubC)
        val v2 = seal(table, 2, adminPub, pubB)            // the removal roster
        val out = install(table, 2, adminPub, pubB)
        assertEquals(1, out.erased.size)
        assertTrue(out.erased[0].contentEquals(pubC))
        assertFalse(table.holds(pubC))
        val v3 = seal(table, 3, adminPub, pubB)
        for (rec in listOf(v2, v3)) {
            assertNull(rec.wraps.firstOrNull { it.slot == 2 })
            // C steps its own chain to the version and tries every wrap there, under every Kwrap.
            for (w in rec.wraps) for (k in listOf(kw(pubC), kw(pubB), kw(adminPub))) {
                val r = GroupV3MemberSide.open(gid, kept, rec.version, k, header(rec.version), w.slot, bodyHash(rec.version), w.wrap)
                assertSame(GroupV3MemberOpenResult.WrapOpenFailed, r)
            }
        }
        // And the admin can no longer wrap for C at all.
        val r = table.seal(gid, 4, header(4), bodyHash(4), ByteArray(32), members(adminPub, pubC), kwrapOf)
        assertEquals(GroupV3ShutOutReason.NO_CHAIN, (r as GroupV3AdminSealResult.ShutOut).members.single().reason)
    }

    // ------------------------------------------------------------------- skew

    @Test
    fun memberOneInstallBehind_stillOpensTheNext() {
        if (!aeadUp()) return
        val (table, own) = group(pubB)
        seal(table, 1, adminPub, pubB)
        install(table, 1, adminPub, pubB)                  // B's install commit of v1 was lost: B holds index 0
        val v2 = seal(table, 2, adminPub, pubB)
        val o = opened(open(own[1]!!, v2, pubB))
        assertEquals(3L, o.commit.index)
        install(table, 2, adminPub, pubB)
        assertTrue(table.get(pubB)!!.sameAs(o.commit))
    }

    @Test
    fun adminOneInstallBehind_sealsAtTheRelaysNextAndTheMemberOpens() {
        if (!aeadUp()) return
        val (table, own) = group(pubB)
        val v1 = seal(table, 1, adminPub, pubB)
        val b2 = opened(open(own[1]!!, v1, pubB)).commit    // B installed v1; the admin's install commit was lost
        assertEquals(1L, table.get(pubB)!!.index)
        val next = table.sealVersion(relayVersion = 1) as GroupV3SealVersion.Version
        assertEquals(2, next.version)
        val v2 = seal(table, next.version, adminPub, pubB)
        assertTrue(opened(open(b2, v2, pubB)).contentKey.contentEquals(v2.contentKey))
        // Had the admin sealed v1 again (relay rolled back too), B is past it and simply waits for v2.
        val v1b = seal(table, 1, adminPub, pubB)
        assertSame(GroupV3MemberOpenResult.AlreadyPast, open(b2, v1b, pubB))
    }

    @Test
    fun aRepeatedKeyAnswerWithASteppedValue_isTheSameChain() {
        val (table, _) = group()
        // B's next key: its chain starts at 0, and B steps it at each install (v1, v2) before repeating.
        val k0 = GroupV3MemberChainValue.fromPs(gid, pubD, ps(9))!!
        assertEquals(GroupV3TakeOutcome.TAKEN, table.take(gid, pubD, k0.encodeWire(), 1))
        val k3 = gv3Stepped(gv3Stepped(k0.afterInstall(gid, 1)).afterInstall(gid, 2))
        assertEquals(3L, k3.index)
        assertEquals(GroupV3TakeOutcome.ALREADY_HELD, table.take(gid, pubD, k3.encodeWire(), 3))
        assertEquals(1L, table.get(pubD)!!.index)                     // the first stays (stored at installed + 1)
        // A value on another chain for the same key is a conflict, and the first stays too.
        val other = gv3Stepped(GroupV3MemberChainValue.fromPs(gid, pubD, ps(10))!!.stepTo(gid, 3))
        assertEquals(GroupV3TakeOutcome.CONFLICT, table.take(gid, pubD, other.encodeWire(), 3))
        assertTrue(table.get(pubD)!!.sameAs(gv3Stepped(k0.stepTo(gid, 1))))
        // A repeat whose index is LOWER than what the admin holds is compared the other way round.
        install(table, 1, adminPub, pubD)
        assertEquals(GroupV3TakeOutcome.ALREADY_HELD, table.take(gid, pubD, k0.encodeWire(), 2))
        val other0 = GroupV3MemberChainValue.fromPs(gid, pubD, ps(11))!!
        assertEquals(GroupV3TakeOutcome.CONFLICT, table.take(gid, pubD, other0.encodeWire(), 2))
    }

    @Test
    fun aFirstReportAtASteppedIndex_isTakenAndUsable() {
        if (!aeadUp()) return
        val (table, own) = group()
        seal(table, 1, adminPub); install(table, 1, adminPub)
        seal(table, 2, adminPub); install(table, 2, adminPub)
        // The first g2key copy was lost; the repeat carries the value stepped to index 3.
        val mine = gv3Stepped(GroupV3MemberChainValue.fromPs(gid, pubB, ps(1))!!.stepTo(gid, 3))
        assertEquals(GroupV3TakeOutcome.TAKEN, table.take(gid, pubB, mine.encodeWire(), 3))
        val v3 = seal(table, 3, adminPub, pubB)
        assertTrue(opened(open(mine, v3, pubB)).contentKey.contentEquals(v3.contentKey))
        assertNotNull(own[0])
    }

    @Test
    fun aReportAheadOfTheNextSeal_isIgnored() {
        val (table, _) = group()
        val mine = gv3Stepped(GroupV3MemberChainValue.fromPs(gid, pubB, ps(1))!!.stepTo(gid, 4))
        assertEquals(GroupV3TakeOutcome.AHEAD, table.take(gid, pubB, mine.encodeWire(), 3))
        assertFalse(table.holds(pubB))
        assertEquals(GroupV3TakeOutcome.MALFORMED, table.take(gid, pubB, "not a value", 3))
        assertEquals(GroupV3TakeOutcome.MALFORMED, table.take(ByteArray(3), pubB, mine.encodeWire(), 9))
        assertEquals(GroupV3TakeOutcome.TAKEN, table.take(gid, pubB, mine.encodeWire(), 4))
    }

    // ------------------------------------------------------ relay roll-back

    @Test
    fun sealVersion_followsTheRelayOnlySoFar_andKeepsTakenChainsWrappable() {
        assertEquals(1, (GroupV3AdminChains.empty().sealVersion(null) as GroupV3SealVersion.Version).version)
        val table = GroupV3AdminChains.emptyAt(5)!!
        fun v(relay: Int?) = (table.sealVersion(relay) as? GroupV3SealVersion.Version)?.version
        assertEquals(6, v(3))            // relay rolled back below this phone: installed + 1
        assertEquals(8, v(7))            // relay ahead (a lost install): relay + 1
        // A value taken while the relay said 7 (next seal 8), then the relay rolled back to 4:
        val b = gv3Stepped(GroupV3MemberChainValue.fromPs(gid, pubB, ps(1))!!.stepTo(gid, 8))
        assertEquals(GroupV3TakeOutcome.TAKEN, table.take(gid, pubB, b.encodeWire(), 8))
        assertEquals(8, v(4))            // not 6: B could not be wrapped at 6
        // A lying relay is not followed past the lead bound.
        val lead = GroupV3AdminChains.MAX_RELAY_LEAD.toInt()
        assertEquals(4, lead)
        assertEquals(5 + 1 + lead, v(5 + lead))
        assertSame(GroupV3SealVersion.RelayTooFarAhead, table.sealVersion(5 + lead + 1))
        assertSame(GroupV3SealVersion.RelayTooFarAhead, table.sealVersion(Int.MAX_VALUE - 1))
        assertSame(GroupV3SealVersion.Exhausted, GroupV3AdminChains.emptyAt(GroupV2Wire.MAX_VERSION)!!.sealVersion(null))
        assertNull(GroupV3AdminChains.emptyAt(-1))
    }

    @Test
    fun repeatedMaximalRelayLeads_cannotPushAMemberPastTheBoundSoon() {
        // A lying relay always reports the most this phone will follow; this phone seals and installs
        // each time. A member whose rosters the relay withholds last installed N = 32 versions ago.
        // Per seal the version rises by at most 1 + lead = 5, so the member falls out of reach only
        // after ceil((65 536 - 32) / 5) = 13 101 seals; at the renewal sweep's 8 key rosters per 48 h
        // that is about 9 years. Simulated here for 2 000 seals, then the arithmetic for the rest.
        val lead = GroupV3AdminChains.MAX_RELAY_LEAD
        val table = GroupV3AdminChains.emptyAt(1_000)!!
        val memberIndex = 1_000L - 32 + 1                // its chain index after its last install
        var seals = 0
        repeat(2_000) {
            val held = table.installedVersion
            val v = (table.sealVersion(held + lead.toInt()) as GroupV3SealVersion.Version).version
            assertEquals(held + 1 + lead.toInt(), v)
            assertNotNull(table.afterInstall(gid, v) { true })
            seals++
        }
        val behind = table.installedVersion + 1L - memberIndex
        assertTrue(behind <= GroupV3Chain.MAX_STEPS, "after $seals seals the member is $behind behind")
        val sealsToLose = (GroupV3Chain.MAX_STEPS - 32 + lead) / (1 + lead)
        assertTrue(sealsToLose > 13_000, "$sealsToLose seals")
    }

    // ------------------------------------- late reports never reopen the past

    /** The table must never make the wrap key of an installed version: checked through every API path. */
    private fun assertNoPastSecret(table: GroupV3AdminChains, pub: ByteArray, upTo: Int) {
        val held = table.get(pub) ?: return
        assertTrue(held.index > table.installedVersion)
        for (v in 1..upTo) {
            assertTrue(held.secretFor(v.toLong()) !is GroupV3SecretResult.Secret, "secret of $v")
            assertNull(GroupV3Chain.wrapKeyAt(gid, held, v.toLong(), kw(pub)))
            val r = table.seal(gid, v, header(v), bodyHash(v), ByteArray(32) { 5 }, members(pub), kwrapOf)
            assertTrue(r is GroupV3AdminSealResult.ShutOut, "seal of $v")
        }
    }

    @Test
    fun aLateLowReport_afterTheKeyWasDropped_isSteppedAboveTheInstalledVersion() {
        // M holds t(3) and reports (3, t(3)); the relay holds the message back. The admin installs
        // v3 with M (chain to 4) and v4 without M (chain erased). Then the report arrives.
        val (table, own) = group(pubC)
        val m3 = gv3Stepped(own[2]!!.stepTo(gid, 3))
        val late = m3.encodeWire()
        install(table, 3, adminPub, pubC)
        install(table, 4, adminPub)
        assertFalse(table.holds(pubC))
        assertEquals(GroupV3TakeOutcome.TAKEN, table.take(gid, pubC, late, 5))
        assertEquals(5L, table.get(pubC)!!.index)
        assertTrue(table.get(pubC)!!.sameAs(gv3Stepped(m3.stepTo(gid, 5))))
        assertNoPastSecret(table, pubC, 4)
    }

    @Test
    fun aLateLowReport_afterForget_isSteppedAboveTheInstalledVersion() {
        val (table, own) = group(pubC)
        install(table, 2, adminPub, pubC)
        assertTrue(table.forget(pubC))                   // a withdrawn or lapsed invite
        assertEquals(GroupV3TakeOutcome.TAKEN, table.take(gid, pubC, own[2]!!.encodeWire(), 3))
        assertEquals(3L, table.get(pubC)!!.index)
        assertNoPastSecret(table, pubC, 2)
        // Too far below to be stepped above the installed version: not kept at all.
        val far = GroupV3AdminChains.emptyAt((GroupV3Chain.MAX_STEPS + 5).toInt())!!
        assertEquals(GroupV3TakeOutcome.TOO_FAR_BEHIND, far.take(gid, pubC, own[2]!!.encodeWire(), GroupV3Chain.MAX_STEPS + 6))
        assertFalse(far.holds(pubC))
    }

    @Test
    fun aLateLowReport_afterAKeyRenewal_neverReopensTheOldOrNewKeysPast() {
        // B renews: its next key D was taken at 0, the key roster v3 lists D instead of B, and the
        // install erases B's chain. Late copies then arrive of B's old g2join value and of D's g2key.
        val (table, own) = group(pubB)
        val d0 = GroupV3MemberChainValue.fromPs(gid, pubD, ps(4))!!
        assertEquals(GroupV3TakeOutcome.TAKEN, table.take(gid, pubD, d0.encodeWire(), 1))
        install(table, 2, adminPub, pubB, pubD)
        install(table, 3, adminPub, pubD)
        assertFalse(table.holds(pubB))
        assertEquals(GroupV3TakeOutcome.TAKEN, table.take(gid, pubB, own[1]!!.encodeWire(), 4))
        assertEquals(4L, table.get(pubB)!!.index)
        assertNoPastSecret(table, pubB, 3)
        assertEquals(GroupV3TakeOutcome.ALREADY_HELD, table.take(gid, pubD, d0.encodeWire(), 4))
        assertEquals(4L, table.get(pubD)!!.index)
        assertNoPastSecret(table, pubD, 3)
    }

    @Test
    fun everyWayIn_keepsTheInvariant() {
        val (table, _) = group(pubB)
        install(table, 3, adminPub, pubB)
        // decode refuses a stored table whose index is at or below its installed version.
        val enc = table.encode()
        val low = enc.copyOf().also { it[10 + 32] = 0; it[10 + 33] = 0; it[10 + 34] = 0; it[10 + 35] = 3 }
        assertNull(GroupV3AdminChains.decode(low))
        assertEquals(3, GroupV3AdminChains.decode(enc)!!.installedVersion)
        // A hand-off value at or below the successor's installed version is stepped above it.
        val hv = table.handoffValues(gid, ByteArray(16), 4, listOf(adminPub, pubB))!!
        val succ = GroupV3AdminChains.fromHandoff(gid, hv, 6)!!
        assertEquals(6, succ.installedVersion)
        assertEquals(7L, succ.get(pubB)!!.index)
        assertTrue(succ.get(pubB)!!.sameAs(gv3Stepped(table.get(pubB)!!.stepTo(gid, 7))))
        assertNull(GroupV3AdminChains.fromHandoff(gid, hv, (GroupV3Chain.MAX_STEPS + 10).toInt()))
        // An own key started after installs, and an install below the installed version.
        assertTrue(table.startOwn(gid, pubD, ps(6)))
        assertEquals(4L, table.get(pubD)!!.index)
        assertNull(table.afterInstall(gid, 2) { true })
        assertEquals(3, table.installedVersion)
    }

    @Test
    fun twoRostersUnderOneVersion_bothOpen_andTheMemberCommitsOneValue() {
        if (!aeadUp()) return
        // A refused PUT re-sealed at the same version, or a relay roll-back with the admin's own
        // install lost: the same s(v) wraps two different content keys. Nothing is shared but the key.
        val (table, own) = group(pubB, pubC)
        val a = seal(table, 1, adminPub, pubB, pubC)
        val b = seal(table, 1, adminPub, pubB)
        assertFalse(a.wraps.first { it.slot == 1 }.wrap.contentEquals(b.wraps.first { it.slot == 1 }.wrap))
        val oa = opened(open(own[1]!!, a, pubB))
        val ob = opened(open(own[1]!!, b, pubB))
        assertTrue(oa.contentKey.contentEquals(a.contentKey))
        assertTrue(ob.contentKey.contentEquals(b.contentKey))
        assertTrue(oa.commit.sameAs(ob.commit))
        // The member left out of the second has no wrap in it.
        assertSame(GroupV3MemberOpenResult.WrapOpenFailed, open(own[2]!!, b, pubC))
    }

    // --------------------------------------------------- refusals and shut-out

    @Test
    fun memberRefusals_leaveTheHeldValueUnchanged() {
        if (!aeadUp()) return
        val (table, own) = group(pubB)
        val held = own[1]!!
        val before = held.copy()
        val v1 = seal(table, 1, adminPub, pubB)
        // Wrong Kwrap, wrong slot, another version's header, a flipped wrap byte.
        assertSame(GroupV3MemberOpenResult.WrapOpenFailed,
            GroupV3MemberSide.open(gid, held, 1, kw(pubC), header(1), 1, bodyHash(1), v1.wraps[1].wrap))
        assertSame(GroupV3MemberOpenResult.WrapOpenFailed,
            GroupV3MemberSide.open(gid, held, 1, kw(pubB), header(1), 0, bodyHash(1), v1.wraps[1].wrap))
        assertSame(GroupV3MemberOpenResult.WrapOpenFailed,
            GroupV3MemberSide.open(gid, held, 1, kw(pubB), header(2), 1, bodyHash(1), v1.wraps[1].wrap))
        val flipped = v1.wraps[1].wrap.copyOf().also { it[20] = (it[20].toInt() xor 1).toByte() }
        assertSame(GroupV3MemberOpenResult.WrapOpenFailed,
            GroupV3MemberSide.open(gid, held, 1, kw(pubB), header(1), 1, bodyHash(1), flipped))
        // A fake roster far ahead (the relay chooses the clear version): refused before any open.
        assertSame(GroupV3MemberOpenResult.TooFar,
            GroupV3MemberSide.open(gid, held, (GroupV3Chain.MAX_STEPS + 1).toInt(), kw(pubB), header(9), 1, bodyHash(9), v1.wraps[1].wrap))
        assertSame(GroupV3MemberOpenResult.BadInput,
            GroupV3MemberSide.open(gid, held, 0, kw(pubB), header(1), 1, bodyHash(1), v1.wraps[1].wrap))
        assertSame(GroupV3MemberOpenResult.BadInput,
            GroupV3MemberSide.open(gid, held, 1, ByteArray(31), header(1), 1, bodyHash(1), v1.wraps[1].wrap))
        assertSame(GroupV3MemberOpenResult.WrapOpenFailed,
            GroupV3MemberSide.open(gid, held, 1, kw(pubB), header(1), 1, bodyHash(1), ByteArray(59)))
        assertTrue(held.sameAs(before))
    }

    @Test
    fun membersWithoutAUsableChain_areReported_andNothingIsWrapped() {
        if (!aeadUp()) return
        val (table, _) = group(pubB)
        val ck = ByteArray(32) { 3 }
        val none = table.seal(gid, 1, header(1), bodyHash(1), ck, members(adminPub, pubB, pubC), kwrapOf)
        val list = (none as? GroupV3AdminSealResult.ShutOut)?.members ?: fail("expected shut-out")
        assertEquals(listOf(2), list.map { it.slot })
        assertEquals(GroupV3ShutOutReason.NO_CHAIN, list[0].reason)
        assertEquals(1, table.shutOutFor(1, members(adminPub, pubB, pubC)).size)
        val noKey = table.seal(gid, 1, header(1), bodyHash(1), ck, members(adminPub, pubB)) { p -> if (p.contentEquals(pubB)) null else kw(p) }
        assertEquals(GroupV3ShutOutReason.NO_PAIR_KEY, (noKey as GroupV3AdminSealResult.ShutOut).members.single().reason)
        val far = table.seal(gid, (GroupV3Chain.MAX_STEPS + 2).toInt(), header(9), bodyHash(9), ck, members(adminPub, pubB), kwrapOf)
        assertTrue((far as GroupV3AdminSealResult.ShutOut).members.all { it.reason == GroupV3ShutOutReason.CHAIN_TOO_FAR })
        assertSame(GroupV3AdminSealResult.BadInput, table.seal(gid, 1, header(1), bodyHash(1), ByteArray(31), members(adminPub), kwrapOf))
        assertSame(GroupV3AdminSealResult.BadInput, table.seal(gid, 1, header(1), bodyHash(1), ck, emptyList(), kwrapOf))
        assertSame(GroupV3AdminSealResult.BadInput,
            table.seal(gid, 1, header(1), bodyHash(1), ck, listOf(GroupV2Member(1, pubB), GroupV2Member(0, adminPub)), kwrapOf))
        // None of the refusals moved a chain.
        assertEquals(1L, table.get(pubB)!!.index)
    }

    @Test
    fun install_erasesWhatIsNotKept_andChainsThatCannotCatchUp() {
        val (table, _) = group(pubB, pubC)
        val stale = GroupV3MemberChainValue.of(pubD, 0, ByteArray(32) { 4 })!!
        assertEquals(GroupV3TakeOutcome.TAKEN, table.take(gid, pubD, stale.encodeWire(), 1))
        assertNull(table.afterInstall(ByteArray(2), 1) { true })
        assertEquals(4, table.size)
        // A second table whose chains sit just below a high version, plus D's chain left at index 0.
        val v =(GroupV3Chain.MAX_STEPS + 5).toInt()
        val t2 = GroupV3AdminChains.empty()
        for (p in listOf(adminPub, pubB)) {
            val c = gv3Stepped(table.get(p)!!.stepTo(gid, v.toLong() - 10))
            assertEquals(GroupV3TakeOutcome.TAKEN, t2.take(gid, p, c.encodeWire(), v.toLong()))
        }
        assertEquals(GroupV3TakeOutcome.TAKEN, t2.take(gid, pubD, stale.encodeWire(), v.toLong()))
        assertEquals(GroupV3TakeOutcome.TAKEN, t2.take(gid, pubC, table.get(pubC)!!.encodeWire(), v.toLong()))
        val out = t2.afterInstall(gid, v) { !it.contentEquals(pubC) }!!
        assertEquals(listOf(pubC.gv2ToHex()), out.erased.map { it.gv2ToHex() })
        assertEquals(listOf(pubD.gv2ToHex()), out.tooFar.map { it.gv2ToHex() })
        assertEquals(2, t2.size)
        assertEquals(v + 1L, t2.get(adminPub)!!.index)
        assertTrue(t2.forget(pubB))
        assertFalse(t2.forget(pubB))
    }

    // ----------------------------------------------------------- stored table

    @Test
    fun storedTable_roundTripsAndIsStrict() {
        val (table, _) = group(pubB, pubC)
        install(table, 3, adminPub, pubB, pubC)
        val enc = table.encode()
        val back = GroupV3AdminChains.decode(enc)!!
        for (p in listOf(adminPub, pubB, pubC)) assertTrue(back.get(p)!!.sameAs(table.get(p)!!))
        assertTrue(back.encode().contentEquals(enc))
        assertNull(GroupV3AdminChains.decode(enc.copyOf(enc.size - 1)))
        assertNull(GroupV3AdminChains.decode(enc + byteArrayOf(0)))
        assertNull(GroupV3AdminChains.decode(enc.copyOf().also { it[0] = 'X'.code.toByte() }))
        assertNull(GroupV3AdminChains.decode(enc.copyOf().also { it[4] = 2 }))
        assertNull(GroupV3AdminChains.decode(enc.copyOf().also { it[9] = 4 }))
        assertNull(GroupV3AdminChains.decode(enc.copyOf().also { it[5] = 0x80.toByte() }))   // installed above the version range
        // Two entries swapped (keys not ascending), and one entry twice.
        val h = 10
        val e1 = enc.copyOfRange(h, h + 68); val e2 = enc.copyOfRange(h + 68, h + 136)
        val swapped = enc.copyOfRange(0, h) + e2 + e1 + enc.copyOfRange(h + 136, enc.size)
        assertNull(GroupV3AdminChains.decode(swapped))
        val dup = enc.copyOfRange(0, h) + e1 + e1 + enc.copyOfRange(h + 136, enc.size)
        assertNull(GroupV3AdminChains.decode(dup))
        assertEquals(0, GroupV3AdminChains.decode(GroupV3AdminChains.empty().encode())!!.size)
        val rnd = Random(77)
        repeat(1_000) {
            val m = enc.copyOf().also { it[rnd.nextInt(it.size)] = rnd.nextInt(256).toByte() }
            GroupV3AdminChains.decode(m)
            GroupV3AdminChains.decode(enc.copyOf(rnd.nextInt(enc.size + 1)))
        }
    }

    // ------------------------------------------------------------------- wipes

    @Test
    fun wipes() {
        if (!aeadUp()) return
        val (table, own) = group(pubB)
        val v1 = seal(table, 1, adminPub, pubB)
        val o = opened(open(own[1]!!, v1, pubB))
        o.wipe()
        assertTrue(o.contentKey.all { it == 0.toByte() })
        assertTrue(o.commit.valueCopy().all { it == 0.toByte() })
        val s = table.seal(gid, 1, header(1), bodyHash(1), v1.contentKey, members(adminPub, pubB), kwrapOf) as GroupV3AdminSealResult.Sealed
        s.wipe()
        assertTrue(s.nextValues.all { v -> v.valueCopy().all { it == 0.toByte() } })
        val copy = table.copy()
        table.wipe()
        assertEquals(0, table.size)
        assertNull(table.get(pubB))
        assertEquals(2, copy.size)
        assertFalse(copy.toString().contains(copy.get(pubB)!!.valueCopy().gv2ToHex().take(8)))
    }
}
