package com.vg.run

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Upgrade in place and the first unlock of 3.0 (build spec 3.4, 5.1, 11, 13.4, 13.5, 14):
 * two phones paired on the OLD path (the one-time key exchange without ML-KEM, the 2.0
 * form, support/V3MessagingFixture), the real [V3FirstUnlock] and real [MessageManager]s
 * over a fake leasing relay.
 */
class Rat2UpgradeTest {
    private fun up() = aeadUp() && x25519Up() && mlKemUp()
    private val cid = V3Messaging.CID
    private var clockMs = 1_000_000L

    private enum class Fault { NONE, LOST, DUPLICATED }

    /** Records every inbox post (inbox, body, headers); can lose or duplicate a post. */
    private class Relay(val inner: LeasingRelay = LeasingRelay()) : RelayHttp by inner {
        class Post(val inbox: String, val body: ByteArray, val headers: Map<String, String>)
        val posts = mutableListOf<Post>()
        var fault: (Post) -> Fault = { Fault.NONE }

        override fun post(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int): HttpResult {
            if (!url.contains("/inbox/") || url.endsWith("/ack")) return inner.post(url, body, contentType, headers, timeoutSeconds)
            val p = Post(url.substringAfter("/inbox/").substringBefore("/").substringBefore("?"), body.copyOf(), headers)
            posts.add(p)
            return when (fault(p)) {
                Fault.NONE -> inner.post(url, body, contentType, headers, timeoutSeconds)
                Fault.LOST -> HttpResult(200, "{}", true)
                Fault.DUPLICATED -> { inner.deliver(p.inbox, body); inner.deliver(p.inbox, body); HttpResult(200, "{}", true) }
            }
        }
        override fun post(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int, suppressLog: Boolean): HttpResult =
            post(url, body, contentType, headers, timeoutSeconds)
        override fun post(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int, suppressLog: Boolean, cancelOnNewCircuit: Boolean): HttpResult =
            post(url, body, contentType, headers, timeoutSeconds)

        fun rat2To(inbox: String) = posts.filter { it.inbox == inbox && MessageManager.isRat2Wire(it.body) }

        val deletes = mutableListOf<String>()
        override fun delete(url: String, headers: Map<String, String>, timeoutSeconds: Int): HttpResult {
            deletes.add(url.substringAfter("/inbox/").substringBefore("/").substringBefore("?"))
            return HttpResult(200, "{}", true)
        }
    }

    /**
     * The iOS store's failure mode: a failed read answers null (one value) or a short list
     * (the counted list reads then answer null, as IosVaultDatabase's count check does).
     */
    private class IosReads(val base: V3TestVault) : VaultDatabase by base {
        var nullFor: (String) -> Boolean = { false }
        var shortLists = false
        override fun getMeta(key: String): String? = if (nullFor(key)) null else base.getMeta(key)
        override fun getAllContacts(): List<ContactRecord> = base.getAllContacts().let { if (shortLists) it.drop(1) else it }
        override fun getAllContactsOrNull(): List<ContactRecord>? = if (shortLists) null else base.getAllContacts()
        override fun getAllGroups(): List<GroupRecord> = base.getAllGroups().let { if (shortLists) it.drop(1) else it }
        override fun getAllGroupsOrNull(): List<GroupRecord>? = if (shortLists) null else base.getAllGroups()
    }

    /** A vault whose transactions roll back, and which crashes at write number [crashAt]. */
    private class CrashVault(val base: V3TestVault) : VaultDatabase by base {
        var writes = 0
        var crashAt = -1
        /** With [closeAtCrash]: the write at [crashAt] closes the database (a lock): from then on reads answer like iOS on a closed handle and writes throw. */
        var closeAtCrash = false
        var closed = false
        private fun write() {
            if (closed) throw IllegalStateException("closed")
            writes++
            if (writes == crashAt) { if (closeAtCrash) closed = true; throw IllegalStateException("crash") }
        }
        override fun getMeta(key: String): String? = if (closed) null else base.getMeta(key)
        override fun metaKeysOrNull(): List<String>? = if (closed) null else base.metaKeysOrNull()
        override fun metaKeys(): List<String> = if (closed) emptyList() else base.metaKeys()
        override fun getContact(contactId: String): ContactRecord? = if (closed) null else base.getContact(contactId)
        override fun getAllContacts(): List<ContactRecord> = if (closed) emptyList() else base.getAllContacts()
        override fun getAllContactsOrNull(): List<ContactRecord>? = if (closed) null else base.getAllContacts()
        override fun getAllGroups(): List<GroupRecord> = if (closed) emptyList() else base.getAllGroups()
        override fun getAllGroupsOrNull(): List<GroupRecord>? = if (closed) null else base.getAllGroups()
        override fun putMeta(key: String, value: String) { write(); base.putMeta(key, value) }
        override fun deleteMeta(key: String) { write(); base.deleteMeta(key) }
        override fun insertContact(contact: ContactRecord): Long { write(); return base.insertContact(contact) }
        override fun deleteContact(contactId: String) { write(); base.deleteContact(contactId) }
        override fun deleteGroup(groupId: String) { write(); base.deleteGroup(groupId) }
        override fun insertGroup(group: GroupRecord): Long { write(); return base.insertGroup(group) }
        override fun insertGroupMember(member: GroupMemberRecord): Long { write(); return base.insertGroupMember(member) }
        override fun insertInboxId(record: InboxIdRecord): Long { write(); return base.insertInboxId(record) }
        override fun withTransaction(block: () -> Unit) {
            val i = base.inner
            val meta = HashMap(i.meta); val contacts = HashMap(i.contacts); val inboxes = ArrayList(i.inboxes)
            val groups = HashMap(i.groups); val members = ArrayList(i.groupMembers)
            try { block() } catch (t: Throwable) {
                i.meta.clear(); i.meta.putAll(meta); i.contacts.clear(); i.contacts.putAll(contacts)
                i.inboxes.clear(); i.inboxes.addAll(inboxes); i.groups.clear(); i.groups.putAll(groups)
                i.groupMembers.clear(); i.groupMembers.addAll(members)
                throw t
            }
        }
    }

    private inner class Side(val vault: V3TestVault, val relay: RelayHttp, val db: VaultDatabase = vault) {
        var mm = session()
        val got = mutableListOf<String>()
        fun session(): MessageManager = MessageManager(db, "http://relay.test", relay).syncAcks().also {
            it.rat2NowMs = { clockMs }
            it.controlConvergenceClockMs = { clockMs }
        }
        /** The background control sweep with only the contact list open (peek first, no text drain). */
        val gm by lazy { GroupManager(db) { mm } }
        fun sweep() { gm.pollAllControls() }
        fun fast(): Boolean = mm.isControlConverging()
        /** A new unlock: a new session's manager (RAM state of the last one is gone). */
        fun newSession() { mm = session() }
        fun drain() {
            mm.pollControlMessages(cid)
            got += mm.pollMessages(cid).map { it.text }
        }
        fun stateBlob(): ByteArray = decodeBase64(vault.inner.meta.getValue(VaultRatchetStore.stateKey(cid, MessageManager.RATCHET_TEXT_CHANNEL)))
        fun status(): Rat2Status? = DoubleRatchet.deserialize(stateBlob()).rat2Status()
        fun hello(): ByteArray? = RatchetManager(VaultRatchetStore(vault)).storedUnmarkedHello(cid, MessageManager.RATCHET_TEXT_CHANNEL)
        fun secret(): ByteArray = vault.inner.contacts.getValue(cid).sharedSecret
        fun v3(): String? = mm.contactV3State(cid)?.debugString()
        /** What a 2.0 app on this (not upgraded) side posts for a text: a RAT1 wire onto [inbox]. */
        fun oldAppWrites(text: String, inbox: String) {
            val key = VaultRatchetStore.stateKey(cid, MessageManager.RATCHET_TEXT_CHANNEL)
            val sim = Rat1Sim(DoubleRatchet.deserialize(stateBlob()))
            val wire = sim.encrypt(text.encodeToByteArray()).encodeWire()
            vault.inner.meta[key] = encodeBase64(sim.state.serialize())
            (relay as Relay).inner.deliver(inbox, wire)
        }
    }

    private class OldPair(val relay: Relay, val a: Side, val b: Side, val ss: ByteArray)

    /** Paired on the 2.0 path, and a text each way on the 2.0 ratchet (test-side 2.0 engine). */
    private fun oldPair(relay: Relay = Relay(), wrapA: (V3TestVault) -> VaultDatabase = { it }): OldPair {
        val p = V3Messaging.pair(twoPointOh = true)
        val a = Side(p.a.vault, relay, wrapA(p.a.vault)); val b = Side(p.b.vault, relay)
        val key = VaultRatchetStore.stateKey(cid, MessageManager.RATCHET_TEXT_CHANNEL)
        fun sim(s: Side) = Rat1Sim(DoubleRatchet.deserialize(decodeBase64(s.vault.inner.meta.getValue(key))))
        val sa = sim(a); val sb = sim(b)
        val (alice, bob) = if (p.a.isBobAtBirth()) sb to sa else sa to sb
        bob.receive(alice.encrypt("old 1".encodeToByteArray()))
        alice.receive(bob.encrypt("old 2".encodeToByteArray()))
        a.vault.inner.meta[key] = encodeBase64(sa.state.serialize())
        b.vault.inner.meta[key] = encodeBase64(sb.state.serialize())
        assertFalse(a.stateBlob()[0] == DoubleRatchet.SER_VERSION_RAT2, "the old form")
        return OldPair(relay, a, b, a.secret().copyOf())
    }

    private fun rounds(a: Side, b: Side, relay: Relay, n: Int = 6) {
        repeat(n) {
            a.drain(); b.drain()
            relay.inner.expireLeases()
            clockMs += MessageManager.RAT2_READINESS_KEY_MIN_INTERVAL_MS
        }
    }

    private fun assertUpgradedAndReady(s: Side, ss: ByteArray) {
        val st = assertNotNull(s.status())
        assertEquals(Rat2Birth.UPGRADE, st.birth)
        assertFalse(st.unmarked, "marked")
        assertTrue(st.sendChainContentReady, "content-ready")
        assertFalse(st.hasStoredHello, "the kept hello is dropped once marked")
        assertEquals("birth=upgrade;ready=1;marked=1;waiting=0", s.v3())
        assertTrue(s.mm.contactV3State(cid)!!.needsInPersonPairing)
        assertContentEquals(V3FirstUnlock.rowSecret3(ss), s.secret(), "the row secret is the 3.0 one, derived once")
        assertEquals("1", s.vault.inner.meta[V3FirstUnlock.rowMarkKey(cid)])
        assertNull(s.vault.inner.meta[MessageManager.drLostKey(cid)], "never dr-lost")
    }

    private fun assertTextBothWays(a: Side, b: Side, relay: Relay) {
        assertTrue(a.mm.sendMessage(cid, "new a"), "a sends"); b.drain()
        assertTrue(b.mm.sendMessage(cid, "new b"), "b sends"); a.drain()
        relay.inner.expireLeases()
        assertTrue("new a" in b.got && "new b" in a.got)
    }

    // --- both sides upgrade ------------------------------------------------------------------

    @Test
    fun bothSidesUpgrade_andByThemselvesEndMarkedAndReadyBothWays() {
        if (!up()) return
        val p = oldPair()
        for (s in listOf(p.a, p.b)) {
            val out = V3FirstUnlock.run(s.vault)
            assertTrue(out.proven); assertEquals(0, out.removedGroups)
            assertEquals(V3FirstUnlock.MARKER_DONE, s.vault.inner.meta[V3FirstUnlock.MARKER_KEY])
            val st = assertNotNull(s.status())
            assertTrue(st.unmarked); assertTrue(st.hasStoredHello)
            assertEquals("birth=upgrade;ready=0;marked=0;waiting=1", s.v3())
            assertContentEquals(V3FirstUnlock.rowSecret3(p.ss), s.secret())
            assertEquals("1", s.vault.inner.meta[MessageManager.drAnnounceConfirmedKey(cid)])
            s.newSession()
        }
        val before = p.relay.posts.size
        rounds(p.a, p.b, p.relay)
        val after = p.relay.posts.drop(before)
        assertTrue(after.all { MessageManager.isRat2Wire(it.body) }, "nothing static, nothing RAT1")
        assertTrue(after.all { it.headers["X-No-Push"] == "1" }, "no banner for the handshake")
        assertTrue(after.size <= 6, "a hello and at most a few key messages: ${after.size}")
        for (s in listOf(p.a, p.b)) assertUpgradedAndReady(s, p.ss)
        assertTextBothWays(p.a, p.b, p.relay)
        // An idle upgraded pair sends nothing more.
        val idle = p.relay.posts.size
        rounds(p.a, p.b, p.relay, 3)
        assertEquals(idle, p.relay.posts.size)
    }

    // --- only one side upgraded ------------------------------------------------------------

    @Test
    fun onlyOneSideUpgraded_waits_refusesSends_writesNothing_andCompletesWhenThePeerUpdates() {
        if (!up()) return
        val p = oldPair()
        assertTrue(V3FirstUnlock.run(p.a.vault).proven)
        p.a.newSession()
        assertEquals("birth=upgrade;ready=0;marked=0;waiting=1", p.a.v3())
        // Sends to a waiting contact are refused before anything is sealed or written.
        val snapshot = HashMap(p.a.vault.inner.meta)
        val posted = p.relay.posts.size
        assertFalse(p.a.mm.sendMessage(cid, "nope"))
        assertFalse(p.a.mm.sendScreenshotNotice(cid))
        assertFalse(p.a.mm.sendDirectControl(cid, MessageManager.CONTROL_KIND_PLEVEL, "{}"))
        assertEquals(posted, p.relay.posts.size, "nothing leaves")
        assertEquals(snapshot, HashMap(p.a.vault.inner.meta), "nothing is written")
        // The hello goes once per session, with no banner.
        p.a.drain(); p.a.drain()
        val hellos = p.relay.rat2To(V3Messaging.CTL_B)
        assertEquals(1, hellos.size)
        assertEquals("1", hellos.single().headers["X-No-Push"])
        // The peer still on the old form writes: dropped and acknowledged on the upgraded side.
        p.b.oldAppWrites("from the old app", V3Messaging.IN_A)
        p.a.drain()
        assertTrue(p.a.got.isEmpty(), "an old-form text is not taken")
        assertEquals(0, p.relay.inner.total(V3Messaging.IN_A), "acknowledged, gone from the relay")
        p.b.drain()
        assertEquals(0, p.relay.inner.total(V3Messaging.CTL_B), "the old side drops the hello")
        assertNotNull(p.a.status()).let { assertTrue(it.unmarked) }
        // The peer updates: both complete on their own.
        assertTrue(V3FirstUnlock.run(p.b.vault).proven)
        p.b.newSession(); p.a.newSession()
        rounds(p.a, p.b, p.relay)
        for (s in listOf(p.a, p.b)) assertUpgradedAndReady(s, p.ss)
        assertTextBothWays(p.a, p.b, p.relay)
    }

    // --- hello lost, duplicated, re-posted ----------------------------------------------------

    @Test
    fun lostHellos_areRePostedSameBytes_inTheNextSession_andADuplicateIsHarmless() {
        if (!up()) return
        val p = oldPair()
        for (s in listOf(p.a, p.b)) { assertTrue(V3FirstUnlock.run(s.vault).proven); s.newSession() }
        val keptA = p.a.hello()!!.copyOf(); val keptB = p.b.hello()!!.copyOf()
        // Session 1: every hello is lost.
        p.relay.fault = { if (MessageManager.isRat2Wire(it.body)) Fault.LOST else Fault.NONE }
        rounds(p.a, p.b, p.relay, 3)
        assertTrue(p.a.status()!!.unmarked && p.b.status()!!.unmarked, "nothing arrived, nothing marked")
        assertEquals(1, p.relay.rat2To(V3Messaging.CTL_B).size, "once per session")
        // Session 2: the same bytes again; this time duplicated.
        p.relay.fault = { if (MessageManager.isRat2Wire(it.body) && it.inbox == V3Messaging.CTL_B) Fault.DUPLICATED else Fault.NONE }
        p.a.newSession(); p.b.newSession()
        rounds(p.a, p.b, p.relay)
        val toB = p.relay.rat2To(V3Messaging.CTL_B)
        assertContentEquals(keptA, toB[0].body); assertContentEquals(keptA, toB[1].body, "the same bytes")
        assertContentEquals(keptB, p.relay.rat2To(V3Messaging.CTL_A).first().body)
        for (s in listOf(p.a, p.b)) assertUpgradedAndReady(s, p.ss)
        assertTextBothWays(p.a, p.b, p.relay)
    }

    // --- the large gap ---------------------------------------------------------------------

    /** The old side kept writing ([sent] old-form texts, all dropped) before it updated. */
    private fun gapPair(sent: Int): OldPair {
        val p = oldPair()
        assertTrue(V3FirstUnlock.run(p.a.vault).proven); p.a.newSession()
        val key = VaultRatchetStore.stateKey(cid, MessageManager.RATCHET_TEXT_CHANNEL)
        val r = Rat1Sim(DoubleRatchet.deserialize(decodeBase64(p.b.vault.inner.meta.getValue(key))))
        repeat(sent) { r.encrypt(byteArrayOf(1)) }
        p.b.vault.inner.meta[key] = encodeBase64(r.state.serialize())
        assertTrue(V3FirstUnlock.run(p.b.vault).proven); p.b.newSession()
        return p
    }

    @Test
    fun aLargeGapOnAnUnmarkedState_withinTheBudget_opensOnce_andTheUpgradeCompletes() {
        if (!up()) return
        val p = gapPair(DoubleRatchet.MAX_SKIP + 300)
        rounds(p.a, p.b, p.relay)
        for (s in listOf(p.a, p.b)) assertUpgradedAndReady(s, p.ss)
        assertTextBothWays(p.a, p.b, p.relay)
    }

    @Test
    fun aLargeGapBeyondTheBudget_staysWaiting_neverDrLost() {
        if (!up()) return
        val p = gapPair(DoubleRatchet.LARGE_GAP_BUDGET + 10)
        rounds(p.a, p.b, p.relay, 3)
        assertTrue(p.a.status()!!.unmarked, "not marked from a refused hello")
        assertEquals("birth=upgrade;ready=0;marked=0;waiting=1", p.a.v3())
        assertNull(p.a.vault.inner.meta[MessageManager.drLostKey(cid)], "never dr-lost from a large gap")
        assertFalse(p.a.mm.sendMessage(cid, "still waiting"))
    }

    // --- old groups, older contacts, lost contacts ------------------------------------------

    /** A stored group record that says format [format] and does not decode beyond that byte. */
    private fun groupRecordOfFormat(format: Int): String =
        encodeBase64("RG2G".encodeToByteArray() + byteArrayOf(format.toByte()) + ByteArray(40) { 7 })

    private val oldGroup = "L".repeat(32)
    private val oldRelayGroup = "M".repeat(32)
    private val olderId = "older-contact-0001"

    /** A fan-out group and a relay group below format 8 (here: a record that does not decode), with their keys. */
    private fun addOldGroups(v: VaultDatabase) {
        val admin = "a".repeat(16); val me = "b".repeat(16)
        v.insertGroup(GroupRecord(oldGroup, "Old", 1, admin, me, 1L))
        v.insertGroupMember(GroupMemberRecord(oldGroup, admin, cid, 1L))
        v.insertGroupMember(GroupMemberRecord(oldGroup, me, null, 1L))
        v.putMeta(GroupAdminTombstone.PREFIX + oldGroup, cid)
        v.putMeta(GroupMetaKeys.ROSTER_RL_PREFIX + oldGroup + ":" + cid, "1")
        v.putMeta(GroupV2MoveRotation.PEND_PREFIX + oldGroup, "x")
        v.putMeta(GroupV2MetaKeys.stateKey(oldRelayGroup), groupRecordOfFormat(7))
        v.insertGroup(GroupRecord(oldRelayGroup, "Old relay", 1, admin, me, 1L))
        v.putMeta(V3OldData.PARKED_INVITE_PREFIX + oldRelayGroup + ":" + cid, "x")
        v.putMeta("grp_declined", "x")
        v.putMeta(GroupV2MetaKeys.leaveKey(oldRelayGroup), "kept until the relay answered")
    }

    private fun addOlderContact(v: VaultDatabase) {
        v.insertContact(ContactRecord(olderId, generateSecureRandom(32), 0, "Older", 0L))
        v.insertInboxId(InboxIdRecord("O".repeat(32), olderId, 1L, Long.MAX_VALUE, "outbound", V3Messaging.WRITE_CAP))
    }

    private fun assertOldGroupsGone(v: V3TestVault) {
        val i = v.inner
        for (gid in listOf(oldGroup, oldRelayGroup)) {
            assertNull(i.groups[gid]); assertTrue(i.groupMembers.none { it.groupId == gid })
            assertEquals(
                listOf(GroupV2MetaKeys.leaveKey(oldRelayGroup)).filter { gid in it },
                i.meta.keys.filter { gid in it },
                "nothing names a removed group but the leave obligation",
            )
        }
        assertNull(i.meta["grp_declined"])
        assertNull(i.meta[V3FirstUnlock.REMOVING_KEY])
    }

    @Test
    fun theFirstUnlock_removesBothOldGroupKinds_reportsTheCount_andSchedulesOlderContactsForRemoval() {
        if (!up()) return
        val p = oldPair()
        addOldGroups(p.a.vault); addOlderContact(p.a.vault)
        val now = 5_000_000L
        val out = V3FirstUnlock.run(p.a.vault, now)
        assertTrue(out.proven)
        assertEquals(2, out.removedGroups)
        assertOldGroupsGone(p.a.vault)
        assertEquals("1", p.a.vault.inner.meta[LEGACY_VACUUM_PENDING_META_KEY], "a vacuum at the next open")
        // Older contacts: refused at once, removed by the session's sweep.
        assertNotNull(p.a.vault.inner.contacts[olderId], "removed by the session, not by the first unlock")
        p.a.newSession()
        assertFalse(p.a.mm.sendMessage(olderId, "x"))
        assertEquals(1, V3FirstUnlock.removeOlderContacts(p.a.vault, null, null))
        assertNull(p.a.vault.inner.contacts[olderId])
        // Run again (a later unlock): nothing more, the count stays until answered.
        assertEquals(2, V3FirstUnlock.run(p.a.vault).removedGroups)
        V3FirstUnlock.acknowledgeRemovedGroups(p.a.vault)
        assertEquals(0, V3FirstUnlock.run(p.a.vault).removedGroups)
    }

    @Test
    fun aCrashBetweenAnyTwoWrites_resumesAtTheNextUnlock_withoutADoubleUpgrade_orAHalfRemovedGroup() {
        if (!up()) return
        // How many writes a whole run takes.
        val total = run {
            val p = oldPair(wrapA = { CrashVault(it) })
            addOldGroups(p.a.db); addOlderContact(p.a.db)
            val cv = p.a.db as CrashVault
            cv.writes = 0
            assertTrue(V3FirstUnlock.run(cv).proven)
            cv.writes
        }
        assertTrue(total >= 8, "the run writes: $total")
        for (n in 1..total) {
            val p = oldPair(wrapA = { CrashVault(it) })
            addOldGroups(p.a.db); addOlderContact(p.a.db)
            val cv = p.a.db as CrashVault
            cv.writes = 0; cv.crashAt = n
            V3FirstUnlock.run(cv)
            cv.crashAt = -1
            // A crash in a best-effort write (the vacuum marker) leaves a proven run; any
            // other one leaves it for the next unlock. Either way the next run converges.
            val resumed = V3FirstUnlock.run(cv)
            assertTrue(resumed.proven, "crash at $n: the next unlock proves it")
            assertEquals(2, resumed.removedGroups, "crash at $n: counted once")
            assertOldGroupsGone(p.a.vault)
            val st = assertNotNull(p.a.status(), "crash at $n: upgraded")
            assertEquals(Rat2Birth.UPGRADE, st.birth); assertTrue(st.hasStoredHello)
            assertContentEquals(V3FirstUnlock.rowSecret3(p.ss), p.a.secret(), "crash at $n: the row secret derived exactly once")
            assertEquals(V3FirstUnlock.MARKER_DONE, p.a.vault.inner.meta[V3FirstUnlock.MARKER_KEY])
            // And the upgraded side still completes with its peer.
            if (n == total / 2) {
                assertTrue(V3FirstUnlock.run(p.b.vault).proven)
                p.a.newSession(); p.b.newSession()
                rounds(p.a, p.b, p.relay)
                assertUpgradedAndReady(p.a, p.ss)
            }
        }
    }

    @Test
    fun aLostContact_isNotUpgraded_getsTheNewRowSecret_andNothingIsSentToIt() {
        if (!up()) return
        val p = oldPair()
        p.a.vault.putMeta(MessageManager.drLostKey(cid), "1")
        val out = V3FirstUnlock.run(p.a.vault)
        assertTrue(out.proven, "a lost contact's state is outside the proof")
        assertFalse(p.a.stateBlob()[0] == DoubleRatchet.SER_VERSION_RAT2, "not upgraded")
        // 13.5: every v3 row gets the 3.0 secret, a lost one too (the channel-lost notice is
        // sealed with it on both sides).
        assertEquals("1", p.a.vault.inner.meta[V3FirstUnlock.rowMarkKey(cid)])
        assertContentEquals(V3FirstUnlock.rowSecret3(p.ss), p.a.secret())
        p.a.newSession()
        val posted = p.relay.posts.size
        assertFalse(p.a.mm.sendMessage(cid, "x"))
        p.a.drain()
        assertEquals(posted, p.relay.posts.size, "nothing is sent to it")
    }

    // --- device move ----------------------------------------------------------------------------

    @Test
    fun aVaultMovedFrom20_isFilteredAndUpgradedInTheImport_andCompletesWithThePeer() {
        if (!up()) return
        val p = oldPair()
        addOldGroups(p.a.vault); addOlderContact(p.a.vault)
        val snap = VaultSnapshotIo.export(p.a.vault)
        val fresh = V3TestVault()
        VaultSnapshotIo.import(fresh, snap, MoveConstants.COUNTER_JUMP, "bundle-20", firstUnlockWork = true)
        assertNull(fresh.inner.contacts[olderId], "an older contact is never imported")
        assertTrue(fresh.inner.inboxes.none { it.contactId == olderId })
        assertTrue(fresh.inner.groups.isEmpty(), "no old group is imported")
        assertTrue(fresh.inner.meta.keys.none { oldGroup in it || oldRelayGroup in it || olderId in it })
        assertEquals(V3FirstUnlock.MARKER_STARTED, fresh.inner.meta[V3FirstUnlock.MARKER_KEY])
        val moved = Side(fresh, p.relay)
        val st = assertNotNull(moved.status(), "upgraded inside the import")
        assertTrue(st.unmarked && st.hasStoredHello)
        assertContentEquals(V3FirstUnlock.rowSecret3(p.ss), moved.secret())
        assertTrue(V3FirstUnlock.run(fresh).proven)
        assertTrue(V3FirstUnlock.run(p.b.vault).proven)
        moved.newSession(); p.b.newSession()
        rounds(moved, p.b, p.relay)
        for (s in listOf(moved, p.b)) assertUpgradedAndReady(s, p.ss)
        assertTextBothWays(moved, p.b, p.relay)
    }

    /** A 2.0 bundle carrying the group-inbox rows, through the real import with the first-unlock work. */
    @Test
    fun aVaultMovedFrom20_withGroupInboxRows_dropsThem_queuesOurOwnInsideTheImport_andTalks() {
        if (!up()) return
        val p = oldPair(); addOldGroupInbox(p)
        val snap = VaultSnapshotIo.export(p.a.vault)
        assertEquals(2, snap.inboxes.count { it.direction.endsWith("-grp") }, "precondition: the bundle carries both rows")
        val fresh = V3TestVault()
        var depth = 0
        val purgeWritesInTx = mutableListOf<Boolean>()
        val db = object : VaultDatabase by fresh {
            override fun withTransaction(block: () -> Unit) { depth++; try { fresh.withTransaction(block) } finally { depth-- } }
            override fun putMeta(key: String, value: String) {
                if (key.startsWith(RelayPurgeQueue.PREFIX)) purgeWritesInTx.add(depth > 0)
                fresh.putMeta(key, value)
            }
        }
        VaultSnapshotIo.import(db, snap, MoveConstants.COUNTER_JUMP, "bundle-grp", firstUnlockWork = true)
        assertTrue(fresh.inner.inboxes.none { it.direction.endsWith("-grp") }, "no group row is imported")
        assertEquals(4, fresh.inner.inboxes.count { it.contactId == cid })
        assertEquals(grpCapA, fresh.inner.meta[RelayPurgeQueue.key(grpA)]?.substringAfter('|'), "our own, with its capability")
        assertNull(fresh.inner.meta[RelayPurgeQueue.key(grpB)], "the peer's is not ours to delete")
        assertEquals(listOf(true), purgeWritesInTx, "written inside the import transaction")
        assertTrue(V3FirstUnlock.run(fresh).proven)
        assertTrue(V3FirstUnlock.run(p.b.vault).proven)
        val log = UrlLogRelay(p.relay)
        val moved = Side(fresh, log)
        assertEquals(1, moved.mm.runQueuedRelayPurges())
        p.b.newSession()
        rounds(moved, p.b, p.relay)
        for (s in listOf(moved, p.b)) assertUpgradedAndReady(s, p.ss)
        assertTextBothWays(moved, p.b, p.relay)
        assertNamesNoOldGroupInbox(log, grpA, grpB)
    }

    /**
     * A bundle whose row mark got lost (an export that took an iOS failed read for an absent
     * key, on a build before the export check) over a state that is already RAT2: the first
     * unlock the import re-arms writes the mark only and never derives the row secret a
     * second time (that would silently break the channel-lost notice and the relay-group
     * contact tags with the peer). A lost contact too.
     */
    @Test
    fun aBundleThatLostTheRowMark_overAnRat2State_neverDerivesTheRowSecretTwice() {
        if (!up()) return
        for (lost in listOf(false, true)) for (filtered in listOf(false, true)) {
            val p = oldPair()
            assertTrue(V3FirstUnlock.run(p.a.vault).proven)
            assertContentEquals(V3FirstUnlock.rowSecret3(p.ss), p.a.secret(), "precondition: the 3.0 row secret")
            val exported = VaultSnapshotIo.export(p.a.vault)
            var meta = exported.meta - V3FirstUnlock.rowMarkKey(cid)
            if (lost) meta = meta + (MessageManager.drLostKey(cid) to "1")
            val fresh = V3TestVault()
            VaultSnapshotIo.import(fresh, exported.copy(meta = meta), MoveConstants.COUNTER_JUMP, "bundle-nomark", firstUnlockWork = filtered)
            assertTrue(V3FirstUnlock.run(fresh).proven, "lost=$lost filtered=$filtered")
            val moved = Side(fresh, p.relay)
            assertContentEquals(V3FirstUnlock.rowSecret3(p.ss), moved.secret(), "not derived twice (lost=$lost filtered=$filtered)")
            assertEquals("1", fresh.inner.meta[V3FirstUnlock.rowMarkKey(cid)], "the mark is written")
            if (lost || filtered) continue
            assertTrue(V3FirstUnlock.run(p.b.vault).proven)
            moved.newSession(); p.b.newSession()
            rounds(moved, p.b, p.relay)
            for (s in listOf(moved, p.b)) assertUpgradedAndReady(s, p.ss)
            assertTextBothWays(moved, p.b, p.relay)
        }
    }

    /**
     * A lost contact without its mark whose listed state reads back as nothing (the iOS
     * failed read) cannot be told RAT2 or not: the run stops for that contact (not proven)
     * and changes nothing: no derivation, no mark. The next run with a working read finishes.
     */
    @Test
    fun aLostContactWhoseListedStateReadsAsNull_isNotProven_andNothingChanges() {
        if (!up()) return
        val p = oldPair()
        assertTrue(V3FirstUnlock.run(p.a.vault).proven)
        val exported = VaultSnapshotIo.export(p.a.vault)
        val meta = exported.meta - V3FirstUnlock.rowMarkKey(cid) + (MessageManager.drLostKey(cid) to "1")
        val fresh = V3TestVault()
        VaultSnapshotIo.import(fresh, exported.copy(meta = meta), MoveConstants.COUNTER_JUMP, "bundle-lost")
        val before = fresh.inner.contacts.getValue(cid).sharedSecret.copyOf()
        val metaBefore = HashMap(fresh.inner.meta)
        val stateKey = VaultRatchetStore.stateKey(cid, MessageManager.RATCHET_TEXT_CHANNEL)
        val ios = IosReads(fresh).apply { nullFor = { it == stateKey } }
        assertFalse(V3FirstUnlock.run(ios).proven)
        assertContentEquals(before, fresh.inner.contacts.getValue(cid).sharedSecret, "no derivation")
        assertNull(fresh.inner.meta[V3FirstUnlock.rowMarkKey(cid)], "no mark")
        assertEquals(metaBefore[stateKey], fresh.inner.meta[stateKey])
        assertEquals(V3FirstUnlock.MARKER_STARTED, fresh.inner.meta[V3FirstUnlock.MARKER_KEY])
        assertTrue(V3FirstUnlock.run(fresh).proven)
        assertContentEquals(V3FirstUnlock.rowSecret3(p.ss), fresh.inner.contacts.getValue(cid).sharedSecret)
        assertEquals("1", fresh.inner.meta[V3FirstUnlock.rowMarkKey(cid)])
    }

    /** The export never drops a listed `_meta` row on an iOS-style null read: it fails as on Android. */
    @Test
    fun theExport_failsOnAListedKeyThatReadsAsNull_notOnlyTheRatchetState_butSkipsAKeyDeletedMeanwhile() {
        if (!up()) return
        val p = oldPair()
        assertTrue(V3FirstUnlock.run(p.a.vault).proven)
        for (key in listOf(V3FirstUnlock.rowMarkKey(cid), MessageManager.drAnnounceConfirmedKey(cid))) {
            assertNotNull(p.a.vault.inner.meta[key], "precondition: present")
            val ios = IosReads(p.a.vault).apply { nullFor = { it == key } }
            var refused = false
            try { VaultSnapshotIo.export(ios) } catch (_: VaultSnapshotIo.IncompleteSnapshotException) { refused = true }
            assertTrue(refused, "a null read of a listed key fails the export")
        }
        // An incomplete key list fails it too.
        val noList = object : VaultDatabase by p.a.vault { override fun metaKeysOrNull(): List<String>? = null }
        var refused = false
        try { VaultSnapshotIo.export(noList) } catch (_: VaultSnapshotIo.IncompleteSnapshotException) { refused = true }
        assertTrue(refused)
        // A key deleted between the listing and the read is no longer in the vault: skipped.
        val gone = "plvl-sent/$cid"
        p.a.vault.putMeta(gone, "1")
        val racing = object : VaultDatabase by p.a.vault {
            override fun getMeta(key: String): String? {
                if (key == gone) { p.a.vault.deleteMeta(gone); return null }
                return p.a.vault.getMeta(key)
            }
        }
        val snap = VaultSnapshotIo.export(racing)
        assertNull(snap.meta[gone])
        assertEquals("1", snap.meta[V3FirstUnlock.rowMarkKey(cid)])
    }

    @Test
    fun aVaultMovedMidUpgrade_carriesItsHello_andResumes() {
        if (!up()) return
        val p = oldPair()
        assertTrue(V3FirstUnlock.run(p.a.vault).proven)
        val kept = p.a.hello()!!.copyOf()
        val fresh = V3TestVault()
        VaultSnapshotIo.import(fresh, VaultSnapshotIo.export(p.a.vault), MoveConstants.COUNTER_JUMP, "bundle-30", firstUnlockWork = true)
        val moved = Side(fresh, p.relay)
        assertContentEquals(kept, moved.hello(), "the same hello")
        assertContentEquals(V3FirstUnlock.rowSecret3(p.ss), moved.secret(), "the mark travelled: not derived twice")
        assertTrue(V3FirstUnlock.run(fresh).proven)
        assertTrue(V3FirstUnlock.run(p.b.vault).proven)
        moved.newSession(); p.b.newSession()
        rounds(moved, p.b, p.relay)
        assertContentEquals(kept, p.relay.rat2To(V3Messaging.CTL_B).first().body)
        for (s in listOf(moved, p.b)) assertUpgradedAndReady(s, p.ss)
    }

    // --- pairing again in person ----------------------------------------------------------

    @Test
    fun pairingAgainInPerson_ontoAnUpgradedContact_givesBirthQr_andPurgesTheOldStateAndHello() {
        if (!up()) return
        val p = oldPair()
        for (s in listOf(p.a, p.b)) { assertTrue(V3FirstUnlock.run(s.vault).proven); s.newSession() }
        val newId = "pair-again-0002"
        val inA = "P".repeat(32); val ctlA = "p".repeat(32); val inB = "Q".repeat(32); val ctlB = "q".repeat(32)
        val rc = V3Messaging.READ_CAP; val wc = V3Messaging.WRITE_CAP
        val sA = PairingSession.start(); val sB = PairingSession.start()
        val scanA = assertNotNull(sA.parsePeerCode(sB.fullCode(inB, wc, ctlB, wc)!!, inA, requireFull = true))
        assertEquals(PairingSaveOutcome.SAVED_V3, sA.save(p.a.vault, newId, scanA, inA, rc, ctlA, rc, alias = "B"))
        val scanB = assertNotNull(sB.parsePeerCode(sA.fullCode(inA, wc, ctlA, wc)!!, inB, requireFull = true))
        assertEquals(PairingSaveOutcome.SAVED_V3, sB.save(p.b.vault, newId, scanB, inB, rc, ctlB, rc, alias = "A"))
        sA.end(); sB.end()
        for (s in listOf(p.a, p.b)) {
            assertTrue(deleteContactAndPurgeRelay(s.vault, null, cid))
            for (k in ratchetMetaKeysForContact(cid)) assertNull(s.vault.inner.meta[k], "purged: $k")
            assertNull(s.vault.inner.meta[V3FirstUnlock.rowMarkKey(cid)])
            assertNull(s.mm.contactV3State(cid))
            val st = assertNotNull(s.mm.contactV3State(newId))
            assertEquals("birth=qr;ready=0;marked=1;waiting=0", st.debugString())
            assertFalse(st.needsInPersonPairing)
            assertEquals("1", s.vault.inner.meta[V3FirstUnlock.rowMarkKey(newId)], "born marked")
        }
    }

    // --- status notices with an unreadable or corrupt state (review LOW) ------------------------

    @Test
    fun aStatusNotice_neverFallsToTheStaticEnvelope_whenTheStateIsUnreadableOrCorrupt() {
        if (!up()) return
        val p = oldPair()
        val key = VaultRatchetStore.stateKey(cid, MessageManager.RATCHET_TEXT_CHANNEL)
        p.a.vault.hookedKey = key
        p.a.vault.hook = { throw IllegalStateException("read failed") }
        val posted = p.relay.posts.size
        assertFalse(p.a.mm.sendScreenshotNotice(cid))
        assertFalse(p.a.mm.sendDirectControl(cid, MessageManager.CONTROL_KIND_PLEVEL, "{}"))
        assertEquals(posted, p.relay.posts.size, "unreadable: nothing static leaves")
        p.a.vault.hook = null
        p.a.vault.inner.meta[key] = "!!not base64!!"
        assertFalse(p.a.mm.sendScreenshotNotice(cid))
        assertEquals(posted, p.relay.posts.size, "corrupt: nothing static leaves")
    }

    @Test
    fun aStaticStatusNotice_isAckedAndDropped_alsoWhileTheStateCannotBeRead() {
        if (!up()) return
        val p = oldPair()
        p.a.mm.drainDirectScreenshotNotices()
        val key = VaultRatchetStore.stateKey(cid, MessageManager.RATCHET_TEXT_CHANNEL)
        val notice = staticEnvelopeBytes(
            p.a.secret().copyOf(), counter = 50, di = V3Messaging.CTL_A, ch = MessageManager.CHANNEL_TAG_CTL,
            extra = ""","k":"${MessageManager.CONTROL_KIND_SCREENSHOT}","b":"{}"""",
        )
        val id = p.relay.inner.deliver(V3Messaging.CTL_A, notice)
        p.a.vault.hookedKey = key
        p.a.vault.hook = { throw IllegalStateException("read failed") }
        p.a.mm.pollControlMessages(cid)
        assertTrue(p.a.mm.drainDirectScreenshotNotices().isEmpty(), "not applied")
        // 3.0: a status notice rides the ratchet only; a static one is a forgery, whatever
        // the state of the ratchet: acknowledged and dropped, nothing latched.
        assertTrue(id in p.relay.inner.ackedIds(V3Messaging.CTL_A), "acknowledged")
        assertFalse(id in p.relay.inner.idsOf(V3Messaging.CTL_A), "gone from the relay")
        p.a.vault.hook = null
        assertNull(p.a.vault.inner.meta[MessageManager.drLostKey(cid)], "no latch")
    }

    // --- introductions (review gaps) ----------------------------------------------------------

    @Test
    fun theStagedSeed_isGone_afterADecline_andAfterTheRecordLapses() {
        if (!up()) return
        val declined = V3Referral.stage()
        assertNotNull(declined.b.refP()).let { assertTrue(""""ks":""" in it) }
        declined.b.rm.declineOffer(declined.introId)
        assertNull(declined.b.refP(), "declined: the record with the seed is gone")
        assertTrue(declined.b.inner.meta.values.none { """"ks":""" in it })

        val lapsed = V3Referral.stage()
        assertNotNull(lapsed.b.refP())
        lapsed.b.rm.clockMs = { currentTimeMillis() + REFERRAL_RECORD_MAX_LIFETIME_MS + 1 }
        lapsed.b.rm.runMaintenance()
        assertNull(lapsed.b.refP(), "lapsed: the record with the seed is gone")
        assertTrue(lapsed.b.inner.meta.values.none { """"ks":""" in it })
    }

    @Test
    fun aPeerKeyThatDiffersFromTheAcceptsKey_isRefused_andNothingFlows() {
        if (!up()) return
        val r = V3Referral.stage()
        val real = assertNotNull(firstStringFieldAnywhere(r.c.acceptBody, ReferralManager.ACCEPT_KEM_FIELD))
        val other = encodeBase64((mlKem768KeyGen() as MlKem768KeyGenResult.Generated).encapsulationKey)
        r.deliverToB(r.c.acceptBody.replace(real, other))
        r.deliverToC()
        val relay = Relay()
        for (s in listOf(r.b, r.c)) s.mm = MessageManager(s.vault, "http://relay.test", relay).syncAcks().also { it.rat2NowMs = { clockMs } }
        val gotB = mutableListOf<String>(); val gotC = mutableListOf<String>()
        repeat(6) {
            r.b.mm.sendMessage(r.cid, "b"); r.c.mm.sendMessage(r.cid, "c")
            r.b.mm.pollControlMessages(r.cid); gotB += r.b.mm.pollMessages(r.cid).map { it.text }
            r.c.mm.pollControlMessages(r.cid); gotC += r.c.mm.pollMessages(r.cid).map { it.text }
            relay.inner.expireLeases(); clockMs += MessageManager.RAT2_READINESS_KEY_MIN_INTERVAL_MS
        }
        assertTrue(gotB.isEmpty() && gotC.isEmpty(), "no text either way")
        assertFalse(r.b.mm.contactV3State(r.cid)!!.ready); assertFalse(r.c.mm.contactV3State(r.cid)!!.ready)
        assertNull(r.b.inner.meta[MessageManager.drLostKey(r.cid)], "a refused key latches nothing")
    }

    @Test
    fun anIntroducedPair_reachesReadiness_withNoUserSend() {
        if (!up()) return
        val r = V3Referral.pair()
        val relay = Relay()
        for (s in listOf(r.b, r.c)) s.mm = MessageManager(s.vault, "http://relay.test", relay).syncAcks().also { it.rat2NowMs = { clockMs } }
        repeat(5) {
            for (s in listOf(r.b, r.c)) { s.mm.pollControlMessages(r.cid); s.mm.pollMessages(r.cid) }
            relay.inner.expireLeases()
        }
        for (s in listOf(r.b, r.c)) assertEquals("birth=introduction;ready=1;marked=1;waiting=0", s.mm.contactV3State(r.cid)!!.debugString(), s.name)
        assertTrue(relay.posts.all { MessageManager.isRat2Wire(it.body) })
    }

    // --- groups (review gap) ----------------------------------------------------------------

    @Test
    fun handOffValuesFromAContactWhoIsNotTheAdmin_areIgnored() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        w.settleTags(gid)
        val hvs = ArrayList<GroupV2World.BusMsg>()
        w.dropControl = { m -> if (m.kind == GroupV2Manager.KIND_HANDOFF_VALUES) { hvs.add(m); true } else false }
        val bSlot = (GroupV2Store(b.vault).readGroup(gid) as GroupV2Read.Present).state.ownSlot
        assertEquals(GroupV2OpResult.PENDING, a.mgr.transferAdmin(gid, bSlot))
        w.deliver()
        assertEquals(1, hvs.size)
        w.bus.clear()
        // The same body, arriving from C (a member, not the admin): ignored, not acknowledged.
        b.mgr.onControl(w.contactId("B", "C"), gid, GroupV2Manager.KIND_HANDOFF_VALUES, hvs[0].body)
        assertNull((GroupV2Store(b.vault).readGroup(gid) as GroupV2Read.Present).state.v3!!.handedIn)
        assertTrue(w.bus.none { it.kind == GroupV2Manager.KIND_HANDOFF_ACK })
        // From the admin it is taken.
        b.mgr.onControl(hvs[0].fromContact, gid, hvs[0].kind, hvs[0].body)
        assertNotNull((GroupV2Store(b.vault).readGroup(gid) as GroupV2Read.Present).state.v3!!.handedIn)
    }

    @Test
    fun aFormat8Group_isKeptByTheFirstUnlock_andAnOldRelayGroupIsRemoved() {
        if (!gv2Up()) return
        val w8 = GroupV2World()
        val (a, b) = w8.phones("A", "B")
        val keep = w8.formGroup(a, listOf(b))
        val wOld = GroupV2World(seed = 2)
        val (x, y) = wOld.phones("X", "Y")
        val old = wOld.formGroup(x, listOf(y))
        // That group's record as 2.0 would hold it (format byte 7), in A's vault, as if A had been in it too.
        val raw = decodeBase64(x.vault.getMeta(GroupV2MetaKeys.stateKey(old))!!).also { it[4] = 7 }
        a.vault.putMeta(GroupV2MetaKeys.stateKey(old), encodeBase64(raw))
        val out = V3FirstUnlock.run(a.vault)
        assertTrue(out.proven)
        assertEquals(1, out.removedGroups)
        assertTrue(GroupV2Store(a.vault).readGroup(keep) is GroupV2Read.Present, "the format-8 group stays")
        assertTrue(old != keep)
        assertTrue(a.vault.metaKeys().none { old in it }, "the old relay group is gone")
    }

    // --- review of 2d: reads that may have failed, the lost row, moves, groups, speed ------

    private fun assertNoOldSecret(v: V3TestVault, ss: ByteArray) {
        assertTrue(v.inner.contacts.values.none { it.sharedSecret.contentEquals(ss) }, "no row holds the 2.0 secret")
        val b64 = encodeBase64(ss)
        assertTrue(v.inner.meta.values.none { b64 in it }, "no key holds the 2.0 secret")
    }

    @Test
    fun aFresh30Vault_isOneMarkerWrite_andThenNothing() {
        val cv = CrashVault(V3TestVault())
        val out = V3FirstUnlock.run(cv)
        assertTrue(out.proven); assertEquals(0, out.removedGroups)
        assertEquals(1, cv.writes, "the marker, nothing else")
        assertEquals(V3FirstUnlock.MARKER_DONE, cv.base.inner.meta[V3FirstUnlock.MARKER_KEY])
        cv.writes = 0
        assertTrue(V3FirstUnlock.run(cv).proven)
        assertEquals(0, cv.writes)
    }

    @Test
    fun aListedGroupRecordThatReadsBackAsNothing_stopsTheRun_andNothingIsDeleted_andACorruptFormat8RecordStays() {
        if (!up()) return
        val p = oldPair()
        val keep = "K".repeat(32)
        p.a.vault.putMeta(GroupV2MetaKeys.stateKey(keep), groupRecordOfFormat(8))
        addOldGroups(p.a.vault)
        val metaBefore = HashMap(p.a.vault.inner.meta)
        val groupsBefore = HashMap(p.a.vault.inner.groups)
        val ios = IosReads(p.a.vault).apply { nullFor = { it == GroupV2MetaKeys.stateKey(keep) } }
        val out = V3FirstUnlock.run(ios)
        assertFalse(out.proven); assertEquals(0, out.removedGroups)
        assertEquals(metaBefore, HashMap(p.a.vault.inner.meta).also { it.remove(V3FirstUnlock.MARKER_KEY) }, "nothing deleted, nothing counted")
        assertEquals(groupsBefore, HashMap(p.a.vault.inner.groups))
        assertFalse(p.a.stateBlob()[0] == DoubleRatchet.SER_VERSION_RAT2, "stopped before the upgrade")
        // The next unlock reads it: the old groups go, the format-8 record that does not decode stays.
        val next = V3FirstUnlock.run(p.a.vault)
        assertTrue(next.proven); assertEquals(2, next.removedGroups)
        assertOldGroupsGone(p.a.vault)
        assertEquals(groupRecordOfFormat(8), p.a.vault.inner.meta[GroupV2MetaKeys.stateKey(keep)])
    }

    @Test
    fun shortListReads_proveNothing_andWriteNothing() {
        if (!up()) return
        val p = oldPair()
        addOldGroups(p.a.vault)
        val metaBefore = HashMap(p.a.vault.inner.meta)
        val out = V3FirstUnlock.run(IosReads(p.a.vault).apply { shortLists = true })
        assertFalse(out.proven)
        assertEquals(metaBefore, HashMap(p.a.vault.inner.meta), "not even the marker")
        assertFalse(V3FirstUnlock.isDone(p.a.vault))
        assertTrue(V3FirstUnlock.run(p.a.vault).proven)
        assertUpgradedOnce(p)
    }

    private fun assertUpgradedOnce(p: OldPair) {
        assertEquals(Rat2Birth.UPGRADE, assertNotNull(p.a.status()).birth)
        assertContentEquals(V3FirstUnlock.rowSecret3(p.ss), p.a.secret(), "derived exactly once")
    }

    @Test
    fun aFailedReadOfTheMarkOrTheState_onARerun_neverDerivesTheRowSecretTwice() {
        if (!up()) return
        val p = oldPair()
        assertTrue(V3FirstUnlock.run(p.a.vault).proven)
        for (failing in listOf(V3FirstUnlock.rowMarkKey(cid), VaultRatchetStore.stateKey(cid, MessageManager.RATCHET_TEXT_CHANNEL))) {
            p.a.vault.inner.meta[V3FirstUnlock.MARKER_KEY] = V3FirstUnlock.MARKER_STARTED
            V3FirstUnlock.run(IosReads(p.a.vault).apply { nullFor = { it == failing } })
            assertUpgradedOnce(p)
            assertTrue(V3FirstUnlock.run(p.a.vault).proven)
            assertUpgradedOnce(p)
        }
    }

    @Test
    fun aLockInTheMiddle_ofTheSequence_leavesNothingHalfDone_andTheNextUnlockProves() {
        if (!up()) return
        val total = run {
            val p = oldPair(wrapA = { CrashVault(it) })
            addOldGroups(p.a.db); addOlderContact(p.a.db)
            val cv = p.a.db as CrashVault
            cv.writes = 0
            assertTrue(V3FirstUnlock.run(cv).proven)
            cv.writes
        }
        for (n in 1..total) {
            val p = oldPair(wrapA = { CrashVault(it) })
            addOldGroups(p.a.db); addOlderContact(p.a.db)
            val cv = p.a.db as CrashVault
            cv.writes = 0; cv.crashAt = n; cv.closeAtCrash = true
            val during = V3FirstUnlock.run(cv)
            assertFalse(during.proven && n < total, "lock at $n: not proven")
            assertNotEquals(V3FirstUnlock.MARKER_DONE, p.a.vault.inner.meta[V3FirstUnlock.MARKER_KEY].takeIf { n < total })
            cv.closed = false; cv.crashAt = -1
            val resumed = V3FirstUnlock.run(cv)
            assertTrue(resumed.proven, "lock at $n: the next unlock proves it")
            assertEquals(2, resumed.removedGroups, "lock at $n: counted once")
            assertOldGroupsGone(p.a.vault)
            assertUpgradedOnce(p)
        }
    }

    @Test
    fun theChannelLostNotice_crossesTheUpgrade_inBothOrders_andAPeerNotUpgradedTakesNoFalseSignal() {
        if (!up()) return
        for (lostBeforeUpgrade in listOf(true, false)) {
            val p = oldPair()
            if (lostBeforeUpgrade) p.b.vault.putMeta(MessageManager.drLostKey(cid), MessageManager.DR_LOST_NOTICE_OWED)
            for (s in listOf(p.a, p.b)) { assertTrue(V3FirstUnlock.run(s.vault).proven); s.newSession() }
            if (!lostBeforeUpgrade) p.b.vault.putMeta(MessageManager.drLostKey(cid), MessageManager.DR_LOST_NOTICE_OWED)
            assertContentEquals(p.a.secret(), p.b.secret(), "both rows hold the same 3.0 secret")
            assertEquals(1, p.b.mm.redriveChannelLostNotices(), "lost before the upgrade: $lostBeforeUpgrade")
            p.a.drain()
            assertEquals(MessageManager.DR_LOST_BY_PEER, p.a.vault.inner.meta[MessageManager.drLostKey(cid)], "A shows pair again")
            assertFalse(p.a.mm.sendMessage(cid, "x"))
        }
        // The peer has not upgraded (its row still holds the 2.0 secret): the notice does not
        // open there, and nothing is latched from it.
        val p = oldPair()
        assertTrue(V3FirstUnlock.run(p.b.vault).proven); p.b.newSession()
        p.b.vault.putMeta(MessageManager.drLostKey(cid), MessageManager.DR_LOST_NOTICE_OWED)
        assertEquals(1, p.b.mm.redriveChannelLostNotices())
        p.a.drain()
        assertNull(p.a.vault.inner.meta[MessageManager.drLostKey(cid)], "no false signal")
    }

    @Test
    fun noRowAndNoKey_holdsThe20Secret_afterBothUpgraded() {
        if (!up()) return
        val p = oldPair()
        for (s in listOf(p.a, p.b)) { assertTrue(V3FirstUnlock.run(s.vault).proven); s.newSession() }
        rounds(p.a, p.b, p.relay)
        for (s in listOf(p.a, p.b)) { assertUpgradedAndReady(s, p.ss); assertNoOldSecret(s.vault, p.ss) }
    }

    @Test
    fun aCrashInsideTheImport_leavesNothing_andTheRetriedImportUpgradesAndProves() {
        if (!up()) return
        val p = oldPair()
        addOldGroups(p.a.vault); addOlderContact(p.a.vault)
        val total = CrashVault(V3TestVault()).let { cv ->
            VaultSnapshotIo.import(cv, VaultSnapshotIo.export(p.a.vault), MoveConstants.COUNTER_JUMP, "bundle-x", firstUnlockWork = true)
            cv.writes
        }
        assertTrue(total >= 5, "the import writes: $total")
        for (n in 1..total) {
            val cv = CrashVault(V3TestVault())
            cv.crashAt = n
            val threw = try {
                VaultSnapshotIo.import(cv, VaultSnapshotIo.export(p.a.vault), MoveConstants.COUNTER_JUMP, "bundle-x", firstUnlockWork = true)
                false
            } catch (_: Exception) { true }
            assertTrue(threw, "crash at $n")
            val i = cv.base.inner
            assertTrue(i.contacts.isEmpty() && i.meta.isEmpty() && i.inboxes.isEmpty() && i.groups.isEmpty(), "crash at $n: nothing landed")
            cv.crashAt = -1
            VaultSnapshotIo.import(cv, VaultSnapshotIo.export(p.a.vault), MoveConstants.COUNTER_JUMP, "bundle-x", firstUnlockWork = true)
            assertContentEquals(V3FirstUnlock.rowSecret3(p.ss), i.contacts.getValue(cid).sharedSecret, "crash at $n: derived once")
            assertTrue(V3FirstUnlock.run(cv).proven, "crash at $n")
        }
    }

    @Test
    fun a30BundleImportedOntoAVaultWhoseFirstUnlockWasDone_isRunAgainAndProvenAtTheNextUnlock() {
        if (!up()) return
        val p = oldPair()
        assertTrue(V3FirstUnlock.run(p.a.vault).proven)
        addOlderContact(p.a.vault)
        val target = V3TestVault()
        assertTrue(V3FirstUnlock.run(target).proven, "the new phone's own first unlock, on an empty vault")
        VaultSnapshotIo.import(target, VaultSnapshotIo.export(p.a.vault), MoveConstants.COUNTER_JUMP, "bundle-30", firstUnlockWork = false)
        assertEquals(V3FirstUnlock.MARKER_STARTED, target.inner.meta[V3FirstUnlock.MARKER_KEY])
        assertFalse(V3FirstUnlock.isDone(target))
        val now = 9_000_000L
        assertTrue(V3FirstUnlock.run(target, now).proven)
        assertEquals(1, V3FirstUnlock.removeOlderContacts(target, null, null), "the carried older contact goes at the session")
        assertContentEquals(V3FirstUnlock.rowSecret3(p.ss), target.inner.contacts.getValue(cid).sharedSecret, "not derived again")
    }

    @Test
    fun a20Bundle_tellsTheUserWhatWasLeftOut() {
        if (!up()) return
        val p = oldPair()
        addOldGroups(p.a.vault); addOlderContact(p.a.vault)
        val fresh = V3TestVault()
        VaultSnapshotIo.import(fresh, VaultSnapshotIo.export(p.a.vault), MoveConstants.COUNTER_JUMP, "bundle-20", firstUnlockWork = true)
        assertEquals("2", fresh.inner.meta[V3FirstUnlock.REMOVED_GROUPS_KEY])
        assertEquals("1", fresh.inner.meta[V3FirstUnlock.REMOVED_CONTACTS_KEY])
    }

    @Test
    fun anOldFormatGroupThatSurvived_isNeverOperatedOn_onceTheSequenceStarted() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        val gid = w.formGroup(a, listOf(b))
        // The record as 2.0 left it (format byte 7): 3.0 does not decode it, so it is never operated on.
        val key = GroupV2MetaKeys.stateKey(gid)
        a.vault.putMeta(key, encodeBase64(decodeBase64(a.vault.getMeta(key)!!).also { it[4] = 7 }))
        a.vault.putMeta(V3FirstUnlock.MARKER_KEY, V3FirstUnlock.MARKER_STARTED)
        a.kill()
        assertEquals(GroupSendResult(0, 0), a.mgr.send(gid, "after"))
        assertEquals(GroupV2OpResult.NOT_FOUND, a.mgr.invite(gid, a.contactOf(b)))
    }

    @Test
    fun fanOutGroupSends_areRefused_onceTheSequenceStarted() {
        if (!up()) return
        val p = oldPair()
        assertTrue(V3FirstUnlock.run(p.a.vault).proven); p.a.newSession()
        val posted = p.relay.posts.size
        assertFalse(p.a.mm.sendGroupControl(cid, oldGroup, GroupV2Manager.KIND_NEW_KEY, "{}", ""))
        assertFalse(p.a.mm.sendGroupControl(cid, oldGroup, "screenshot", "{}", ""))
        assertEquals(posted, p.relay.posts.size)
    }

    @Test
    fun theOlderContactSweep_withoutTransport_queuesItsRelayDeletes_andTheSessionRunsThem() {
        if (!up()) return
        val p = oldPair()
        addOlderContact(p.a.vault)
        val readInbox = "R".repeat(32)
        p.a.vault.insertInboxId(InboxIdRecord(readInbox, olderId, 1L, Long.MAX_VALUE, "inbound", V3Messaging.READ_CAP))
        val now = 5_000_000L
        assertTrue(V3FirstUnlock.run(p.a.vault, now).proven)
        assertEquals(1, V3FirstUnlock.removeOlderContacts(p.a.vault, null, null))
        assertNull(p.a.vault.inner.contacts[olderId])
        assertTrue(p.a.vault.inner.meta.containsKey(RelayPurgeQueue.key(readInbox)), "written ahead")
        p.a.newSession()
        assertEquals(1, p.a.mm.runQueuedRelayPurges())
        assertEquals(listOf(readInbox), p.relay.deletes)
        assertFalse(p.a.vault.inner.meta.containsKey(RelayPurgeQueue.key(readInbox)), "gone once the relay answered")
        // An entry past its lifetime is dropped without a request.
        p.a.vault.putMeta(RelayPurgeQueue.key(readInbox), "1|${V3Messaging.READ_CAP}")
        assertEquals(0, p.a.mm.runQueuedRelayPurges())
        assertEquals(1, p.relay.deletes.size)
        assertFalse(p.a.vault.inner.meta.containsKey(RelayPurgeQueue.key(readInbox)))
    }

    @Test
    fun hasStarted_answersTrue_unlessTheCompleteKeyListProvesTheMarkerAbsent() {
        val v = V3TestVault()
        assertFalse(V3FirstUnlock.hasStarted(v))
        val unreadable = object : VaultDatabase by v {
            override fun getMeta(key: String): String? = null
            override fun metaKeysOrNull(): List<String>? = null
        }
        assertTrue(V3FirstUnlock.hasStarted(unreadable))
        v.putMeta(V3FirstUnlock.MARKER_KEY, V3FirstUnlock.MARKER_STARTED)
        val nullRead = object : VaultDatabase by v { override fun getMeta(key: String): String? = null }
        assertTrue(V3FirstUnlock.hasStarted(nullRead), "a null read confirmed by the key list")
    }

    @Test
    fun aKeyMessage_keepsTheControlPollFast_untilTheEpisodeCap() {
        if (!up()) return
        val p = oldPair()
        for (s in listOf(p.a, p.b)) { assertTrue(V3FirstUnlock.run(s.vault).proven); s.newSession() }
        var now = 50_000_000L
        p.b.mm.controlConvergenceClockMs = { now }
        assertTrue(p.b.mm.controlPollDelayMs(false) >= MessageManager.CONTROL_POLL_IDLE_BASE_MS, "idle before")
        // A's hello reaches B: B marks and answers with a key message; A never drains again.
        p.a.drain(); p.b.drain()
        assertTrue(p.relay.rat2To(V3Messaging.CTL_A).isNotEmpty(), "B sent a key message")
        now += 5 * 60_000L
        assertTrue(p.b.mm.controlPollDelayMs(false) < MessageManager.CONTROL_POLL_IDLE_BASE_MS, "fast while setting up")
        now += MessageManager.CONTROL_FAST_EPISODE_MAX_MS
        assertTrue(p.b.mm.controlPollDelayMs(false) >= MessageManager.CONTROL_POLL_IDLE_BASE_MS, "idle after the cap")
    }

    @Test
    fun aStatusNoticeToAContactNotReady_isSkippedQuietly_butAUserSendStillTriggersTheKey() {
        if (!up()) return
        val relay = Relay()
        val va = V3TestVault(); val vb = V3TestVault()
        val newId = "pair-quiet-0001"
        val inA = "P".repeat(32); val ctlA = "p".repeat(32); val inB = "Q".repeat(32); val ctlB = "q".repeat(32)
        val rc = V3Messaging.READ_CAP; val wc = V3Messaging.WRITE_CAP
        val sA = PairingSession.start(); val sB = PairingSession.start()
        val scanA = assertNotNull(sA.parsePeerCode(sB.fullCode(inB, wc, ctlB, wc)!!, inA, requireFull = true))
        assertEquals(PairingSaveOutcome.SAVED_V3, sA.save(va, newId, scanA, inA, rc, ctlA, rc, alias = "B"))
        val scanB = assertNotNull(sB.parsePeerCode(sA.fullCode(inA, wc, ctlA, wc)!!, inB, requireFull = true))
        assertEquals(PairingSaveOutcome.SAVED_V3, sB.save(vb, newId, scanB, inB, rc, ctlB, rc, alias = "A"))
        sA.end(); sB.end()
        val mm = MessageManager(va, "http://relay.test", relay).syncAcks().also { it.rat2NowMs = { clockMs } }
        assertEquals("birth=qr;ready=0;marked=1;waiting=0", mm.contactV3State(newId)!!.debugString())
        assertFalse(mm.sendScreenshotNotice(newId))
        assertFalse(mm.sendDirectControl(newId, MessageManager.CONTROL_KIND_PLEVEL, "{}"))
        assertTrue(relay.posts.isEmpty(), "nothing at all goes for a status notice")
        assertFalse(mm.sendMessage(newId, "hello"))
        assertEquals(1, relay.posts.size, "a user send makes the key message")
        assertTrue(MessageManager.isRat2Wire(relay.posts.single().body))
    }

    // --- 2e: setting up, the channel-lost notice again ----------------------------------------

    private fun qrPair(): Triple<V3TestVault, V3TestVault, String> {
        val va = V3TestVault(); val vb = V3TestVault()
        val newId = "pair-setup-0001"
        val inA = "P".repeat(32); val ctlA = "p".repeat(32); val inB = "Q".repeat(32); val ctlB = "q".repeat(32)
        val rc = V3Messaging.READ_CAP; val wc = V3Messaging.WRITE_CAP
        val sA = PairingSession.start(); val sB = PairingSession.start()
        val scanA = assertNotNull(sA.parsePeerCode(sB.fullCode(inB, wc, ctlB, wc)!!, inA, requireFull = true))
        assertEquals(PairingSaveOutcome.SAVED_V3, sA.save(va, newId, scanA, inA, rc, ctlA, rc, alias = "B"))
        val scanB = assertNotNull(sB.parsePeerCode(sA.fullCode(inA, wc, ctlA, wc)!!, inB, requireFull = true))
        assertEquals(PairingSaveOutcome.SAVED_V3, sB.save(vb, newId, scanB, inB, rc, ctlB, rc, alias = "A"))
        sA.end(); sB.end()
        return Triple(va, vb, newId)
    }

    @Test
    fun settingUp_isExactlyTheHandshakeWindow_ofAContactThatIsNotLost() {
        if (!up()) return
        val (va, _, newId) = qrPair()
        val mm = MessageManager(va, "http://relay.test", Relay()).syncAcks()
        val st = assertNotNull(mm.contactV3State(newId))
        assertTrue(st.settingUp, "a QR pairing before the peer's first message")
        assertEquals("birth=qr;ready=0;marked=1;waiting=0", st.debugString(), "the e2e string is unchanged")
        va.putMeta(MessageManager.drLostKey(newId), MessageManager.DR_LOST_NOTICE_OWED)
        assertFalse(assertNotNull(mm.contactV3State(newId)).settingUp, "a lost contact is never setting up")
        // An upgraded contact waiting for its peer, and a ready one, are not setting up.
        val p = oldPair()
        assertTrue(V3FirstUnlock.run(p.a.vault).proven); assertTrue(V3FirstUnlock.run(p.b.vault).proven)
        p.a.newSession(); p.b.newSession()
        assertFalse(assertNotNull(p.a.mm.contactV3State(cid)).settingUp, "waiting")
        rounds(p.a, p.b, p.relay)
        assertFalse(assertNotNull(p.a.mm.contactV3State(cid)).settingUp, "ready")
        assertNull(p.a.mm.contactV3State("no-such-contact"))
    }

    @Test
    fun aPeerThatUpgradesAfterTheChannelLostNotice_isToldAgain_once() {
        if (!up()) return
        val p = oldPair()
        assertTrue(V3FirstUnlock.run(p.b.vault).proven); p.b.newSession()
        p.b.vault.putMeta(MessageManager.drLostKey(cid), MessageManager.DR_LOST_NOTICE_OWED)
        assertEquals(1, p.b.mm.redriveChannelLostNotices())
        p.a.drain()
        assertNull(p.a.vault.inner.meta[MessageManager.drLostKey(cid)], "A on the old secret could not open it")
        // A updates: its hello reaches B, which owes the notice again; A now opens it.
        assertTrue(V3FirstUnlock.run(p.a.vault).proven); p.a.newSession()
        p.a.drain(); p.b.drain()
        assertEquals(1, p.b.mm.redriveChannelLostNotices(), "owed again")
        p.a.drain()
        assertEquals(MessageManager.DR_LOST_BY_PEER, p.a.vault.inner.meta[MessageManager.drLostKey(cid)], "A shows pair again")
        // Bounded: more RAT2 from A in the same session owes nothing more.
        p.a.newSession(); p.relay.inner.expireLeases()
        p.a.vault.inner.meta.remove(MessageManager.drLostKey(cid))
        p.a.drain(); p.b.drain()
        assertEquals(0, p.b.mm.redriveChannelLostNotices(), "once per contact per session")
    }

    // --- the control sweep alone completes an upgrade (contact list open) -----------------------

    /** Posts of [hello]'s exact bytes to [inbox]. */
    private fun hellosTo(relay: Relay, inbox: String, hello: ByteArray) = relay.posts.count { it.inbox == inbox && it.body.contentEquals(hello) }

    /**
     * Sweeps both phones in turn, [gapMs] apart, until both are ready; the number of sweeps
     * each needed, or null after [max]. No conversation is opened: no text drain at all.
     */
    private fun sweepUntilReady(p: OldPair, gapMs: Long, max: Int = 10): Int? {
        for (n in 1..max) {
            p.a.sweep(); p.b.sweep()
            p.relay.inner.expireLeases()
            clockMs += gapMs
            if (p.a.mm.contactV3State(cid)?.ready == true && p.b.mm.contactV3State(cid)?.ready == true) return n
        }
        return null
    }

    @Test
    fun anUpgradedPair_withEmptyInboxes_becomesReady_throughControlSweepsAlone_andNoTextIsDrained() {
        if (!up()) return
        val p = oldPair()
        // What the 2.0 side wrote while the peer waited sits on the text inbox (the unread dot).
        p.b.oldAppWrites("left on the text inbox", V3Messaging.IN_A)
        assertEquals(1, p.relay.inner.total(V3Messaging.IN_A))
        for (s in listOf(p.a, p.b)) { assertTrue(V3FirstUnlock.run(s.vault).proven); s.newSession() }
        val helloA = p.a.hello()!!.copyOf(); val helloB = p.b.hello()!!.copyOf()
        assertFalse(p.a.fast() || p.b.fast(), "idle at the start")
        // Fast sweeps (2.5 to 5 s apart) from the first one on: every hop is answered at once.
        val sweeps = assertNotNull(sweepUntilReady(p, gapMs = 5_000L), "ready through sweeps alone")
        assertTrue(sweeps <= 4, "a few fast sweeps: $sweeps")
        for (s in listOf(p.a, p.b)) assertUpgradedAndReady(s, p.ss)
        assertEquals(1, hellosTo(p.relay, V3Messaging.CTL_B, helloA), "one hello per session")
        // B's sweep opened A's hello before its own was owed a post: it answered with a key message instead.
        assertTrue(hellosTo(p.relay, V3Messaging.CTL_A, helloB) <= 1, "at most one hello per session")
        assertEquals(1, p.relay.inner.total(V3Messaging.IN_A), "the text inbox was never drained")
        assertTrue(p.a.got.isEmpty() && p.b.got.isEmpty())
        // Ready: once the last key message's ordinary 60 s window has passed, the poll is idle
        // again (the upgrade exchange no longer holds it, long before its episode cap).
        // The next (still fast, so draining) sweep sees each side ready and lets go.
        p.a.sweep(); p.b.sweep()
        clockMs += MessageManager.CONTROL_CONVERGENCE_WINDOW_MS
        assertFalse(p.a.fast() || p.b.fast(), "idle once ready")
        // More sweeps in the same session post nothing more.
        val posted = p.relay.posts.size
        repeat(3) { p.a.sweep(); p.b.sweep(); clockMs += 60_000L }
        assertEquals(posted, p.relay.posts.size)
    }

    @Test
    fun thePhoneUpdatedFirst_idleForLong_answersTheSecondPhonesHello_atItsNextSweep() {
        if (!up()) return
        val p = oldPair()
        assertTrue(V3FirstUnlock.run(p.a.vault).proven); p.a.newSession()
        val helloA = p.a.hello()!!.copyOf()
        // A sweeps while B is still on 2.0: its hello goes once and the poll is fast for a bounded episode.
        p.a.sweep()
        assertEquals(1, hellosTo(p.relay, V3Messaging.CTL_B, helloA))
        assertTrue(p.a.fast(), "fast for the answer")
        p.b.drain()   // the 2.0 side drops the hello
        assertEquals(0, p.relay.inner.total(V3Messaging.CTL_B))
        // A peer that stays on 2.0 does not hold the poll fast past the episode cap,
        // and the idle sweeps neither post the hello again nor re-arm the poll.
        clockMs += MessageManager.CONTROL_FAST_EPISODE_MAX_MS
        assertFalse(p.a.fast(), "idle after the cap")
        repeat(5) { p.a.sweep(); clockMs += 90_000L; assertFalse(p.a.fast(), "not re-armed by an idle sweep") }
        assertEquals(1, hellosTo(p.relay, V3Messaging.CTL_B, helloA), "once per session")
        // B updates; its first sweep posts its hello and it polls fast.
        assertTrue(V3FirstUnlock.run(p.b.vault).proven); p.b.newSession()
        val helloB = p.b.hello()!!.copyOf()
        p.b.sweep()
        assertEquals(1, hellosTo(p.relay, V3Messaging.CTL_A, helloB))
        assertTrue(p.b.fast())
        // A's NEXT (idle) sweep peeks, finds the hello, opens it, answers and turns fast.
        val before = p.relay.rat2To(V3Messaging.CTL_B).size
        clockMs += 90_000L
        p.a.sweep()
        assertEquals(0, p.relay.inner.total(V3Messaging.CTL_A), "drained and acknowledged")
        assertTrue(p.relay.rat2To(V3Messaging.CTL_B).size > before, "A answered with a key message")
        assertTrue(p.a.fast(), "A polls fast for the rest of the exchange")
        assertTrue(p.a.status()!!.unmarked.not(), "marked by B's hello")
        // The rest needs only a few fast sweeps (about 20 s after that idle one).
        val sweeps = assertNotNull(sweepUntilReady(p, gapMs = 5_000L), "both ready")
        assertTrue(sweeps <= 3, "fast sweeps after the answer: $sweeps")
        for (s in listOf(p.a, p.b)) assertUpgradedAndReady(s, p.ss)
        assertTextBothWays(p.a, p.b, p.relay)
    }

    @Test
    fun aSweepSendsNothingRat2_forAPairNeitherSideUpgraded() {
        if (!up()) return
        val p = oldPair()
        // Neither side upgraded: nothing RAT2 ever leaves a sweep.
        repeat(3) { p.a.sweep(); p.b.sweep() }
        assertTrue(p.relay.posts.none { MessageManager.isRat2Wire(it.body) })
        assertFalse(p.a.fast())
    }

    // --- the first unlock on the vaults 2.0.17 left (FIX 2 of the 3.0 upgrade run) -------------

    private val relayGid = "Rg2JoinedGroupIdForTheTest00000A"   // 32 Base64Url characters, as 2.0.17 minted
    private val pendingGid = "Rg2PendingInviteGroupId000000000"
    private val declinedGid = "Rg2DeclinedInviteGroupId00000000"

    /** A 2.0.17 relay-group record of format 7 (magic, format byte, then bytes no 3.0 code reads). */
    private fun record7() = encodeBase64("RG2G".encodeToByteArray() + byteArrayOf(7) + ByteArray(180) { (it * 31).toByte() })
    private fun invite1() = encodeBase64("RG2I".encodeToByteArray() + byteArrayOf(1) + ByteArray(120) { 5 })
    private fun declined1() = encodeBase64("RG2D".encodeToByteArray() + byteArrayOf(1) + ByteArray(30) { 6 })

    /**
     * What a 2.0.17 phone keeps for one relay group (GroupV2Manager.acceptInvite / create,
     * syncRows, the lease and unread-look notes, the contact-tag keys, the contact-list
     * heading, a screenshot notice in the group): [creator] adds the third member row and the
     * create record a finished create leaves behind.
     */
    private fun addRelayGroup20(v: VaultDatabase, creator: Boolean) {
        val me = "m".repeat(16); val admin = if (creator) me else "d".repeat(16)
        v.putMeta(GroupV2MetaKeys.stateKey(relayGid), record7())
        v.insertGroup(GroupRecord(relayGid, "Old relay group", 3, admin, me, 1L))
        v.insertGroupMember(GroupMemberRecord(relayGid, me, null, 1L))
        if (!creator) v.insertGroupMember(GroupMemberRecord(relayGid, admin, cid, 1L))
        else v.insertGroupMember(GroupMemberRecord(relayGid, "e".repeat(16), cid, 1L))
        val inbox = "G".repeat(32)
        v.putMeta(GroupV2MetaKeys.LEASE_FENCE_PREFIX + relayGid + ":" + inbox, "99999999999")
        v.putMeta(GroupV2MetaKeys.UNSETTLED_LOOK_PREFIX + relayGid + ":" + inbox, "99999999999")
        v.putMeta("grp_v2tg", "0123456789abcdef")
        v.putMeta("grp_v2tw", "99999999999")
        v.putMeta("ssn:$relayGid:$cid:1000", "x")
        v.putMeta(V3OldData.unreadMarkerKey(cid), "x")
        v.putMeta(V3OldData.groupInboxBackfillKey(cid), "1|1")
        v.putMeta(ListHeadings.META_KEY, """{"v":1,"h":[{"id":"hd000001","n":"Niflheim","f":0,"m":["$cid","$relayGid"]}]}""")
        if (creator) v.putMeta("grp_v2c:op0000000001", encodeBase64("RG2K".encodeToByteArray() + byteArrayOf(2) + ByteArray(40) { 3 }))
    }

    private fun assertFirstRunProves(p: OldPair, expectRemoved: Int) {
        val out = V3FirstUnlock.run(p.a.vault)
        assertTrue(out.proven, "proven at the FIRST run")
        assertEquals(expectRemoved, out.removedGroups)
        assertEquals(V3FirstUnlock.MARKER_DONE, p.a.vault.inner.meta[V3FirstUnlock.MARKER_KEY])
        val i = p.a.vault.inner
        assertNull(i.groups[relayGid]); assertTrue(i.groupMembers.none { it.groupId == relayGid })
        assertTrue(i.meta.keys.none { relayGid in it }, "nothing names the removed group: ${i.meta.keys.filter { relayGid in it }}")
        assertTrue(i.meta.getValue(ListHeadings.META_KEY).contains(cid), "the contact keeps its heading")
        // The second unlock: the marker answers at once, nothing runs again, and the dialog
        // stays owed only until the user answered it.
        val second = V3FirstUnlock.run(p.a.vault)
        assertTrue(second.proven); assertEquals(expectRemoved, second.removedGroups)
        V3FirstUnlock.acknowledgeRemovedGroups(p.a.vault)
        assertEquals(0, V3FirstUnlock.run(p.a.vault).removedGroups, "the dialog shows once")
        // And the upgraded contact completes with its peer.
        assertTrue(V3FirstUnlock.run(p.b.vault).proven)
        p.a.newSession(); p.b.newSession()
        rounds(p.a, p.b, p.relay)
        assertUpgradedAndReady(p.a, p.ss)
    }

    @Test
    fun aJoinerVaultFrom2017_provesAtTheFirstRun() {
        if (!up()) return
        val p = oldPair(); addRelayGroup20(p.a.vault, creator = false)
        assertFirstRunProves(p, expectRemoved = 1)
    }

    @Test
    fun aCreatorVaultFrom2017_provesAtTheFirstRun() {
        if (!up()) return
        val p = oldPair(); addRelayGroup20(p.a.vault, creator = true)
        assertFirstRunProves(p, expectRemoved = 1)
    }

    @Test
    fun aVaultWithAPendingAndADeclinedInviteFrom2017_provesAtTheFirstRun_andKeepsTheDecline() {
        if (!up()) return
        val p = oldPair(); addRelayGroup20(p.a.vault, creator = false)
        p.a.vault.putMeta(GroupV2MetaKeys.inviteKey(pendingGid, cid), invite1())
        p.a.vault.putMeta(GroupV2MetaKeys.inviteKey(declinedGid, cid), declined1())
        assertFirstRunProves(p, expectRemoved = 1)
        assertNull(p.a.vault.inner.meta[GroupV2MetaKeys.inviteKey(pendingGid, cid)], "2.0's unanswered invite is removed")
        assertEquals(declined1(), p.a.vault.inner.meta[GroupV2MetaKeys.inviteKey(declinedGid, cid)], "a decline tombstone stays")
    }

    @Test
    fun aNotProvenRun_namesTheFailedCheck_withAFixedWord() {
        if (!up()) return
        val p = oldPair(); addRelayGroup20(p.a.vault, creator = false)
        // The group's delete fails this time: not proven, the dialog count is kept, and the next
        // unlock finishes the removal without counting the group twice.
        val failing = object : VaultDatabase by p.a.vault {
            override fun deleteGroup(groupId: String) = throw IllegalStateException("x")
        }
        val out = V3FirstUnlock.run(failing)
        assertFalse(out.proven)
        assertEquals(1, out.removedGroups)
        assertEquals("group-delete", V3FirstUnlock.NotProvenReason.GROUP_DELETE.word)
        assertTrue(V3FirstUnlock.NotProvenReason.entries.all { r -> r.word.all { it in 'a'..'z' || it == '-' } }, "words only")
        val next = V3FirstUnlock.run(p.a.vault)
        assertTrue(next.proven); assertEquals(1, next.removedGroups)
        assertTrue(p.a.vault.inner.meta.keys.none { relayGid in it })
    }

    // --- the 2.0 group inbox ------------------------------------------------------------------

    private val grpA = "J".repeat(32)          // A's own (inbound) group inbox = B's outbound-grp
    private val grpB = "K".repeat(32)          // B's own (inbound) group inbox = A's outbound-grp
    private val grpCapA = "L".repeat(43)
    private val grpCapB = "N".repeat(43)

    /** What 2.0 kept for the third pairwise inbox on both phones: both rows, a pending rotation marker, the backfill throttle. */
    private fun addOldGroupInbox(p: OldPair) {
        fun add(s: Side, own: String, ownCap: String, peer: String, peerCap: String) {
            s.vault.inner.inboxes.add(InboxIdRecord(own, cid, 1L, Long.MAX_VALUE, MessageManager.DIR_INBOUND_GRP, ownCap))
            s.vault.inner.inboxes.add(InboxIdRecord(peer, cid, 1L, Long.MAX_VALUE, MessageManager.DIR_OUTBOUND_GRP, peerCap))
            s.vault.inner.meta[MessageManager.capPendingKey(cid, MessageManager.DIR_INBOUND_GRP)] = "P".repeat(43)
            s.vault.inner.meta[V3OldData.groupInboxBackfillKey(cid)] = "1|1"
        }
        add(p.a, grpA, grpCapA, grpB, grpCapB)
        add(p.b, grpB, grpCapB, grpA, grpCapA)
    }

    private fun grpRows(s: Side) = s.vault.inner.inboxes.filter {
        it.direction == MessageManager.DIR_INBOUND_GRP || it.direction == MessageManager.DIR_OUTBOUND_GRP
    }

    private fun assertGroupInboxRemoved(s: Side, own: String, ownCap: String, peer: String) {
        assertTrue(grpRows(s).isEmpty(), "both group rows are removed")
        assertNull(s.vault.inner.meta[MessageManager.capPendingKey(cid, MessageManager.DIR_INBOUND_GRP)])
        assertNull(s.vault.inner.meta[V3OldData.groupInboxBackfillKey(cid)])
        val purge = assertNotNull(s.vault.inner.meta[RelayPurgeQueue.key(own)], "our own group inbox is queued for the relay delete")
        assertEquals(ownCap, purge.substringAfter('|'))
        assertNull(s.vault.inner.meta[RelayPurgeQueue.key(peer)], "the peer's inbox is the peer's to delete")
        assertEquals(4, s.vault.inner.inboxes.count { it.contactId == cid }, "the two pairs stay")
    }

    /**
     * Everything a session does that could name an inbox, on [s] logging through [log]: a
     * drain, the control sweep, the contact dot, a non-announce sealed control kind, a reset
     * of relay access (read-cap rotation) and the push registrations exactly as the platforms
     * send them (`inboxesNeedingRegistration(allPushableInboxes(…))` → `PushRegistration.register`).
     */
    private fun busySession(s: Side, log: UrlLogRelay) {
        s.drain(); s.sweep(); s.gm.contactUnreadSweep()
        assertTrue(s.mm.sendDirectControl(cid, MessageManager.CONTROL_KIND_PLEVEL, "{}"), "a sealed control kind leaves")
        s.mm.resetRelayAccess(cid)
        val refs = inboxesNeedingRegistration(allPushableInboxes(s.db), emptySet())
        assertEquals(2, refs.size, "the text and control inbox only")
        for (r in refs) PushRegistration.register(log, "http://relay.test", r.inboxId, r.readCap, "ab".repeat(32), "sandbox")
        assertEquals(2, log.calls.count { it.method == "PUT" && it.url.endsWith("/push") })
    }

    private fun assertNamesNoOldGroupInbox(log: UrlLogRelay, own: String, peer: String) {
        assertTrue(log.callsNaming(peer).isEmpty(), "never the peer's old group inbox: ${log.callsNaming(peer).map { it.method }}")
        assertTrue(log.callsNaming(own).all { it.method == "DELETE" }, "our own only in the queued delete: ${log.callsNaming(own).map { it.method }}")
    }

    @Test
    fun theFirstUnlock_removesTheOldGroupInbox_queuesOurOwnForTheRelay_andTheContactWorks_whileOnlyOneSideRanIt() {
        if (!up()) return
        val p = oldPair(); addOldGroupInbox(p)
        // A updates first: its rows go, the relay delete of its own inbox is written ahead.
        assertTrue(V3FirstUnlock.run(p.a.vault).proven)
        assertGroupInboxRemoved(p.a, grpA, grpCapA, grpB)
        assertEquals(2, grpRows(p.b).size, "B (not updated) keeps what 2.0 wrote")
        // A's session: the queue runs, nothing else names a group inbox.
        val logA = UrlLogRelay(p.relay)
        val a = Side(p.a.vault, logA)
        assertEquals(1, a.mm.runQueuedRelayPurges())
        assertNull(p.a.vault.inner.meta[RelayPurgeQueue.key(grpA)], "settled once the relay answered")
        assertEquals(listOf(grpA), p.relay.deletes)
        a.drain(); a.sweep()
        // B updates later; the pair completes and talks.
        assertTrue(V3FirstUnlock.run(p.b.vault).proven)
        assertGroupInboxRemoved(p.b, grpB, grpCapB, grpA)
        val logB = UrlLogRelay(p.relay)
        val b = Side(p.b.vault, logB)
        assertEquals(1, b.mm.runQueuedRelayPurges())
        rounds(a, b, p.relay)
        assertUpgradedAndReady(a, p.ss); assertUpgradedAndReady(b, p.ss)
        assertTextBothWays(a, b, p.relay)
        busySession(a, logA); busySession(b, logB)
        rounds(a, b, p.relay, 2)
        assertNamesNoOldGroupInbox(logA, grpA, grpB)
        assertNamesNoOldGroupInbox(logB, grpB, grpA)
    }

    /** A vault whose [deleteInboxRow] fails, with real rollback (a throw restores rows and keys). */
    private class RowDeleteFails(val base: V3TestVault) : VaultDatabase by base {
        override fun deleteInboxRow(contactId: String, direction: String, inboxId: String) = throw IllegalStateException("x")
        override fun withTransaction(block: () -> Unit) {
            val i = base.inner
            val meta = HashMap(i.meta); val inboxes = ArrayList(i.inboxes)
            try { block() } catch (t: Throwable) {
                i.meta.clear(); i.meta.putAll(meta); i.inboxes.clear(); i.inboxes.addAll(inboxes)
                throw t
            }
        }
    }

    @Test
    fun aFailedRowDelete_neverFailsTheUnlock_queuesNothing_theRowsAreNeverUsed_andTheContactDeleteRemovesThem() {
        if (!up()) return
        val p = oldPair(); addOldGroupInbox(p)
        val out = V3FirstUnlock.run(RowDeleteFails(p.a.vault))
        assertTrue(out.proven, "an inert row never fails the first unlock")
        assertEquals(V3FirstUnlock.MARKER_DONE, p.a.vault.inner.meta[V3FirstUnlock.MARKER_KEY])
        assertEquals(2, grpRows(p.a).size, "rolled back: left for the contact delete")
        assertNull(p.a.vault.inner.meta[RelayPurgeQueue.key(grpA)], "rolled back with the rows: nothing queued")
        // Done is done: the next unlock does not try again.
        assertTrue(V3FirstUnlock.run(p.a.vault).proven)
        assertEquals(2, grpRows(p.a).size)
        val logA = UrlLogRelay(p.relay)
        val a = Side(p.a.vault, logA)
        assertTrue(V3FirstUnlock.run(p.b.vault).proven)
        val b = Side(p.b.vault, p.relay)
        assertEquals(0, a.mm.runQueuedRelayPurges())
        rounds(a, b, p.relay)
        assertUpgradedAndReady(a, p.ss)
        assertTextBothWays(a, b, p.relay)
        busySession(a, logA)
        assertTrue(logA.callsNaming(grpA).isEmpty() && logA.callsNaming(grpB).isEmpty(), "the leftover rows are never used")
        // The contact delete removes what the clean-up left, and deletes our own inbox on the relay.
        assertTrue(deleteContactAndPurgeRelay(p.a.vault, a.mm, cid))
        assertTrue(p.a.vault.inner.inboxes.none { it.contactId == cid })
        assertTrue(logA.callsNaming(grpA).single().method == "DELETE")
        assertTrue(logA.callsNaming(grpB).isEmpty())
    }

    @Test
    fun aRefusedRelayDelete_staysQueued_andBlocksNothing() {
        if (!up()) return
        val p = oldPair(); addOldGroupInbox(p)
        assertTrue(V3FirstUnlock.run(p.a.vault).proven)
        assertTrue(V3FirstUnlock.run(p.b.vault).proven)
        val refusing = object : RelayHttp by p.relay {
            override fun delete(url: String, headers: Map<String, String>, timeoutSeconds: Int) = HttpResult(500, "", false)
        }
        val a = Side(p.a.vault, refusing)
        assertEquals(0, a.mm.runQueuedRelayPurges())
        assertNotNull(p.a.vault.inner.meta[RelayPurgeQueue.key(grpA)], "kept for a later sweep")
        val b = Side(p.b.vault, p.relay)
        rounds(a, b, p.relay)
        assertUpgradedAndReady(a, p.ss)
        assertTextBothWays(a, b, p.relay)
        // Past its lifetime the entry is dropped without a request.
        assertEquals(0, a.mm.runQueuedRelayPurges(nowMs = currentTimeMillis() + RelayPurgeQueue.LIFETIME_MS + 1))
        assertNull(p.a.vault.inner.meta[RelayPurgeQueue.key(grpA)])
    }

    /** Two own group rows for one contact (a superseded 2.0 row): both are queued, both removed. */
    @Test
    fun twoOwnGroupRows_areBothQueuedWithTheirCaps_andBothRemoved() {
        if (!up()) return
        val p = oldPair(); addOldGroupInbox(p)
        val older = "M".repeat(32); val olderCap = "O".repeat(43)
        p.a.vault.inner.inboxes.add(InboxIdRecord(older, cid, 0L, Long.MAX_VALUE, MessageManager.DIR_INBOUND_GRP, olderCap))
        assertTrue(V3FirstUnlock.run(p.a.vault).proven)
        assertGroupInboxRemoved(p.a, grpA, grpCapA, grpB)
        assertEquals(olderCap, p.a.vault.inner.meta[RelayPurgeQueue.key(older)]?.substringAfter('|'))
    }

    /** A read that returns only one of the two own rows: only that one is queued and removed; the other stays whole. */
    @Test
    fun aShortRead_removesOnlyWhatItQueued_neverAnOwnRowWithoutItsRelayDelete() {
        if (!up()) return
        val p = oldPair(); addOldGroupInbox(p)
        val hidden = "M".repeat(32); val hiddenCap = "O".repeat(43)
        p.a.vault.inner.inboxes.add(InboxIdRecord(hidden, cid, 0L, Long.MAX_VALUE, MessageManager.DIR_INBOUND_GRP, hiddenCap))
        val shortReads = object : VaultDatabase by p.a.vault {
            override fun getAllInboxIds(): List<InboxIdRecord> = p.a.vault.getAllInboxIds().filter { it.inboxId != hidden }
        }
        assertTrue(V3FirstUnlock.run(shortReads).proven)
        assertNotNull(p.a.vault.inner.meta[RelayPurgeQueue.key(grpA)])
        assertTrue(grpRows(p.a).none { it.inboxId == grpA || it.inboxId == grpB }, "what was read is removed")
        assertEquals(listOf(hidden), grpRows(p.a).map { it.inboxId }, "the unread own row stays")
        assertNull(p.a.vault.inner.meta[RelayPurgeQueue.key(hidden)], "and nothing was queued for it")
        // It goes with the contact, relay delete included.
        val log = UrlLogRelay(p.relay)
        assertTrue(deleteContactAndPurgeRelay(p.a.vault, MessageManager(p.a.vault, "http://relay.test", log), cid))
        assertTrue(p.a.vault.inner.inboxes.none { it.contactId == cid })
    }

    // --- keys 3.0 no longer uses ------------------------------------------------------------

    /** A vault whose delete of a retired key fails (the keys the group removal deletes excepted). */
    private class RetiredDeleteFails(val base: V3TestVault) : VaultDatabase by base {
        val retired = retiredRatchetMetaKeysForContact(V3Messaging.CID).filterNot { it.startsWith(V3OldData.UNREAD_MARKER_PREFIX) }.toSet()
        override fun deleteMeta(key: String) {
            if (key in retired) throw IllegalStateException("delete failed")
            base.deleteMeta(key)
        }
    }

    @Test
    fun retiredKeys_areAllOnThePurgeList() {
        val purge = ratchetMetaKeysForContact(cid).toSet()
        val retired = retiredRatchetMetaKeysForContact(cid)
        assertTrue(retired.isNotEmpty())
        for (k in retired) assertTrue(k in purge, "$k is on the purge list")
    }

    @Test
    fun theFirstUnlock_removesEveryRetiredKeyOfAnUpgradedContact_andTheContactStillTalks() {
        if (!up()) return
        val p = oldPair()
        val retired = retiredRatchetMetaKeysForContact(cid)
        for (s in listOf(p.a, p.b)) for (k in retired) s.vault.inner.meta[k] = "1"
        for (s in listOf(p.a, p.b)) {
            assertTrue(V3FirstUnlock.run(s.vault).proven)
            for (k in retired) assertNull(s.vault.inner.meta[k], "$k removed")
            s.newSession()
        }
        rounds(p.a, p.b, p.relay)
        for (s in listOf(p.a, p.b)) assertUpgradedAndReady(s, p.ss)
        assertTextBothWays(p.a, p.b, p.relay)
        // Nothing of the conversation writes a retired key again.
        for (s in listOf(p.a, p.b)) for (k in retired) assertNull(s.vault.inner.meta[k], "$k not written again")
    }

    @Test
    fun aFailedDeleteOfARetiredKey_neitherFailsNorBlocksTheUpgrade() {
        if (!up()) return
        val p = oldPair(wrapA = { RetiredDeleteFails(it) })
        val retired = (p.a.db as RetiredDeleteFails).retired
        for (k in retired) p.a.vault.inner.meta[k] = "1"
        val out = V3FirstUnlock.run(p.a.db)
        assertTrue(out.proven, "proven although the deletes failed")
        assertEquals(V3FirstUnlock.MARKER_DONE, p.a.vault.inner.meta[V3FirstUnlock.MARKER_KEY])
        for (k in retired) assertEquals("1", p.a.vault.inner.meta[k], "left for the contact delete")
        assertTrue(V3FirstUnlock.run(p.b.vault).proven)
        for (s in listOf(p.a, p.b)) s.newSession()
        rounds(p.a, p.b, p.relay)
        for (s in listOf(p.a, p.b)) assertUpgradedAndReady(s, p.ss)
        assertTextBothWays(p.a, p.b, p.relay)
        // The contact delete removes them (the purge list).
        p.a.vault.deleteContact(cid)
        for (k in retired) assertNull(p.a.vault.inner.meta[k])
    }
}
