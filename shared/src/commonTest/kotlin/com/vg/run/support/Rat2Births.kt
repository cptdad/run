package com.vg.run

/**
 * Test harnesses that provision their contact rows by hand (fixed inbox ids, a decorated
 * vault) become a 3.0 contact here: the same derivation as the QR pairing
 * ([RatchetBootstrapV3.bootstrap] + [DoubleRatchet.adoptRat2Pairing]) and the same birth
 * writes as [PairingVault.savePairedContactV3] (state, role bit, dr-* markers, the 13.5
 * row mark, announce confirmed), on rows that already exist. The contact row gets the
 * bootstrap's row secret and `ratchetBootstrapV3 = true`.
 */
internal object Rat2Births {

    /** [va] holds the contact as [cidA], [vb] as [cidB]; both rows must exist. */
    fun adopt(va: VaultDatabase, vb: VaultDatabase, cidA: String, cidB: String = cidA) {
        val halfA = generateSecureRandom(32); val halfB = generateSecureRandom(32)
        val eA = x25519GenerateKeypair(); val eB = x25519GenerateKeypair()
        val kA = Rat2Fixture.kemKey(); val kB = Rat2Fixture.kemKey()
        val ss = deriveSharedSecret(halfA, halfB)
        fun birth(v: VaultDatabase, cid: String, priv: ByteArray, peerPub: ByteArray, mine: ByteArray, peer: ByteArray,
                  myKem: MlKem768KeyGenResult.Generated, peerKemPk: ByteArray) {
            val first = checkNotNull(ratchetRoleOrderBit(mine, peer))
            val ready = RatchetBootstrapV3.bootstrap(priv, peerPub, ss.copyOf(), first) as RatchetBootstrapV3.Result.Ready
            check(ready.ratchet.adoptRat2Pairing(myKem.seed.copyOf(), myKem.encapsulationKey, sha256(peerKemPk)) === Rat2BirthResult.Done)
            val row = checkNotNull(v.getContact(cid)) { "the harness row must exist" }
            v.insertContact(row.copy(sharedSecret = ready.pairingSecret.copyOf(), ratchetBootstrapV3 = true))
            PairingVault.writeV3RatchetStateInTxn(v, cid, ready.ratchet.serialize())
            v.putMeta(V3FirstUnlock.rowMarkKey(cid), "1")
            if (v.getInboxIdForContact(cid, "outbound") != null) v.putMeta(MessageManager.drAnnounceConfirmedKey(cid), "1")
            ready.wipe()
        }
        birth(va, cidA, eA.privateKey, eB.publicKey, halfA, halfB, kA, kB.encapsulationKey)
        birth(vb, cidB, eB.privateKey, eA.publicKey, halfB, halfA, kB, kA.encapsulationKey)
    }

    /**
     * One phone's side only, for tests that run no peer: [cid]'s row (it must exist)
     * becomes a 3.0 contact holding one side of a RAT2 QR pairing already content-ready
     * both ways, with the birth writes of [PairingVault.savePairedContactV3]. Returns the
     * other side's state (what the peer would hold), for a test that opens what was sent.
     */
    fun makeReady(v: VaultDatabase, cid: String): DoubleRatchet {
        val p = Rat2Fixture.qr()
        val net = Rat2Net(p.alice, p.bob)
        net.pass(p.alice, Rat2MessageClass.ANNOUNCE)
        net.settle()
        check(net.contentReadyBothWays())
        val row = checkNotNull(v.getContact(cid)) { "the harness row must exist" }
        v.insertContact(row.copy(ratchetBootstrapV3 = true))
        PairingVault.writeV3RatchetStateInTxn(v, cid, p.alice.serialize())
        v.putMeta(V3FirstUnlock.rowMarkKey(cid), "1")
        v.putMeta(MessageManager.drAnnounceConfirmedKey(cid), "1")
        return p.bob
    }

    /**
     * Both sides at once, with no network: [va]'s [cidA] and [vb]'s [cidB] (rows must
     * exist and hold the same secret) become the two sides of one RAT2 QR pairing already
     * content-ready both ways. For harnesses whose relay is scripted (nothing to settle over).
     */
    fun adoptReady(va: VaultDatabase, vb: VaultDatabase, cidA: String, cidB: String = cidA) {
        val p = Rat2Fixture.qr()
        val net = Rat2Net(p.alice, p.bob)
        net.pass(p.alice, Rat2MessageClass.ANNOUNCE)
        net.settle()
        check(net.contentReadyBothWays())
        for ((v, cid, state, first) in listOf(Quad(va, cidA, p.alice, true), Quad(vb, cidB, p.bob, false))) {
            val row = checkNotNull(v.getContact(cid)) { "the harness row must exist" }
            v.insertContact(row.copy(ratchetBootstrapV3 = true))
            PairingVault.writeV3RatchetStateInTxn(v, cid, state.serialize())
            v.putMeta(V3FirstUnlock.rowMarkKey(cid), "1")
            if (v.getInboxIdForContact(cid, "outbound") != null) v.putMeta(MessageManager.drAnnounceConfirmedKey(cid), "1")
        }
    }

    private data class Quad(val v: VaultDatabase, val cid: String, val state: DoubleRatchet, val first: Boolean)

    /** True once [v]'s stored state for [cid] can send content and owes no key message. */
    fun ready(v: VaultDatabase, cid: String): Boolean {
        val raw = v.getMeta(VaultRatchetStore.stateKey(cid, MessageManager.RATCHET_TEXT_CHANNEL)) ?: return false
        val s = DoubleRatchet.deserialize(decodeBase64(raw)).rat2Status() ?: return false
        return s.sendChainContentReady && !s.pendingKeyMessage
    }

    /**
     * Drains both sides (control, then text, as the app does) until both states are
     * content-ready: the opening key message, the answer and the confirmations all go from
     * the drains (run before the poll returns while this settles). Nothing of
     * the conversation is sent. Fails after [rounds].
     */
    fun settle(
        a: MessageManager, va: VaultDatabase, cidA: String,
        b: MessageManager, vb: VaultDatabase, cidB: String = cidA,
        rounds: Int = 8,
    ) {
        val launchers = a.rat2KeyLauncher to b.rat2KeyLauncher
        a.rat2KeyLauncher = { it() }; b.rat2KeyLauncher = { it() }
        try {
            repeat(rounds) {
                for ((m, cid) in listOf(a to cidA, b to cidB)) {
                    m.pollControlMessages(cid)
                    check(m.pollMessages(cid).isEmpty()) { "settle drained a text" }
                }
                if (ready(va, cidA) && ready(vb, cidB)) return
            }
            error("the RAT2 key exchange did not settle in $rounds rounds")
        } finally {
            a.rat2KeyLauncher = launchers.first; b.rat2KeyLauncher = launchers.second
        }
    }
}

/**
 * A QR pairing save ([PairingVault.savePairedContactV3]) with fresh halves, one-time keys
 * and ML-KEM keys, for tests about the rows it writes (the peer is never run).
 */
internal fun saveV3PairingRows(
    vault: VaultDatabase,
    contactId: String,
    peerInboxId: String?, peerWriteCap: String?,
    peerCtlInboxId: String?, peerCtlWriteCap: String?,
    myInboxId: String, myReadCap: String,
    myCtlInboxId: String, myCtlReadCap: String,
    alias: String,
): PairingVault.V3SaveResult {
    val mine = generateSecureRandom(32); val peer = generateSecureRandom(32)
    val e = x25519GenerateKeypair(); val peerE = x25519GenerateKeypair()
    val kem = Rat2Fixture.kemKey()
    return PairingVault.savePairedContactV3(
        vault = vault, contactId = contactId, pairingSecretFromHalves = deriveSharedSecret(mine, peer),
        myEphemeralPriv = e.privateKey, peerEphemeralPub = peerE.publicKey,
        mySecretHalf = mine, peerSecretHalf = peer,
        peerInboxId = peerInboxId, peerWriteCap = peerWriteCap,
        peerCtlInboxId = peerCtlInboxId, peerCtlWriteCap = peerCtlWriteCap,
        myInboxId = myInboxId, myReadCap = myReadCap, myCtlInboxId = myCtlInboxId, myCtlReadCap = myCtlReadCap,
        alias = alias,
        myKemSeed = kem.seed, myKemPk = kem.encapsulationKey,
        peerKemPkHash = sha256(Rat2Fixture.kemKey().encapsulationKey),
    )
}
