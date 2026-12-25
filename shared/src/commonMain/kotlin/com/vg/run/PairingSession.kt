package com.vg.run

// ---------------------------------------------------------------------------
// One add-contact pairing session, shared by both platforms
// (docs/ratchet-bootstrap-plan.md §4.1, §3.5, §6).
//
// The platforms keep what is genuinely platform state — the inbox mint, the wizard
// steps, the camera, the "waiting for the peer's announce" loop — and route every
// pairing DECISION through here: the secret half, the one-time key, both code
// shapes, the parse of the peer's code, and the save. That is what keeps Android
// and iOS from diverging on the trust boundary and on the v3 decision rule:
//
//   v3 iff the PEER's code carries a well-formed `ek` (parse enforces "well-formed").
//
// Since 3.0 every code also carries `h`, the hash of the session's first ML-KEM-768 key,
// and every pairing saved here is born on the RAT2 ratchet (PairingVault). A code without
// `h` does not parse.
//
// Both sides apply the same rule to each other's code, and a session always shows
// its own `ek`, so two sessions pair v3. A peer code WITHOUT `ek` (an older build, or
// a code with the key stripped) is refused at the save since the older-pairing sunset
// (owner order 2026-12-09): this build never makes an older pairing. The older build
// may still save its side (it ignores our `ek`); it then holds a contact that never
// hears from us.
//
// Lifetime: ONE session = ONE secret half + ONE one-time keypair, generated here in
// Kotlin and never persisted before the save. The owner keeps the session across a
// configuration change (Android: AddContactSessionViewModel; iOS: the AddContactView
// session) and calls [end] on a real leave. After [end] nothing is usable: every
// accessor answers null / throws — never zeroed bytes as key material.
// ---------------------------------------------------------------------------

/**
 * The one-time X25519 keypair of one pairing session (plan §4.1 "Key holder").
 *
 *  - The canonical private key lives only here, in Kotlin memory. It is handed to the
 *    bootstrap exactly once ([takePrivateKeyForSave]); the bootstrap wipes it.
 *  - The public key is cached separately ([publicKeyB64Url]), because the scan-first
 *    side shows its full code AFTER its save, when the private key is already gone.
 *  - [wipe] makes the holder unusable: the private key is zeroed and every accessor
 *    answers null. Never an all-zero scalar — a consumed or wiped holder cannot be
 *    used for a pairing (and the bootstrap refuses a zero scalar as a backstop).
 */
class PairingKeyHolder private constructor(
    private var priv: ByteArray?,
    private var pub: ByteArray?,
    // The session's first ML-KEM-768 key (build spec 3.2): the 64-byte seed and the
    // encapsulation key. Same lifetime and wipe points as [priv]: made at session start,
    // handed to the save once ([takeKemForSave]), wiped by [wipe]. Null when the platform
    // refused the key generation: no code is shown and no save can run.
    private var kemSeed: ByteArray?,
    private var kemPk: ByteArray?,
    // SHA-256 of [kemPk], the code's `"h"`; cached like [pub], because the scan-first side
    // shows its full code after its save.
    private var kemHash: ByteArray?,
) {

    /** True while the private key has neither been used for a save nor wiped. */
    val canSave: Boolean get() = priv != null && kemSeed != null

    /** Our public key as `"ek"` text, or null after [wipe]. Still available after a save. */
    fun publicKeyB64Url(): String? = pub?.let { encodeBase64Url(it) }

    /** Our `"h"` text, or null after [wipe] (or when no ML-KEM key could be made). Still available after a save. */
    fun kemPkHashB64Url(): String? = kemHash?.let { encodeBase64Url(it) }

    /**
     * Hands the ML-KEM seed and key to the save (which consumes the seed on every path)
     * and forgets them. Null if already taken, wiped or never made.
     */
    internal fun takeKemForSave(): Pair<ByteArray, ByteArray>? {
        val seed = kemSeed ?: return null
        val pk = kemPk ?: return null
        kemSeed = null
        kemPk = null
        return seed to pk
    }

    /**
     * Hands the private key to the bootstrap (which wipes it) and forgets it. Null if
     * already taken or wiped — the caller must then refuse to pair, never retry with
     * zeroed bytes.
     */
    internal fun takePrivateKeyForSave(): ByteArray? {
        val k = priv ?: return null
        priv = null
        return k
    }

    /** Idempotent. Zeroes the private key (if still held) and drops the public one. */
    fun wipe() {
        priv?.secureWipe()
        priv = null
        pub = null
        kemSeed?.secureWipe()
        kemSeed = null
        kemPk = null
        kemHash = null
    }

    companion object {
        /** A fresh one-time keypair and a fresh first ML-KEM key. */
        fun generate(): PairingKeyHolder {
            val kp = x25519GenerateKeypair()
            val kem = mlKem768KeyGen() as? MlKem768KeyGenResult.Generated
            if (kem == null) platformLogError("PairingSession", "ML-KEM key generation refused — no pairing code")
            return PairingKeyHolder(
                kp.privateKey, kp.publicKey.copyOf(),
                kem?.seed, kem?.encapsulationKey, kem?.let { sha256(it.encapsulationKey) },
            )
        }
    }
}

/** What a [PairingSession.save] did — the small set of outcomes the UI switches on. */
enum class PairingSaveOutcome {
    /** Saved with the one-time bootstrap (the peer's code carried `ek`). */
    SAVED_V3,
    /**
     * Nothing was saved and nothing spent: the peer's code carries no one-time key or no 3.0
     * key hash (its app is older, or a field was stripped). The session is still usable: a
     * code with both completes it.
     */
    OLDER_REFUSED,
    /** The peer's code is unusable (the existing "invalid code" surface). */
    INVALID_CODE,
    /** One of the peer's inbox ids is already owned here (the existing inbox-in-use surface). */
    INBOX_IN_USE,
    /** Nothing was saved and this session cannot complete — show "start again" and begin a new session. */
    START_AGAIN,
}

/**
 * The shared pairing session. Not thread-safe: the owner calls it from one thread
 * (the UI thread / a single IO coroutine), as both platforms do today.
 */
class PairingSession private constructor(
    private var half: ByteArray?,
    private val keys: PairingKeyHolder,
) {
    /** True until [end]. */
    val isActive: Boolean get() = half != null

    /**
     * Our 32-byte secret half — the SESSION'S OWN array (no copy), so the platform's
     * aliases (Android passes it into MintState.Ready and the scan/paste children) are
     * all cleared by [end]'s in-place wipe. Throws after [end]: a wiped half is never
     * handed out as key material.
     */
    fun mySecretHalf(): ByteArray = checkNotNull(half) { "pairing session used after end" }

    /** Standard base64 of our half (the `secret` field), or null after [end]. */
    fun mySecretB64(): String? = half?.let { encodeBase64(it) }

    /** Our one-time public key (`ek`), or null after [end]. */
    fun myEphemeralPubB64Url(): String? = keys.publicKeyB64Url()

    /** The instant, secret-only code (shown before the mint lands). Null after [end]. */
    fun secretOnlyCode(): String? {
        val s = mySecretB64() ?: return null
        val ek = keys.publicKeyB64Url() ?: return null
        val h = keys.kemPkHashB64Url() ?: return null
        return PairingPayload.buildSecretOnlyV3(s, ek, h)
    }

    /** The full code (also the debug paste code). Null after [end]. */
    fun fullCode(
        inboxId: String,
        writeCap: String,
        ctlInboxId: String,
        ctlWriteCap: String,
    ): String? {
        val s = mySecretB64() ?: return null
        val ek = keys.publicKeyB64Url() ?: return null
        val h = keys.kemPkHashB64Url() ?: return null
        return PairingPayload.buildFullV3(inboxId, writeCap, ctlInboxId, ctlWriteCap, s, ek, h)
    }

    /**
     * Parse + validate the peer's scanned / pasted code against THIS session (echo of
     * our secret half, our inbox, our one-time key). Null = invalid code. [requireFull]
     * rejects a secret-only code (the paste path).
     */
    fun parsePeerCode(raw: String, myInboxId: String?, requireFull: Boolean): PairingScan? {
        val s = mySecretB64() ?: return null
        return PairingPayload.parse(raw, myInboxId, s, requireFull, keys.publicKeyB64Url(), keys.kemPkHashB64Url())
    }

    /**
     * Saves the contact for the peer's code [peer] through the v3 transaction
     * ([PairingVault.savePairedContactV3]) — only when [peer] carries `ek` and the 3.0 `h`.
     * A peer code without either is refused ([PairingSaveOutcome.OLDER_REFUSED]) before anything is
     * written or spent (older-pairing sunset, owner order 2026-12-09): no path through
     * here makes an older contact, in either scan order (the pending side and the
     * scan-back side each save from the OTHER phone's code). Call it once per session,
     * after the peer's code was scanned / pasted and our mint is ready.
     *
     * Never throws. The peer's half and the derived pairing secret are wiped here; our
     * half and the parsed [peer] stay the caller's. A v3 save consumes the one-time
     * private key whatever the outcome — also INBOX_IN_USE and a failed write — so a
     * second save in this session answers START_AGAIN (never a zero-scalar pairing) and
     * both people start the pairing again. A refused save consumes nothing.
     */
    fun save(
        vault: VaultDatabase,
        contactId: String,
        peer: PairingScan,
        myInboxId: String,
        myReadCap: String,
        myCtlInboxId: String,
        myCtlReadCap: String,
        alias: String,
        mnemonic: String = "",
    ): PairingSaveOutcome {
        val mine = half ?: return PairingSaveOutcome.START_AGAIN
        // Older-pairing sunset: a code without the one-time key is refused BEFORE anything is
        // decoded, derived, written or spent (the one-time key stays for a code that has one).
        val ekB64 = peer.ephemeralPubB64 ?: return PairingSaveOutcome.OLDER_REFUSED
        // 3.0: a code without the ML-KEM key hash comes from a 2.0 app — the same
        // older-version answer, before anything is spent (parse already checked a present one).
        val peerKemHashB64 = peer.kemPkHashB64 ?: return PairingSaveOutcome.OLDER_REFUSED
        val peerKemHash = PairingPayload.decodeEphemeralKey(peerKemHashB64) ?: return PairingSaveOutcome.INVALID_CODE
        // Our ML-KEM key is checked BEFORE the one-time X25519 key is taken, so a session
        // without one spends nothing; both are then consumed by the save on every path.
        if (!keys.canSave) return PairingSaveOutcome.START_AGAIN
        val peerHalf = try { decodeBase64(peer.secretB64) } catch (_: Exception) { return PairingSaveOutcome.INVALID_CODE }
        var pairingSecret: ByteArray? = null
        try {
            if (peerHalf.size != 32) return PairingSaveOutcome.INVALID_CODE
            val ss = deriveSharedSecret(mine, peerHalf)
            pairingSecret = ss
            val peerEk = PairingPayload.decodeEphemeralKey(ekB64) ?: return PairingSaveOutcome.INVALID_CODE
            val kem = keys.takeKemForSave() ?: return PairingSaveOutcome.START_AGAIN
            val priv = keys.takePrivateKeyForSave() ?: run {
                kem.first.secureWipe()
                return PairingSaveOutcome.START_AGAIN
            }
            val r = PairingVault.savePairedContactV3(
                vault = vault, contactId = contactId, pairingSecretFromHalves = ss,
                myEphemeralPriv = priv, peerEphemeralPub = peerEk,
                // The RAT2 birth (build spec 3.2): our first ML-KEM key (the seed is
                // consumed by the save on every path) and the peer's `h`.
                myKemSeed = kem.first, myKemPk = kem.second, peerKemPkHash = peerKemHash,
                mySecretHalf = mine, peerSecretHalf = peerHalf,
                peerInboxId = peer.inboxId, peerWriteCap = peer.writeCap,
                peerCtlInboxId = peer.ctlInboxId, peerCtlWriteCap = peer.ctlWriteCap,
                myInboxId = myInboxId, myReadCap = myReadCap,
                myCtlInboxId = myCtlInboxId, myCtlReadCap = myCtlReadCap,
                alias = alias, mnemonic = mnemonic,
            )
            val outcome = outcomeOf(r)
            // Contract 6.3: a contact was gained — the relay groups send their contact tags again.
            if (outcome == PairingSaveOutcome.SAVED_V3) GroupV2ContactGain.mark(vault)
            return outcome
        } finally {
            peerHalf.secureWipe()
            pairingSecret?.secureWipe()
        }
    }

    /** A real leave: zero the half and the one-time key. Idempotent; nothing usable afterwards. */
    fun end() {
        half?.secureWipe()
        half = null
        keys.wipe()
    }

    companion object {
        /** A new session: a fresh 32-byte secret half and a fresh one-time keypair. */
        fun start(): PairingSession = PairingSession(generateSecureRandom(32), PairingKeyHolder.generate())

        /** The UI outcome of a v3 save result. Exposed for tests. */
        internal fun outcomeOf(r: PairingVault.V3SaveResult): PairingSaveOutcome = when (r) {
            is PairingVault.V3SaveResult.Saved -> PairingSaveOutcome.SAVED_V3
            is PairingVault.V3SaveResult.InboxInUse -> PairingSaveOutcome.INBOX_IN_USE
            is PairingVault.V3SaveResult.Refused -> when (r.reason) {
                // The PEER's key is unusable: the code is the problem.
                PairingVault.V3Refusal.MALFORMED_INPUT,
                PairingVault.V3Refusal.REFLECTED_PEER_KEY,
                PairingVault.V3Refusal.LOW_ORDER_PEER_KEY -> PairingSaveOutcome.INVALID_CODE
                // OUR side cannot complete (spent key, platform failure).
                PairingVault.V3Refusal.SPENT_EPHEMERAL_KEY,
                PairingVault.V3Refusal.KEY_AGREEMENT_FAILED -> PairingSaveOutcome.START_AGAIN
            }
            is PairingVault.V3SaveResult.IdenticalSecretHalves -> PairingSaveOutcome.INVALID_CODE
            is PairingVault.V3SaveResult.WriteFailed -> PairingSaveOutcome.START_AGAIN
        }
    }
}
