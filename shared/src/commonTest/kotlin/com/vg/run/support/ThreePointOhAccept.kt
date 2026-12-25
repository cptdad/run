package com.vg.run

/**
 * Completes a hand-built referral accept to the 3.0 form: the sender's first ML-KEM-768 key
 * (`kp`) and the one-time key exchange (`bv`), both appended last. 3.0 refuses an accept
 * without either (an older app's), so the general referral suites, which build their accepts
 * by hand, finalize through this. [body] must end with its closing brace.
 */
internal fun threePointOhAccept(body: String): String {
    require(body.endsWith("}"))
    return body.dropLast(1) +
        ""","${ReferralManager.ACCEPT_KEM_FIELD}":${jsonEscapeString(encodeBase64(testAcceptKemKey))},"bv":"3"}"""
}

/** One valid ML-KEM-768 encapsulation key for every hand-built accept (only its shape matters). */
private val testAcceptKemKey: ByteArray by lazy {
    (mlKem768KeyGen() as MlKem768KeyGenResult.Generated).encapsulationKey
}

/** A hand-seeded `ref_p` record in the 3.0 form (the one-time key exchange and a real first ML-KEM key). */
internal fun threePointOhStoredAccept(
    introducer: String, peerAlias: String, privateKey: ByteArray, publicKey: ByteArray,
    minted: MintedInboxPair, sent: Boolean, attempts: Int, createdAt: Long,
    firstSeenAt: Long = createdAt,
): StoredAccept {
    val kem = mlKem768KeyGen() as MlKem768KeyGenResult.Generated
    return StoredAccept(
        introducer, peerAlias, privateKey, publicKey, minted, sent, attempts, createdAt,
        firstSeenAt = firstSeenAt, bootstrapV3 = true, kemSeed = kem.seed, kemPk = kem.encapsulationKey,
    )
}
