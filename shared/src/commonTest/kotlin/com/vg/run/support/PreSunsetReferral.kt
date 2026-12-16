package com.vg.run

/**
 * A [ReferralManager] that finalizes an introduction WITHOUT the one-time key exchange the way
 * a build before the older-pairing sunset (2026-12-09) did: it commits an OLDER (legacy)
 * contact instead of refusing. For the general referral suites, which were written before the
 * sunset and drive the handshake with hand-built accepts that carry no `bv`; what they pin
 * (stash, TTL, guards, inbox rows, group pair, persistence) is the same code either way. The
 * refusal itself is pinned by `OlderPairingSunsetTest` and `ReferralBootstrapV3Test`.
 * Set at construction, so it also holds for the rehydrate-time finalize.
 */
internal fun preSunsetReferralManager(vault: VaultDatabase, messageManager: () -> MessageManager?): ReferralManager =
    ReferralManager(vault, true, messageManager)
