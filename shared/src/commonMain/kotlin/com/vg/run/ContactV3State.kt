package com.vg.run

/**
 * What the screens show for a 3.0 contact (build spec 3.0, section 14; the e2e contract in
 * e2e-tests/helpers/V3Contract.ts). Read from the contact's STORED RAT2 state by
 * [MessageManager.contactV3State]; a contact without one has no value (null).
 *
 * [birth] is exactly "qr", "introduction" or "upgrade" and never changes for the life of the
 * state. [ready]: this side may send content now (its current sending chain mixed a KEM
 * secret; the composer is enabled only then). [marked]: a RAT2 message of the peer has been
 * opened (always true for "qr" and "introduction", which are RAT2 from birth). [waiting]: an
 * upgraded contact whose peer has not answered on RAT2 yet (user sends are not made).
 * [settingUp]: the handshake window of a pairing, an introduction or a marked upgrade: the
 * state exists, is not ready, is not waiting, and the contact is not lost ("pair again").
 * It ends when the peer's first message is opened; it has no time bound (a peer that never
 * comes online leaves it set until the contact is deleted or paired again). Not part of
 * [debugString] (the e2e contract string is unchanged).
 */
data class ContactV3State(
    val birth: String,
    val ready: Boolean,
    val marked: Boolean,
    val waiting: Boolean,
    val settingUp: Boolean = false,
) {

    /** The "pair again in person" notice: every contact born by upgrade or introduction, never a QR pairing. */
    val needsInPersonPairing: Boolean get() = birth != BIRTH_QR

    /** `birth=qr|introduction|upgrade;ready=0|1;marked=0|1;waiting=0|1` (the e2e contract's state string). */
    fun debugString(): String =
        "birth=$birth;ready=${bit(ready)};marked=${bit(marked)};waiting=${bit(waiting)}"

    companion object {
        const val BIRTH_QR = "qr"
        const val BIRTH_INTRODUCTION = "introduction"
        const val BIRTH_UPGRADE = "upgrade"

        private fun bit(b: Boolean) = if (b) "1" else "0"

        /** The mapping from a stored state's RAT2 flags (pure). */
        internal fun of(status: Rat2Status): ContactV3State = ContactV3State(
            birth = when (status.birth) {
                Rat2Birth.QR_PAIRING -> BIRTH_QR
                Rat2Birth.INTRODUCTION -> BIRTH_INTRODUCTION
                Rat2Birth.UPGRADE -> BIRTH_UPGRADE
            },
            ready = status.sendChainContentReady && !status.unmarked,
            marked = !status.unmarked,
            waiting = status.birth == Rat2Birth.UPGRADE && status.unmarked,
        )
    }
}
