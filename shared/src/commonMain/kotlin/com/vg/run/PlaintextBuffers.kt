package com.vg.run

// K-06: message text as BYTES lives in two arrays on each side of the AEAD — the encoded text and
// its padded form. These helpers are the only way the 1:1 and older-group paths make them, so each
// array is zeroed the moment its one use is over, also when that use throws.
//
// What this cannot reach: the text as a String (the composer, the bubble, the envelope JSON) is
// immutable and stays in RAM until the collector takes it, and so do copies the platform's
// crypto library makes of its input.

/** Runs [block] on the padded bytes of [text]; both byte forms are zeroed when it returns or throws. */
internal inline fun <T> withPaddedText(text: String, block: (ByteArray) -> T): T {
    val encoded = text.encodeToByteArray()
    val padded = try { padMessage(encoded) } finally { encoded.secureWipe() }
    return try { block(padded) } finally { padded.secureWipe() }
}

/** The text inside [padded], or null when the padding is not valid. [padded] is zeroed either way. */
internal fun openPaddedText(padded: ByteArray): String? = try {
    val plain = unpadMessage(padded)
    try { plain.decodeToString() } finally { plain.secureWipe() }
} catch (_: Exception) {
    null
} finally {
    padded.secureWipe()
}

/**
 * Runs [block] for each opened buffer with its index and text (null: bad padding). Each buffer is
 * zeroed as it is read, and those not reached are zeroed when [block] throws.
 */
internal inline fun forEachOpenedText(buffers: List<ByteArray?>, block: (index: Int, text: String?) -> Unit) {
    try {
        for ((index, padded) in buffers.withIndex()) if (padded != null) block(index, openPaddedText(padded))
    } finally {
        buffers.forEach { it?.secureWipe() }
    }
}

/** Size of [text] in UTF-8; the encoded bytes are zeroed. */
internal fun utf8SizeOf(text: String): Int {
    val encoded = text.encodeToByteArray()
    return encoded.size.also { encoded.secureWipe() }
}
