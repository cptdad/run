package com.vg.run

/** Android always has an ML-KEM implementation: a refusal there is a failure, never a skip. */
internal actual fun mlKemMayBeAbsentHere(): Boolean = false
