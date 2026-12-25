package com.vg.run

/** True while no Swift bridge is registered (the bare simulator test runner): the tests skip. */
internal actual fun mlKemMayBeAbsentHere(): Boolean = MlKemBridgeHolder.bridge == null
