package com.vg.run

/**
 * Public entry points the two apps' 3.0 screens call (the shared members they reach are
 * `internal`). Nothing here carries a key or an identifier; both are debug-only in effect.
 */

/**
 * The e2e debug string of one group (`format=8;role=admin|member;chain=1|0;members=<n>`), or
 * null for an older-format or unknown group and in every release build.
 */
fun debugV3GroupStateString(groupManager: GroupManager, groupId: String): String? =
    if (isDebugBuild) groupManager.v2?.debugV3GroupState(groupId) else null

/**
 * Debug builds only: sets the e2e absence override of format-8 groups (launch argument
 * `--test-group-absence-ms=<ms>` on iOS, intent extra `TEST_GROUP_ABSENCE_MS` on Android).
 * [ms] <= 0 clears it. A no-op in a release build.
 */
fun setGroupAbsenceOverrideForTest(ms: Long) {
    if (!isDebugBuild) return
    GroupV3DebugKnobs.absenceOverrideMs = if (ms > 0L) ms else null
}

/**
 * Build spec 11.2: the 3.0 first-unlock sequence runs behind the session barrier. Its progress
 * line (`v3_first_unlock_progress`) shows only after it has run this long, so an ordinary or
 * quick unlock never flashes it. Both apps wait this long before drawing the line.
 */
const val V3_FIRST_UNLOCK_PROGRESS_DELAY_MS: Long = 1_000L

/**
 * The first-unlock progress line is shown: the sequence is running (never on an unlock whose
 * marker was already done: the flag is not raised then) and has run for at least
 * [V3_FIRST_UNLOCK_PROGRESS_DELAY_MS].
 */
fun v3FirstUnlockProgressShown(running: Boolean, runningForMs: Long): Boolean =
    running && runningForMs >= V3_FIRST_UNLOCK_PROGRESS_DELAY_MS

/**
 * Group info of a format-8 group (build spec 13.6): while this phone, the admin, has an open
 * hand-off the membership is frozen, so add, remove, make admin, invite again and leave are
 * refused by the shared layer and the screens turn them off (with the reason line).
 */
fun groupMembershipFrozen(isAdmin: Boolean, handoffPending: Boolean): Boolean = isAdmin && handoffPending

/**
 * Group info, the admin with an open hand-off: the status line names the successor when it is
 * still listed ([successorKnown]), else the neutral "admin change not finished" title. The
 * cancel button and the reason line show whenever a hand-off is open.
 */
enum class GroupHandoffStatusLine { HIDDEN, NAMED, NEUTRAL }

fun groupHandoffStatusLine(isAdmin: Boolean, handoffOpen: Boolean, successorKnown: Boolean): GroupHandoffStatusLine = when {
    !isAdmin || (!handoffOpen && !successorKnown) -> GroupHandoffStatusLine.HIDDEN
    successorKnown -> GroupHandoffStatusLine.NAMED
    else -> GroupHandoffStatusLine.NEUTRAL
}
