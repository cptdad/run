package com.vg.run

/**
 * Pure decisions of the Rún 3.0 contact screens (ContactV3State), kept out of the composables so a
 * JVM test pins them. iOS siblings: AppState.contactV3ComposerOpen / AppState.contactV3Waiting.
 */

/** The 1:1 composer is open only while there is no state, or it is ready and not waiting. */
internal fun contactV3ComposerOpen(state: ContactV3State?): Boolean =
    state == null || (state.ready && !state.waiting)

/** True while the contact is WAITING (an upgraded contact whose peer has not updated yet). */
internal fun contactV3Waiting(states: Map<String, ContactV3State>, contactId: String): Boolean =
    states[contactId]?.waiting == true

internal enum class V3Banner { WAITING, SETTING_UP, PAIR_AGAIN }

/**
 * Which 3.0 banners a 1:1 conversation shows. Lost ("pair again", the existing dr-lost notice)
 * wins over everything: no 3.0 banner. Waiting over setting-up (never both: the state says one).
 * The in-person notice stays under a waiting banner (calm, two small lines at most) but is left out
 * while the short setting-up window shows, so a small phone never carries two stacked banners
 * for a transient state. iOS sibling: ConversationView.swift (same rule, same order).
 */
internal fun v3ConversationBanners(state: ContactV3State?, lost: Boolean): List<V3Banner> {
    if (state == null || lost) return emptyList()
    val out = ArrayList<V3Banner>(2)
    if (state.waiting) out.add(V3Banner.WAITING)
    else if (state.settingUp) out.add(V3Banner.SETTING_UP)
    if (state.needsInPersonPairing && !(state.settingUp && !state.waiting)) out.add(V3Banner.PAIR_AGAIN)
    return out
}

/** The contact row's 3.0 lines are left out while the contact is lost (the existing badge wins). */
internal fun v3RowLinesShown(lost: Boolean): Boolean = !lost
