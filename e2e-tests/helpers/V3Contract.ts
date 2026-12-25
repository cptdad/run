/**
 * THE CONTRACT between the 3.0 device specs (tests/multi/v3-*.spec.ts) and the app.
 *
 * Each constant says exactly what the app exposes, on which screen, on BOTH platforms (Android: Modifier.testTag with
 * testTagsAsResourceId; iOS: accessibilityIdentifier), so the specs and the app jobs meet at
 * one place. Ids are used instead of visible text (12 languages). If another
 * placement is chosen for the "pair again in person" notice, change NOTICE_PLACES and nothing else.
 *
 * `contactId` is the opaque id that already names the row (`contact_row_<contactId>`).
 *
 * USER-VISIBLE ids (present in every build, release too):
 *  - they are part of the product, not test hooks.
 *
 * DEBUG-ONLY hooks (`debug_*`, launch arguments): compiled into debug builds only, the same
 * rule as `debug_my_code` / `scan_inject_field`; a release binary must not contain them.
 * No hook may ever carry a key, a secret, an inbox id, a pairing code or an onion address.
 */

/** Where the "must be paired again in person" notice shows. Both places show it. */
export const NOTICE_PLACES: Array<'row' | 'conversation'> = ['row', 'conversation']

export const V3Ids = {
    // ---- the pair-again-in-person notice (birth = upgrade or introduction; never qr) ----
    /** Contact list, on the row of `contactId`: the notice that this contact must be paired again
     *  in person for the highest security to apply. Present iff the contact was born by UPGRADE or
     *  INTRODUCTION and has not been replaced by a pairing in person. NOT dismissible. */
    contactPairAgainNotice: (contactId: string) => `contact_pair_again_notice_${contactId}`,
    /** Conversation screen of that contact: the same notice (one conversation is open at a time,
     *  so no suffix). Same presence rule. */
    conversationPairAgainNotice: 'conversation_pair_again_notice',

    // ---- the waiting state of an upgraded-in-place contact whose peer still runs 2.0 ----
    /** Contact list, on the row of `contactId`: shown while the contact is NOT marked yet (our
     *  hello is out, the peer has not answered with a 3.0 message). Gone the moment the contact
     *  is marked. */
    contactWaiting: (contactId: string) => `contact_upgrade_waiting_${contactId}`,
    /** Conversation screen of that contact, same presence rule. While it is shown `send_button`
     *  reports enabled=false (or the tap is a no-op) and NO sent bubble may appear: user sends
     *  are not made. */
    conversationWaiting: 'conversation_upgrade_waiting_notice',

    // ---- the first unlock of 3.0 ----
    /** Contact list, after the first unlock of 3.0 removed something (old contacts, old groups):
     *  the one-time dialog that tells the user what was removed, and its single button.
     *  Shown only when something WAS removed. */
    removedOldAlert: 'v3_removed_old_alert',
    removedOldOk: 'v3_removed_old_ok',

    // ---- groups ----
    /** Group conversation of a member: shown while this phone holds no usable key chain for the
     *  group (never got one, or was removed and the group row is still listed). The composer is
     *  disabled while it shows. */
    groupShutOutNotice: 'group_shut_out_notice',
    /** Group info on the ADMIN's phone: the row of a member that could not be given a chain
     *  ("invite again"), `contactId` of that member. */
    groupInviteAgain: (contactId: string) => `group_invite_again_${contactId}`,
    /** Group info on the ADMIN's phone: the row of a member the admin cannot seal for (lost chain); the
     *  button of that row is [groupInviteAgain]. */
    groupLostMemberRow: (contactId: string) => `group_lost_member_row_${contactId}`,
    /** Group info of the OUTGOING admin while a hand-off is not yet acknowledged: a pending status and a
     *  cancel button; the cancel asks first (alert: confirm / dismiss) and a too-late cancel shows a result line. */
    groupHandoffPending: 'group_handoff_pending',
    groupHandoffCancel: 'group_handoff_cancel',
    groupHandoffCancelAlert: 'group_handoff_cancel_alert',
    groupHandoffCancelConfirm: 'group_handoff_cancel_confirm',
    groupHandoffCancelDismiss: 'group_handoff_cancel_dismiss',
    groupHandoffCancelResult: 'group_handoff_cancel_result',

    // ---- DEBUG-ONLY state hooks ----
    /** Contact list, one per row, 1 pt transparent like `group_delivery_status`; its text
     *  (Android) / value (iOS) is the state string of [parseV3ContactState]. */
    debugContactState: (contactId: string) => `debug_v3_contact_state_${contactId}`,
    /** Contact list: present once the first-unlock sequence of 3.0 (removals, row-secret
     *  replacement, read-back proof) has finished and been PROVEN. Absent before, and absent if
     *  the proof failed. */
    debugFirstUnlockDone: 'debug_v3_first_unlock_done',
    /** Group info (one group open): state string `format=8;role=admin|member;chain=1|0;members=<n>`.
     *  `format` is the record format (8 = a 3.0 group); `chain=1` = this phone holds a usable chain. */
    debugGroupState: 'debug_v3_group_state',
} as const

/**
 * Debug launch arguments (iOS: launch argument; Android: intent extra on the launch intent).
 * Debug builds only, a no-op in a release binary (same shape as `--test-wipe-on-launch`).
 */
export const V3Args = {
    /** iPhone: turns the screenshot block on in a DEBUG build (store builds always have it on).
     *  Android: not applicable. */
    screenshotBlockIos: '--test-screenshot-block',
    /** Admin's app: replaces the 30-day absence limit by <ms> (iOS `--test-group-absence-ms=120000`;
     *  Android extra `TEST_GROUP_ABSENCE_MS` as a long). It applies at the next check to every
     *  stored deadline: deadline = min(stored, now + ms). */
    groupAbsenceMsIos: '--test-group-absence-ms=',
    groupAbsenceMsAndroidExtra: 'TEST_GROUP_ABSENCE_MS',
} as const

/** How the contact came to exist; one-way for the life of that state. */
export type V3Birth = 'qr' | 'introduction' | 'upgrade'

export interface V3ContactState {
    birth: V3Birth
    /** The current sending chain and the receiving chain both mixed a KEM secret: content may flow. */
    ready: boolean
    /** The contact is marked (RAT2 state, the peer has been heard from on RAT2). */
    marked: boolean
    /** The waiting state is on (an upgraded contact whose peer has not answered). */
    waiting: boolean
}

/**
 * State string of `debug_v3_contact_state_<id>`: `birth=qr|introduction|upgrade;ready=0|1;marked=0|1;waiting=0|1`.
 * Any other shape returns null (the spec then fails with the raw token count, never the text).
 */
export function parseV3ContactState(text: string): V3ContactState | null {
    const kv: Record<string, string> = {}
    for (const part of text.trim().split(';')) {
        const i = part.indexOf('=')
        if (i > 0) kv[part.slice(0, i).trim()] = part.slice(i + 1).trim()
    }
    if (kv.birth !== 'qr' && kv.birth !== 'introduction' && kv.birth !== 'upgrade') return null
    for (const k of ['ready', 'marked', 'waiting']) if (kv[k] !== '0' && kv[k] !== '1') return null
    return { birth: kv.birth, ready: kv.ready === '1', marked: kv.marked === '1', waiting: kv.waiting === '1' }
}

export interface V3GroupState { format: number; role: 'admin' | 'member'; chain: boolean; members: number }

/** State string of `debug_v3_group_state`: `format=8;role=admin|member;chain=1|0;members=<n>`. */
export function parseV3GroupState(text: string): V3GroupState | null {
    const kv: Record<string, string> = {}
    for (const part of text.trim().split(';')) {
        const i = part.indexOf('=')
        if (i > 0) kv[part.slice(0, i).trim()] = part.slice(i + 1).trim()
    }
    const format = Number(kv.format), members = Number(kv.members)
    if (!Number.isInteger(format) || !Number.isInteger(members)) return null
    if (kv.role !== 'admin' && kv.role !== 'member') return null
    if (kv.chain !== '0' && kv.chain !== '1') return null
    return { format, role: kv.role, chain: kv.chain === '1', members }
}

/**
 * What the app must ALSO guarantee for the specs (behaviour, not ids):
 *  1. A contact with waiting=1 is not offered in the create-group picker (`group_member_row_<id>`)
 *     nor in the add-member picker (`add_member_row_<id>`): the row is absent or enabled=false.
 *  2. The pre-existing ids keep working in 3.0: contact_row_*, message_*, group_*, update_nudge_dialog /
 *     update_required_button (forced update), runestone_lit_active, menu_pair_again, pair_again_*.
 *  3. "Pair again" on an upgrade/introduction contact replaces the row (new contactId, same name)
 *     and the new row has birth=qr and no notice, exactly as for a QR pairing.
 *  4. Composer: `send_button` is enabled only while the contact is content-ready (ready=1) and not waiting; a new QR
 *     pairing and an upgraded contact reach that state by themselves (automatic key / hello messages).
 *  5. The 2.0 -> 3.0 QR refusal: a code from a 2.0 app is refused by the scanner/paste field with the
 *     existing `pairing_failed_notice` or an inline error; the spec only needs that NO contact row appears.
 */
