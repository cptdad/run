import SwiftUI
import UIKit
import Combine
@preconcurrency import shared

// ---------------------------------------------------------------------------
// AppState+Conversations.swift — conversation I/O: the 1:1 send loop and the
// send / delete-contact / reset-relay-access API, the RETRIEVE-ACK pending drains
// (1:1 and group), the group unread refresh, the screenshot-notice surfaces, and
// the Groups API (create / poll / send / read / leave / members / admin / invites).
// Extension members of the @MainActor AppState class stay main-actor isolated.
// The androidApp source guards read AppState.swift + every AppState+*.swift
// together (SourceScan.kt `iosAppStateSources()`), so their whole-file checks
// keep covering this code.
// ---------------------------------------------------------------------------

extension AppState {
    // MARK: - Messaging (1:1 send, delete, reset relay access)

    /// One send attempt, classified (SendOutcome: SENT / TRANSPORT_FAILED / FAILED).
    /// Nothing is kept for a later automatic attempt: a failed send is a failed
    /// bubble (removed 2026-12-09, owner decision). No transport at all (Tor up,
    /// manager not wired yet) fails at once, exactly like Android's
    /// sendMessageInBackground `messageManager == null` branch.
    func sendMessage(contactId: String, text: String) async -> SendOutcome {
        let msgManager = controller.messageManager
        return await Task.detached(priority: .userInitiated) { () -> SendOutcome in
            guard let msgManager else { return SendOutcome.transportFailed }
            // noPush: false — today's behavior (relay pushes iff the peer's
            // destination inbox has a registered token; docs/RELAY_SPEC.md (push)).
            return msgManager.sendMessageWithOutcome(
                contactId: contactId, plaintext: text, noPush: false)
        }.value
    }

    /// True while the session a send started in is still the live one: the vault
    /// is unlocked AND no lock / wipe has bumped the SendSession epoch
    /// since [sendEpoch] was captured (Android: RunViewModel.sessionStillCurrent).
    /// Send loops check it before every attempt and before their epilogue's
    /// contactId-keyed writes.
    func isSendSessionCurrent(_ sendEpoch: Int64) -> Bool {
        isUnlocked && SendSession.companion.shared.sessionEpoch == sendEpoch
    }

    /// Positive evidence only (MessageManager.noteTransportLost — never a probe
    /// miss): true once the live transport is known dead (or there is no manager at
    /// all), so a 3-attempt send loop stops after the attempt in flight and the
    /// bubble shows not delivered.
    func isTransportLost() -> Bool {
        controller.messageManager?.isTransportLost() ?? true
    }

    /// How a 1:1 delivery loop ended. `.sessionEnded`: a lock / wipe ended the session
    /// the send started in, so the caller must write nothing back. `.cancelled`: the
    /// caller's Task was cancelled between attempts.
    enum DirectSendLoopResult { case delivered, failed, sessionEnded, cancelled }

    static let directSendMaxAttempts = 3

    /// THE 1:1 delivery loop, shared by ConversationView's composer and the group
    /// screen's private reply (Android: RunViewModel.sendMessageInBackground, which its
    /// private reply also uses). The lost-channel gate comes first (it makes ZERO HTTP
    /// attempts). Then up to
    /// [directSendMaxAttempts] attempts with a random 1–5 s backoff that hides retry
    /// cadence from a network observer. It stops early on positive transport-death
    /// evidence (never a probe miss). Every attempt re-checks [isSendSessionCurrent].
    /// No epilogue: the flag refreshes and bubble updates stay with the caller.
    /// [logTag] / [what] only word the log lines (counts only, never
    /// an identifier).
    func runDirectSendLoop(contactId: String, text: String,
                           sessionEpoch: Int64, logTag: String, what: String) async -> DirectSendLoopResult {
        let maxRetries = AppState.directSendMaxAttempts
        if controller.messageManager?.secureChannelLost(contactId: contactId) ?? false {
            LogBuffer.shared.append(level: "W", tag: logTag,
                message: "\(what) refused — secure channel not established, 0 attempts made")
            return .failed
        }
        // The content-free "a send is in flight" mark (InterruptedSend): set before the first
        // attempt, cleared by endSendMark ONLY when the outcome is known while this send's
        // session is still current. A moved epoch (lock / wipe) returns without it, so the
        // next unlock says the send was cut short. A cancelled Task is the user's own act
        // (blocking the contact from the conversation is the only thing that cancels a send
        // Task), so its outcome is known and the mark is cleared. Android:
        // sendMessageInBackground + cancelUndeliveredSend.
        let markVault: VaultDatabase? = isSendSessionCurrent(sessionEpoch) ? controller.vault : nil
        if let markVault { InterruptedSend.shared.begin(vault: markVault) }
        for attempt in 1...maxRetries {
            if Task.isCancelled {
                endSendMark(markVault, sessionEpoch)
                return .cancelled
            }
            guard isSendSessionCurrent(sessionEpoch) else { return .sessionEnded }
            // The phone has no network at all, known for a fact: no attempt can succeed and
            // each one would only wait out its timeouts (about six minutes for the three,
            // measured on an iPhone SE 2026-12-10, with Send locked meanwhile). Fail now;
            // the bubble's manual Retry owns recovery. Android: a send with no transport
            // (`mm == null`) fails at once the same way.
            if phoneKnownOffline {
                LogBuffer.shared.append(level: "W", tag: logTag,
                    message: "\(what) loop stopped before attempt \(attempt) — phone has no network")
                break
            }
            let outcome = await sendMessage(contactId: contactId, text: text)
            if outcome == SendOutcome.sent { endSendMark(markVault, sessionEpoch); return .delivered }
            LogBuffer.shared.append(level: "W", tag: logTag,
                message: "\(what) attempt \(attempt)/\(maxRetries) failed")
            if outcome == SendOutcome.transportFailed, isTransportLost() {
                LogBuffer.shared.append(level: "W", tag: logTag,
                    message: "\(what) loop stopped after \(attempt) attempt(s) — transport known down")
                break
            }
            if attempt < maxRetries {
                let delaySeconds = 1.0 + Double.random(in: 0...4.0)
                try? await Task.sleep(nanoseconds: UInt64(delaySeconds * 1_000_000_000))
            }
        }
        endSendMark(markVault, sessionEpoch)
        return .failed
    }

    /// Clears the in-flight mark of a send whose outcome is known: only while the session the
    /// send started in is still the current one (a lock or a wipe leaves the mark). Never
    /// from a `defer`. Never throws.
    private func endSendMark(_ markVault: VaultDatabase?, _ sendEpoch: Int64) {
        guard let markVault, isSendSessionCurrent(sendEpoch) else { return }
        InterruptedSend.shared.end(vault: markVault)
    }

    /// Delete a contact locally AND best-effort DELETE its two inbound
    /// inboxes on the relay (caps snapshotted before the rows go), so a deleted
    /// contact doesn't leave live, drainable inboxes parked on the relay. The
    /// local delete is never gated on Tor — the returned Bool reports IT, and the
    /// relay cleanup runs detached behind the row already disappearing. Mirrors
    /// Android's RunViewModel.deleteContactInBackground.
    func deleteContactPurgingRelay(contactId: String) async -> Bool {
        let controller = self.controller
        return await Task.detached(priority: .userInitiated) {
            controller.deleteContactAndPurgeRelay(contactId: contactId)
        }.value
    }

    /// "Pair again": retire the replaced contact once the new one is saved, through the shared
    /// PairAgain.retire (the same full delete as deleteContactPurgingRelay; the old contact is
    /// kept while a relay-group invite with it is unfinished).
    /// `newId`: the NEW contact; it takes the old one's place under its list heading.
    /// Android sibling: RunViewModel.retireReplacedContactInBackground.
    /// `session`: the session the pairing STARTED in (pairAgainSessionToken). The announce that
    /// leads here can be accepted after a lock and a new unlock: nothing is deleted then.
    func retireReplacedContact(oldId: String, newId: String?, session: UInt64) async -> Bool {
        guard isUnlocked, session == pairAgainSessionToken else { return false }
        let controller = self.controller
        let openVault = controller.vault        // the checked session's vault, read here
        let retired = await Task.detached(priority: .userInitiated) {
            controller.retireReplacedContact(oldId: oldId, newId: newId, openVault: openVault)
        }.value
        // Kept (invite unfinished, delete failed): the list explains the second row.
        if !retired { notePairAgainOldKept(oldId: oldId, session: session) }
        return retired
    }

    /// "Pair again" guard: true while a relay-group invite between this phone and the contact
    /// is unfinished (the menu then shows a notice instead of the confirmation). Off the main thread.
    func pairAgainBlockedByGroupInvite(contactId: String) async -> Bool {
        let controller = self.controller
        return await Task.detached(priority: .userInitiated) {
            controller.pairAgainBlockedByGroupInvite(contactId: contactId)
        }.value
    }

    /// "Reset relay access": rotates the READ capability on both of this
    /// contact's inbound inboxes, so a vault copied while the phone was unlocked
    /// stops granting remote drain / delete / rotate / push-register rights.
    /// Non-destructive. A false result is "not proven done", never data loss: the
    /// durable pending marker survives and the control poll reconciles it.
    func resetRelayAccess(contactId: String) async -> Bool {
        let controller = self.controller
        return await Task.detached(priority: .userInitiated) {
            controller.resetRelayAccess(contactId: contactId)
        }.value
    }

    // MARK: - Pending drains, screenshot notices, Groups API

    /// The 1:1 conversation poll — RETRIEVE-ACK (2026-11-03). Decrypts this contact's
    /// text inbox WITHOUT persisting or acking and returns the
    /// uncommitted [PendingDrain] (nil if there is no GroupManager yet). The screen
    /// appends `messages` to its list and THEN calls [commitDrain]; if the messages
    /// will not be shown it calls [abandonDrain] (dropping it is also safe: the relay
    /// re-delivers after its lease). Parked items come first in `messages` and leave
    /// the buffer only on commit.
    func pollDirectPending(contactId: String) async -> PendingDrain<DirectItem>? {
        let groupManager = controller.groupManager
        // Establish the Block set on this ON-DEMAND path too, so an
        // early conversation open (before the background loop's first tick, ~3–7 s
        // post-unlock) doesn't poll a blocked contact's inbox unfiltered.
        groupManager?.blockedContacts = { BlockStore.blockedOrUnknown() }
        return await Task.detached(priority: .background) {
            groupManager?.pollDirectPending(contactId: contactId)
        }.value
    }

    /// RETRIEVE-ACK: the screen's items are on screen — persist the ratchet /
    /// anti-replay state and fire the (never awaited) ack. Runs OFF main (vault
    /// write) and is awaited by the caller before the next poll of the same
    /// conversation. NEVER call this from a teardown / scenePhase path: an
    /// uncommitted drain is exactly what protects the message across a lock.
    func commitDrain<T: AnyObject>(_ drain: PendingDrain<T>) async {
        await Task.detached(priority: .userInitiated) { drain.commit() }.value
    }

    /// RETRIEVE-ACK: the drain's messages will never be shown — roll it back (off main).
    func abandonDrain<T: AnyObject>(_ drain: PendingDrain<T>) {
        Task.detached(priority: .utility) { drain.abandon() }
    }

    /// Republishes the group rows' unread counts now (otherwise they refresh on the
    /// control loop's next cycle, 60–90 s idle). Off-main: groupUnreadCounts can read
    /// the vault.
    func refreshGroupUnreadCounts() {
        guard let gm = controller.groupManager else { return }
        let session = conversationPollToken
        Task.detached(priority: .utility) { [weak self] in
            let readStamp = ReadStamps.shared.current()
            var counts: [String: Int] = [:]
            for (k, v) in gm.groupUnreadCounts() {
                counts[k] = (v as? Int) ?? ((v as? NSNumber)?.intValue ?? 0)
            }
            await MainActor.run {
                guard let self, self.isConversationPollCurrent(session) else { return }
                self.setGroupDots(self.currentGroupDots(counts, since: readStamp), why: UnreadDotLog.shared.SHOWN_ELSEWHERE)
            }
        }
    }

    /// THE RECEIVE SURFACE for a "screenshot taken" notice bubble — shared by
    /// both the 1:1 and group conversation screens (`conversationId` is a
    /// contactId or a groupId respectively; see
    /// GroupManager.drainScreenshotNotices). Destructive: a drained notice
    /// renders once. Resolves the sender's alias from the vault, so — like
    /// [pollMessages]/[pollGroup] — this hops off the main thread.
    func drainScreenshotNotices(conversationId: String) async -> [ScreenshotNotice] {
        let gm = controller.groupManager
        return await Task.detached(priority: .background) {
            gm?.drainScreenshotNotices(conversationId: conversationId) as? [ScreenshotNotice] ?? []
        }.value
    }

    /// THE LOAD-ON-OPEN SURFACE (docs/screenshot-notice-persistence-design.md
    /// §0/§6) — every UNEXPIRED persisted notice for one conversation, oldest
    /// first, non-destructive. Call ONCE when a conversation screen opens,
    /// BEFORE the poll loop starts; [drainScreenshotNotices] then appends only
    /// newly-arrived notices on each subsequent tick. Same background hop as
    /// [drainScreenshotNotices] — it resolves the sender's alias from the vault.
    func loadScreenshotNotices(conversationId: String) async -> [ScreenshotNotice] {
        let gm = controller.groupManager
        return await Task.detached(priority: .background) {
            gm?.screenshotNotices(conversationId: conversationId) as? [ScreenshotNotice] ?? []
        }.value
    }

    // -----------------------------------------------------------------------
    // Groups — see GroupManager (shared) for the protocol & security model.
    // All calls hop off the main thread: they do crypto, vault I/O, and
    // jittered fan-out network sends.
    // -----------------------------------------------------------------------

    /// Every new group is a relay group and nobody picks a name for it (contract 6); the shared
    /// create falls back to the old-style group only when no relay-group manager is wired.
    /// Blocking (relay + proof of work) — so off the main thread. Mirrors RunViewModel's create.
    func createGroup(name: String, memberContactIds: [String]) async -> String? {
        let gm = controller.groupManager
        return await Task.detached(priority: .userInitiated) {
            gm?.createRelayGroup(name: name, memberContactIds: memberContactIds)
        }.value
    }

    /// True for a relay group (a plain vault read).
    func isRelayGroup(groupId: String) -> Bool {
        controller.groupManager?.isRelayGroup(groupId: groupId) ?? false
    }

    /// True when a relay group is still held and no leave is under way: a "leave" that just
    /// returned did not leave (an admin who must hand the role over first, a failed write).
    func relayGroupStillHere(groupId: String) -> Bool {
        guard let gm = controller.groupManager else { return false }
        return gm.isRelayGroup(groupId: groupId) && !gm.isRelayGroupLeaving(groupId: groupId)
    }

    /// The roster of a relay group. Goes through the group's lock (a relay refresh holds it) → off main.
    func relayGroupMembers(groupId: String) async -> [GroupV2MemberInfo] {
        let gm = controller.groupManager
        return await Task.detached(priority: .userInitiated) {
            (gm?.relayGroupMembers(groupId: groupId) ?? []) as [GroupV2MemberInfo]
        }.value
    }

    /// G-01: the members of a relay group whose removal is still under way (admin only). Off main like [relayGroupMembers].
    func relayGroupMembersBeingRemoved(groupId: String) async -> [GroupV2MemberInfo] {
        let gm = controller.groupManager
        return await Task.detached(priority: .userInitiated) {
            (gm?.relayGroupMembersBeingRemoved(groupId: groupId) ?? []) as [GroupV2MemberInfo]
        }.value
    }

    /// Rún 3.0 (spec 4 rule 6), admin: the members to invite again, each linked to a contact.
    /// Plain view read; off main like the other roster reads. Android sibling: GroupManager call
    /// in GroupInfoScreen.kt.
    func relayGroupInviteAgain(groupId: String) async -> [GroupV2MemberInfo] {
        let gm = controller.groupManager
        return await Task.detached(priority: .userInitiated) {
            (gm?.relayGroupInviteAgain(groupId: groupId) ?? []) as [GroupV2MemberInfo]
        }.value
    }

    /// Rún 3.0 (spec 13.6), the outgoing admin: the successor of the open hand-off, nil without one.
    func relayGroupHandoffPending(groupId: String) async -> GroupV2MemberInfo? {
        let gm = controller.groupManager
        return await Task.detached(priority: .userInitiated) {
            gm?.relayGroupHandoffPending(groupId: groupId)
        }.value
    }

    /// Rún 3.0 (spec 13.6), the admin: a hand-off is open (also when its successor is no longer listed).
    func relayGroupHandoffOpen(groupId: String) async -> Bool {
        let gm = controller.groupManager
        return await Task.detached(priority: .userInitiated) {
            gm?.relayGroupHandoffOpen(groupId: groupId) ?? false
        }.value
    }

    /// Rún 3.0 (spec 13.6): the outgoing admin cancels the open hand-off. Takes the group's lock
    /// (a relay call may hold it) → off main. Nil when there is no GroupManager.
    func cancelRelayGroupAdminHandoff(groupId: String) async -> GroupV2OpResult? {
        let gm = controller.groupManager
        return await Task.detached(priority: .userInitiated) {
            gm?.cancelRelayGroupAdminHandoff(groupId: groupId)
        }.value
    }

    /// Local status of a relay group (no relay call, but takes the group's lock → off main).
    func relayGroupStatus(groupId: String) async -> GroupV2GroupStatus? {
        let gm = controller.groupManager
        return await Task.detached(priority: .userInitiated) {
            gm?.relayGroupStatus(groupId: groupId)
        }.value
    }

    #if DEBUG
    /// DEBUG only (the `debug_v3_group_state` hook): the e2e state string of a 3.0 group, nil for
    /// any other. Read from the published view; never waits for the group's lock.
    func debugV3GroupState(groupId: String) async -> String? {
        let gm = controller.groupManager
        return await Task.detached(priority: .utility) { () -> String? in
            guard let gm else { return nil }
            return V3UiBridgeKt.debugV3GroupStateString(groupManager: gm, groupId: groupId)
        }.value
    }
    #endif

    /// What a relay-group screen calls when it opens: state check, roster fetch, admin
    /// duties. Blocks on the relay → off main.
    func refreshRelayGroup(groupId: String) async -> GroupV2GroupStatus? {
        let gm = controller.groupManager
        return await Task.detached(priority: .userInitiated) {
            gm?.refreshRelayGroup(groupId: groupId)
        }.value
    }

    /// Admin: the contacts invited to relay group [groupId] who are not members yet (vault read → off main).
    func relayGroupInvited(groupId: String) async -> [String] {
        let gm = controller.groupManager
        return await Task.detached(priority: .userInitiated) {
            (gm?.relayGroupInvited(groupId: groupId) ?? []) as [String]
        }.value
    }

    /// Admin: asks every member's app for a new key (blocking: pairwise sends, maybe a roster
    /// commit → off main). Nil when there is no GroupManager.
    func renewRelayGroupKeys(groupId: String) async -> GroupV2OpResult? {
        let gm = controller.groupManager
        return await Task.detached(priority: .userInitiated) {
            gm?.renewRelayGroupMemberKeys(groupId: groupId)
        }.value
    }

    /// Admin: per-member key renewal status; nil unless this phone is the admin of the relay group.
    /// No group lock, no relay call; off main like its neighbours.
    func relayGroupKeyRenewal(groupId: String) async -> GroupV2KeyRenewalStatus? {
        let gm = controller.groupManager
        return await Task.detached(priority: .userInitiated) {
            gm?.relayGroupKeyRenewal(groupId: groupId)
        }.value
    }

    /// Of [contactIds], those the admin can invite to relay group [groupId] now.
    func relayGroupAddCandidates(groupId: String, contactIds: [String]) async -> Set<String> {
        let gm = controller.groupManager
        return await Task.detached(priority: .userInitiated) {
            Set(contactIds.filter { gm?.canAddToRelayGroup(groupId: groupId, contactId: $0) ?? false })
        }.value
    }

    /// The group conversation poll — RETRIEVE-ACK (2026-11-03). The relay-group drain
    /// decrypts WITHOUT persisting or acking and
    /// returns the uncommitted [PendingDrain] (nil if there is no GroupManager yet).
    /// Same contract as [pollDirectPending]: append, then [commitDrain]; [abandonDrain]
    /// if the result will not be shown. Carries the group's own texts.
    func pollGroupPending(groupId: String) async -> PendingDrain<GroupMessage>? {
        let gm = controller.groupManager
        // Opening a group with a blocked co-member must not poll
        // their inbox — set the Block set on this on-demand path (the background loop
        // may not have run yet). GroupManager then skips blocked members.
        gm?.blockedContacts = { BlockStore.blockedOrUnknown() }
        return await Task.detached(priority: .background) {
            gm?.pollGroupPending(groupId: groupId)
        }.value
    }

    /// K-03: bound to the unlocked session that queued it ([sendEpoch], captured by the
    /// caller at the tap, same rule as `runDirectSendLoop`): a send whose session has
    /// ended (lock / wipe) is never started, and the caller re-checks before writing back.
    func sendGroupMessage(groupId: String, text: String, sessionEpoch sendEpoch: Int64) async -> GroupSendResult? {
        guard isSendSessionCurrent(sendEpoch) else { return nil }
        // The in-flight mark spans the whole fan-out (see runDirectSendLoop): cleared only when
        // the result is known in the still-current session. Android: sendGroupMessageInBackground.
        let markVault = controller.vault
        if let markVault { InterruptedSend.shared.begin(vault: markVault) }
        let gm = controller.groupManager
        let result = await Task.detached(priority: .userInitiated) {
            gm?.sendGroupMessage(groupId: groupId, text: text)
        }.value
        endSendMark(markVault, sendEpoch)
        return result
    }

    /// Clears a contact's unread badge the instant its conversation opens.
    /// The conversation poll drains the relay queue, so the next /peek sweep
    /// would clear it anyway — this just removes the poll-cycle lag.
    /// Stamped first (ReadStamps, shared with Android): a sweep or prime peek
    /// that answered before this read can then no longer put the dot back.
    @MainActor
    func markContactRead(_ contactId: String) {
        ReadStamps.shared.markRead(contactId: contactId)
        var dots = unreadCounts
        dots.removeValue(forKey: contactId)
        setContactDots(dots, why: UnreadDotLog.shared.OPENED)
    }

    /// Clears a group's unread dot the instant its conversation opens. pollGroup
    /// also clears it shared-side; this removes the poll-cycle lag in the UI.
    @MainActor
    func markGroupRead(_ groupId: String) {
        // The shared count is cleared FIRST, then the stamp (ReadStamps, shared with Android),
        // then the dot: a group-dot map computed after the stamp has no unread for this group,
        // and one computed before it can no longer put the dot back.
        controller.groupManager?.markGroupRead(groupId: groupId)
        ReadStamps.shared.markGroupRead(groupId: groupId)
        var dots = groupUnreadCounts
        dots.removeValue(forKey: groupId)
        setGroupDots(dots, why: UnreadDotLog.shared.OPENED)
    }

    /// Every whole-map group-dot publish goes through this, on main, where markGroupRead
    /// clears: [fresh] was computed after [stamp] was read, and a group read since keeps
    /// what is shown (no dot) — ReadStamps.keepCurrentGroupDots, the rule Android runs
    /// inside its dot lock.
    @MainActor
    func currentGroupDots(_ fresh: [String: Int], since stamp: Int64) -> [String: Int] {
        let kept = ReadStamps.shared.keepCurrentGroupDots(
            fresh: fresh.mapValues { KotlinInt(int: Int32(clamping: $0)) },
            shown: groupUnreadCounts.mapValues { KotlinInt(int: Int32(clamping: $0)) },
            stamp: stamp
        )
        return kept.mapValues { $0.intValue }
    }

    func leaveGroup(groupId: String) async {
        let gm = controller.groupManager
        await Task.detached(priority: .userInitiated) {
            // onLocalDelete fires the instant the group is gone from the
            // vault — the contact list refreshes immediately while the
            // best-effort leave notices keep fanning out (seconds per
            // member over Tor) inside this detached task.
            gm?.leaveGroup(groupId: groupId, onLocalDelete: {
                DispatchQueue.main.async {
                    NotificationCenter.default.post(name: .contactsChanged, object: nil)
                }
            })
        }.value
    }

    func addGroupMember(groupId: String, contactId: String) async -> Bool {
        let gm = controller.groupManager
        return await Task.detached(priority: .userInitiated) {
            gm?.addMember(groupId: groupId, contactId: contactId) ?? false
        }.value
    }

    /// Admin: withdraws the invitation of [contactId] to relay group [groupId]. Blocks on the relay → off main.
    func withdrawGroupInvite(groupId: String, contactId: String) async -> Bool {
        let gm = controller.groupManager
        return await Task.detached(priority: .userInitiated) {
            gm?.withdrawRelayGroupInvite(groupId: groupId, contactId: contactId) ?? false
        }.value
    }

    func removeGroupMember(groupId: String, memberId: String) async -> Bool {
        let gm = controller.groupManager
        return await Task.detached(priority: .userInitiated) {
            gm?.removeMember(groupId: groupId, memberId: memberId) ?? false
        }.value
    }

    func transferGroupAdmin(groupId: String, newAdminMemberId: String) async -> Bool {
        let gm = controller.groupManager
        return await Task.detached(priority: .userInitiated) {
            gm?.transferAdmin(groupId: groupId, newAdminMemberId: newAdminMemberId) ?? false
        }.value
    }

    /// Like `transferGroupAdmin`, but tells done / pending (a hand-over is open and being driven) /
    /// failed apart. Nil when there is no GroupManager.
    func transferGroupAdminOutcome(groupId: String, newAdminMemberId: String) async -> GroupAdminTransferOutcome? {
        let gm = controller.groupManager
        return await Task.detached(priority: .userInitiated) {
            gm?.transferAdminOutcome(groupId: groupId, newAdminMemberId: newAdminMemberId)
        }.value
    }

    // --- GROUP-1 consent gate: group invites awaiting accept/decline ---

    /// Invites parked awaiting the user's decision (polled by the contact list).
    func pendingGroupInvites() -> [GroupInvite] {
        controller.groupManager?.pendingInvites() ?? []
    }

    /// "Later" on a group invite: the dialog closes without deciding, the invite
    /// stays pending, and the consent surface stops auto-presenting it this
    /// session (GroupInvitePresentation.kt in commonMain is the shared rule).
    func deferGroupInvite(inviteKey: String) {
        deferredGroupInviteIds.insert(inviteKey)
        // Remembered across unlocks too (DeferredConsents.kt).
        deferredConsentTokens = DeferredConsents.shared.addInvites(tokens: deferredConsentTokens, inviteKeys: [inviteKey])
        persistDeferredConsents()
    }

    /// Fills the deferred set with the listed invites answered "Later" in an earlier session
    /// (DeferredConsents tokens), then drops deferred ids whose invite is no longer pending (a
    /// re-invite seen after that presents afresh; one read together with the withdrawal has
    /// the same key and stays a row: accepted) and forgets their tokens. Call only after a successful
    /// pending-list read. Android sibling: RunViewModel.refreshPendingConsent.
    func pruneDeferredGroupInvites(pendingIds: [String]) {
        let stored = DeferredConsents.shared.invitesDeferredAmong(pendingInviteKeys: pendingIds, tokens: deferredConsentTokens)
        let current = deferredGroupInviteIds.union(stored)
        let pruned = GroupInvitePresentation.shared.pruneDeferred(pendingIds: pendingIds, deferredIds: current)
        deferredGroupInviteIds = pruned
        let gone = current.subtracting(pruned)
        if !gone.isEmpty {
            deferredConsentTokens = DeferredConsents.shared.removeInvites(tokens: deferredConsentTokens, inviteKeys: Array(gone))
            persistDeferredConsents()
        }
    }

    /// "Later" on a referral offer: the dialog closes without deciding, the offer
    /// stays pending and is not auto-presented again, also after the next unlock
    /// (same shared rule as group invites: GroupInvitePresentation.kt; DeferredConsents.kt).
    func deferReferralOffer(introId: String) {
        deferredReferralOfferIds.insert(introId)
        deferredConsentTokens = DeferredConsents.shared.addOffers(tokens: deferredConsentTokens, introIds: [introId])
        persistDeferredConsents()
    }

    /// Approve un-defers first so a failed accept re-presents as Retry.
    func undeferReferralOffer(introId: String) {
        deferredReferralOfferIds.remove(introId)
        deferredConsentTokens = DeferredConsents.shared.removeOffers(tokens: deferredConsentTokens, introIds: [introId])
        persistDeferredConsents()
    }

    /// Same as pruneDeferredGroupInvites, for referral offers (introIds). Call only after a
    /// successful pending-list read.
    func pruneDeferredReferralOffers(pendingIds: [String]) {
        let stored = DeferredConsents.shared.offersDeferredAmong(pendingIntroIds: pendingIds, tokens: deferredConsentTokens)
        let current = deferredReferralOfferIds.union(stored)
        let pruned = GroupInvitePresentation.shared.pruneDeferred(pendingIds: pendingIds, deferredIds: current)
        deferredReferralOfferIds = pruned
        let gone = current.subtracting(pruned)
        if !gone.isEmpty {
            deferredConsentTokens = DeferredConsents.shared.removeOffers(tokens: deferredConsentTokens, introIds: Array(gone))
            persistDeferredConsents()
        }
    }

    /// Accept a parked RELAY-group invite (no name is chosen, contract 6.1; blocking: relay +
    /// proof of work, so off the main thread).
    /// `inviterContactId` is the tapped card's inviter (review K-L1): only that card is accepted.
    /// Tells joined / read first / try later / failed apart (GroupManager.acceptRelayGroupInviteOutcome);
    /// no GroupManager (the session is not ready) is try later.
    func acceptGroupInviteOutcome(groupId: String, inviterContactId: String) async -> GroupInviteAcceptOutcome {
        let gm = controller.groupManager
        let outcome = await Task.detached(priority: .userInitiated) {
            gm?.acceptRelayGroupInviteOutcome(groupId: groupId, inviterContactId: inviterContactId)
        }.value
        NotificationCenter.default.post(name: .contactsChanged, object: nil)
        refreshGroupUnreadCounts()
        return outcome ?? GroupInviteAcceptOutcome.tryLater
    }

    /// Decline a parked group invite: persists a decline tombstone (a vault
    /// write) via `putMeta` — off the main thread, mirroring acceptGroupInvite
    /// above. Fire-and-forget from the caller's perspective (the dialog
    /// dismisses immediately on tap); the tombstone write finishes on the
    /// detached task.
    func declineGroupInvite(groupId: String, inviterContactId: String) {
        let gm = controller.groupManager
        Task.detached(priority: .userInitiated) {
            // The tapped card only: another contact's invitation to the same group stays.
            gm?.declineInvite(groupId: groupId, inviterContactId: inviterContactId.isEmpty ? nil : inviterContactId)
        }
    }
}
