import SwiftUI
import UIKit
import shared

// ---------------------------------------------------------------------------
// GroupViews — CreateGroupView (sheet) + GroupConversationView (push).
//
// Group chat is pairwise fan-out: a group message is N ordinary 1:1 sends
// into the members' existing inboxes, with all group routing sealed inside
// the AES-GCM envelope. It is NOT indistinguishable from 1:1 traffic on the
// wire: the fan-out is k POSTs into k distinct
// inboxes in one window plus an equal-cardinality control burst, and the
// group poll loop re-drains those same k inboxes every few seconds. Content,
// group name and member-list contents are protected; group existence and
// size are not. All protocol logic lives in the shared GroupManager; these
// views are thin SwiftUI mirrors of the Android screens.
//
// Security notes carried into the UI:
//   • Messages are never persisted — in-memory only, erased on dismissal.
//   • Sender attribution on bubbles comes from the pairwise channel the
//     message decrypted on; other members cannot spoof it.
//   • A "member list differs" marker is shown when the sender's membership
//     hash mismatches ours (splitting detection) — shown, never hidden.
//   • Fan-out delivery is not atomic; partial delivery is surfaced honestly
//     ("3/4") instead of a fake single checkmark.
// ---------------------------------------------------------------------------

// MARK: - Create group

struct CreateGroupView: View {
    @EnvironmentObject private var appState: AppState
    let onDismiss: () -> Void
    let onCreated: (String) -> Void

    @State private var groupName = ""
    @State private var selectedIds: Set<String> = []
    @State private var eligible: [MemberCandidate] = []
    @State private var creating = false
    @State private var createFailed = false

    struct MemberCandidate: Identifiable {
        let id: String      // contactId
        let alias: String
    }

    private var canCreate: Bool {
        !groupName.trimmingCharacters(in: .whitespaces).isEmpty &&
            !selectedIds.isEmpty && !creating
    }

    var body: some View {
        NavigationStack {
            ZStack {
                Color.runBackground.ignoresSafeArea()

                VStack(spacing: 12) {
                    TextField(L10n.createGroupNamePlaceholder, text: $groupName)
                        .foregroundColor(Color.runTextPrimary)
                        .tint(Color.runAccent)
                        .autocorrectionDisabled(true)
                        .textInputAutocapitalization(.never)
                        // Autocorrection-off alone
                        // suppresses inline correction UI only — it does NOT stop the
                        // system keyboard's QuickType engine from learning this word
                        // into its on-device lexicon (which outlives an app wipe).
                        // .password excludes the field from that learning, matching
                        // Android's KeyboardType.Password on the identical field
                        // (CreateGroupScreen.kt) — a group name can name a real circle.
                        .textContentType(.password)
                        .padding()
                        .background(Color.runSurface)
                        .cornerRadius(8)
                        .padding(.horizontal)
                        .accessibilityIdentifier("group_name_input")
                        .onChange(of: groupName) { value in
                            if value.count > Int(GroupManager.companion.MAX_GROUP_NAME_CHARS) {
                                groupName = String(value.prefix(Int(GroupManager.companion.MAX_GROUP_NAME_CHARS)))
                            }
                        }

                    // Who the creator answers for: the members of a relay
                    // group are not paired with each other.
                    Text(L10n.createGroupPrecondition)
                        .font(.runeCaption)
                        .foregroundColor(Color.runTextSecondary)
                        .multilineTextAlignment(.leading)
                        .padding(.horizontal)

                    ScrollView {
                        LazyVStack(spacing: 0) {
                            // Rún 3.0: a waiting contact (peer not updated yet) is not offered.
                            ForEach(eligible.filter { !appState.contactV3Waiting($0.id) }) { candidate in
                                Button {
                                    if selectedIds.contains(candidate.id) {
                                        selectedIds.remove(candidate.id)
                                    } else if selectedIds.count + 2 <= Int(GroupManager.companion.MAX_GROUP_MEMBERS) {
                                        selectedIds.insert(candidate.id)
                                    }
                                } label: {
                                    HStack(spacing: 12) {
                                        Text(candidate.alias)
                                            .font(.runeBody)
                                            .foregroundColor(Color.runTextPrimary)
                                            .lineLimit(1)
                                            .truncationMode(.tail)
                                        Spacer()
                                        Image(systemName: selectedIds.contains(candidate.id)
                                              ? "checkmark.circle.fill" : "circle")
                                            .foregroundColor(selectedIds.contains(candidate.id)
                                                             ? Color.runAccent : Color.runTextSecondary)
                                    }
                                    .padding(.horizontal, 16)
                                    .padding(.vertical, 12)
                                    .contentShape(Rectangle())
                                }
                                .accessibilityIdentifier("group_member_row_\(candidate.id)")
                            }
                        }
                    }
                    .accessibilityIdentifier("group_member_list")

                    if createFailed {
                        Text(L10n.createGroupFailed)
                            .font(.runeCaption)
                            .foregroundColor(.red)
                            .padding(.horizontal)
                    }

                    Button {
                        createGroup()
                    } label: {
                        Text(creating ? L10n.createGroupCreating
                             : selectedIds.isEmpty ? L10n.createGroupSelectMembers
                             : L10n.createGroupButtonLabel(selectedIds.count + 1))
                            .font(.runeHeadline)
                            .foregroundColor(canCreate ? Color.black : Color.runTextSecondary)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 14)
                            .background(canCreate ? Color.runTextPrimary : Color.runSurface)
                            .cornerRadius(12)
                            .padding(.horizontal)
                    }
                    .disabled(!canCreate)
                    .accessibilityIdentifier("create_group_button")
                    .padding(.bottom, 12)
                }
                .padding(.top, 16)
            }
            .navigationTitle(L10n.createGroupTitle)
            .navigationBarTitleDisplayMode(.inline)
            .runNavigationBarChrome()
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button(L10n.commonCancel) { onDismiss() }
                        .foregroundColor(Color.runTextPrimary)
                        .accessibilityIdentifier("create_group_back")
                }
            }
            .onAppear {
                loadEligibleContacts()
            }
        }
        .preferredColorScheme(.dark)
    }

    /// Only FULLY paired contacts are offered — a pending one (awaiting their
    /// inbox announce) can't receive the invite; a stale one can't be
    /// messaged at all.
    private func loadEligibleContacts() {
        guard let vault = appState.vault else { return }
        // getAllContacts() carries a live
        // sharedSecret per record; wipe the UNFILTERED source list — the
        // filtered-out (not-yet-paired) records must not keep an un-zeroed
        // secret either. Mirrors CreateGroupScreen.kt.
        let allContacts = vault.getAllContacts()
        eligible = allContacts
            .filter { MessageManagerKt.contactFullyPaired(vault: vault, contactId: $0.contactId) }
            .map { MemberCandidate(id: $0.contactId, alias: $0.alias) }
        for contact in allContacts { contact.sharedSecret.secureWipe() }
    }

    private func createGroup() {
        creating = true
        createFailed = false
        let name = groupName.trimmingCharacters(in: .whitespaces)
        let members = Array(selectedIds).filter { !appState.contactV3Waiting($0) }   // Rún 3.0: never a waiting contact
        Task { @MainActor in
            let groupId = await appState.createGroup(name: name, memberContactIds: members)
            creating = false
            if let groupId { onCreated(groupId) } else { createFailed = true }
        }
    }
}

// MARK: - Group conversation

struct GroupConversationView: View {
    @EnvironmentObject private var appState: AppState
    @ObservedObject private var theme = RunestoneThemeStore.shared
    @ObservedObject private var plain = PlainModeStore.shared   // plain mode: re-draw on a flip
    let groupId: String
    @State private var messages: [GroupChatMessage] = []
    // New sent bubbles are in `messages` at once but drawn only after sentBubbleShowDelayNanos.
    @StateObject private var heldSent = HeldSentBubbles()
    private var shownMessages: [GroupChatMessage] { messages.filter { !heldSent.isHeld($0.id) } }
    @State private var inputText = ""
    @State private var copyRequest: DraftCopyRequest? = nil   // Copy / Cut of the draft, waiting for an answer
    @State private var pollTask: Task<Void, Never>? = nil
    @State private var sendTasks: [Task<Void, Never>] = []
    // The "did not reach N" system note is posted once per DISTINCT N in this
    // screen session (mirrors Android's undeliveredNoticed).
    @State private var undeliveredNoticed: Int32 = -1
    @State private var groupName = ""
    @State private var subtitle = ""
    @State private var showInfo = false
    // Relay group (v2): no "not reachable" state — the header count comes from the relay
    // group's own roster and a one-line status banner sits above the composer. Mirrors
    // GroupConversationScreen.kt.
    @State private var isRelay = false
    @State private var relayStatus: GroupV2GroupStatus? = nil
    /// Admin of a relay group: invited contacts who have not joined yet, for the header line.
    /// Android sibling: GroupConversationScreen.kt (invitedCount).
    @State private var invitedCount: Int = 0
    // Long-press on a received bubble: VIEW the sender's personal memory —
    // read-only here; editing lives in the contact list.
    @State private var memoryPopup: (alias: String, mnemonic: String)? = nil
    @StateObject private var timePeek = BubbleTimePeek()
    @State private var showMemoryAlert = false
    // Discreet runestone-flavoured feedback (mirrors the 1:1 screen): the first
    // fetch on open ("Consulting the runes…" → verdict).
    @State private var runeWhisper: String? = nil
    // One-time burn-on-read notice (shared with the 1:1 view via the vault-meta
    // latch); first conversation ever opened per vault.
    @State private var showBurnNotice = false
    // CONVERSATION-SCOPED "I took a screenshot" scope (RÚN-07) — mirrors
    // ConversationView's (see its kdoc). Registered only while THIS group is on screen.
    @State private var screenshotScopeToken: UUID? = nil
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase

    struct GroupChatMessage: Identifiable {
        let id: String
        let text: String
        let isSent: Bool    // true = outbound (right), false = inbound (left) — layout auto-mirrors under RTL (leading/trailing are reading-relative)
        let senderAlias: String
        let senderContactId: String
        // The sender's stable member id. Avatar colour only.
        var senderKey: String = ""
        let timestamp: Int64
        // System notice (e.g. "X left the group") — centered/muted, no bubble.
        var isSystem: Bool = false
        // "X may have taken a screenshot" notice — same centered/muted
        // rendering as isSystem, but a DISTINCT a11y id (screenshot_notice_group)
        // so e2e can target it specifically. PERSISTED for 24 h now (docs/
        // screenshot-notice-persistence-design.md) — loaded on open from
        // AppState.loadScreenshotNotices and appended live from
        // AppState.drainScreenshotNotices.
        var isScreenshotNotice: Bool = false
        // Local wall-clock deadline (ScreenshotNotice.expiresAt) past which
        // this row is dropped on the next poll tick without a vault read.
        // Non-notice rows never expire.
        var expiresAt: Int64 = Int64.max
        // nil = pending; (delivered, total, unreachable) once the fan-out finished.
        // unreachable = members on the roster with no resolved contact on this
        // phone; they got no copy and there is no later delivery.
        var delivered: Int32? = nil
        var total: Int32? = nil
        var unreachable: Int32? = nil
    }

    // Captured once so the runestone frame is a constant CGSize and can never
    // re-measure (the zoom-free guarantee — see ContactListView).
    private var screenSize: CGSize { UIScreen.main.bounds.size }

    // Full-bleed runestone, used as a .background so it never drives the
    // content's layout (keyboard avoidance stays intact). Fixed CGSize frame =
    // zoom-proof; ignoresSafeArea = full-bleed.
    private var groupRunestoneBackground: some View {
        let artLevel = appState.controller.displayProtectionLevel()
        return ZStack {
            Color.runBackground
            Image(uiImage: RunestonePictures.image(runestoneAsset("runestone_dim", level: artLevel), choice: theme.choice))
                .resizable().scaledToFill()
                .frame(width: screenSize.width, height: screenSize.height)
                .clipped()
            Image(uiImage: RunestonePictures.image(runestoneAsset("runestone_bright_and_lit", level: artLevel), choice: theme.choice))
                .resizable().scaledToFill()
                .frame(width: screenSize.width, height: screenSize.height)
                .clipped()
                .opacity(appState.isRelayReachable ? 1 : 0)
                .animation(.easeInOut(duration: 0.6), value: appState.isRelayReachable)
            // What the picture theme has the app draw: falling snow, a candle flame (nothing otherwise).
            RunestoneEffects()
            Color.black.opacity(0.55)
        }
        .ignoresSafeArea()
    }

    /// Plain mode: the stone's dim/lit state was the only sign that the relay cannot be reached
    /// right now, so say it in the existing words. Nothing when connected.
    /// Android sibling: the plain_mode_relay_line Text in GroupConversationScreen.kt.
    @ViewBuilder
    private var plainRelayLine: some View {
        if plain.enabled && !appState.isRelayReachable {
            Text(L10n.connectRelayPhase)
                .font(.runeCaption)
                .foregroundColor(Color.runTextSecondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: .infinity)
                .padding(.horizontal, 16)
                .padding(.vertical, 4)
                .accessibilityIdentifier("plain_mode_relay_line")
            // No relay answer 90 s after a network restore (AppState.networkRestoreReopenHint):
            // the existing close-and-reopen text, gone with the first relay answer.
            if appState.networkRestoreReopenHint {
                Text(L10n.connectTorStalledLongHint)
                    .font(.runeCaption)
                    .foregroundColor(Color.runTextSecondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: .infinity)
                    .padding(.horizontal, 16)
                    .padding(.bottom, 4)
                    .accessibilityIdentifier("network_restore_reopen_hint")
            }
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            plainRelayLine
            messageList
            statusBanner
            inviteReadFirstNotice
            shutOutNotice
            Divider().background(Color.runDivider)
            inputBar
            // The app's own keys, on the Maximum level, while the message field is edited.
        }
        // Discreet, runestone-flavoured fetch/leave feedback (fades on its own),
        // overlaid in the lower third so it never reflows the message list.
        .overlay {
            if let whisper = runeWhisper {
                VStack {
                    Spacer()
                    Spacer()
                    Text(ConversationRunes.shared.label(state: whisper))
                        .font(.rune(15, relativeTo: .subheadline))
                        .italic()
                        .tracking(3.5)
                        .foregroundColor(Color(red: 0.86, green: 0.71, blue: 0.46).opacity(0.72))
                        .shadow(color: Color(red: 0.75, green: 0.22, blue: 0.15).opacity(0.3), radius: 10)
                        .transition(.opacity)
                        .accessibilityIdentifier("rune_whisper")
                        .id(whisper)
                    Spacer()
                }
                .allowsHitTesting(false)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        // Runestone as a BACKGROUND, not a ZStack sibling: its fixed screen-sized
        // frame (zoom-proofing) would otherwise force the stack full-screen and
        // defeat keyboard avoidance, leaving the input bar behind the on-screen
        // keyboard on a physical device. As a background it stays full-bleed +
        // zoom-proof without driving the content layout. (Mirrors ConversationView.)
        .background(groupRunestoneBackground)
        .navigationBarTitleDisplayMode(.inline)
        .navigationBarBackButtonHidden(true)
        .runNavigationBarChrome()
        .toolbar { groupToolbar }
        .sheet(isPresented: $showInfo) {
            GroupInfoView(
                groupId: groupId,
                onDismiss: { showInfo = false },
                onLeft: {
                    showInfo = false
                    dismiss()
                }
            )
            .privacyCovered()
        }
        .draftCopyWarning($copyRequest)
        // View-only memory popup (alias + the user's private memory).
        .overlay {
            if showMemoryAlert, let pop = memoryPopup {
                RuneDialogOverlay(
                    title: pop.alias,
                    message: pop.mnemonic.isEmpty ? L10n.contactListNoMemoryYet : pop.mnemonic,
                    a11yId: "group_memory_alert",
                    onScrimTap: { showMemoryAlert = false; memoryPopup = nil },
                    actions: [RuneDialogAction(L10n.commonOk) { showMemoryAlert = false; memoryPopup = nil }]
                )
            }
        }
        .onChange(of: scenePhase) { phase in
            // IOS-SEC-2 parity with ContactListView: keep the plaintext memory
            // out of the app-switcher snapshot — alerts have no overlay hook.
            if phase != .active {
                showMemoryAlert = false
                memoryPopup = nil
            }
        }
        .onAppear {
            isRelay = appState.isRelayGroup(groupId: groupId)
            refreshHeader()
            startPolling()
            if isRelay {
                // On open: state check, roster fetch, admin duties (blocking relay call,
                // off the main thread inside the wrapper).
                let gid = groupId
                Task { @MainActor in
                    if let st = await appState.refreshRelayGroup(groupId: gid) { relayStatus = st }
                    refreshHeader()
                }
            }
            LogBuffer.shared.append(level: "D", tag: "GroupChat", message: "group conversation opened")
            // Fourth FAST control-cadence condition (2026-10-01): while this group
            // conversation is on screen — GroupInfoView is a sheet over it, so it is
            // covered too — the background control sweep polls at the fast cadence,
            // per cycle only. Ends with the screen. Android sibling:
            // GroupConversationScreen / GroupInfoScreen DisposableEffect.
            appState.controller.setGroupConversationForeground(screenKey: "conv:\(groupId)", open: true)
            // First-conversation-ever burn-on-read notice (shared helper in
            // ConversationView.swift — same vault-meta latch as the 1:1 view, so
            // it shows once total whichever conversation type opens first).
            if let vault = appState.vault { showBurnNotice = consumeBurnNoticeOnce(vault) }
            // Screenshot-taken notice (RÚN-07): mirrors ConversationView's scope (see
            // its kdoc) — this group plus the origin of every foreign row. Registered
            // only while this group is on screen (a Group Info sheet over it keeps it
            // registered) — removed in onDisappear below.
            if let old = screenshotScopeToken { appState.unregisterScreenshotScope(old) }
            screenshotScopeToken = appState.registerScreenshotScope { screenshotOrigins() }
        }
        .burnOnReadNotice(isPresented: $showBurnNotice)
        .onDisappear {
            appState.clearInviteReadFirst(groupId: groupId)
            appState.controller.setGroupConversationForeground(screenKey: "conv:\(groupId)", open: false)
            if let token = screenshotScopeToken {
                appState.unregisterScreenshotScope(token)
                screenshotScopeToken = nil
            }
            pollTask?.cancel()
            // Do NOT cancel in-flight SEND tasks — a group send must survive leaving
            // the conversation (same silent-loss bug as the 1:1 send). They finish on
            // their own; just drop our references.
            sendTasks.removeAll()
            let count = messages.count
            heldSent.cancelAll()
            messages.removeAll()
            LogBuffer.shared.append(level: "D", tag: "GroupChat", message: "group conversation closed, \(count) message(s) erased from memory")
        }
    }

    /// Back chevron (leaves immediately), group name + subtitle, group-info button.
    @ToolbarContentBuilder
    private var groupToolbar: some ToolbarContent {
        ToolbarItem(placement: .navigationBarLeading) {
            Button { dismiss() } label: {
                // chevron.backward (not chevron.left): an auto-mirroring semantic
                // SF Symbol that points toward reading-start under RTL (ar/fa)
                // instead of a fixed left-pointing glyph.
                Image(systemName: "chevron.backward")
                    .foregroundColor(Color.runTextPrimary)
                    .transaction { $0.animation = nil }  // never animate this control
            }
            // Leaving is IMMEDIATE (retrieve-ack): chevron and edge-swipe pop at
            // once; a drain not yet shown is abandoned on disappear.
            .accessibilityIdentifier("group_conversation_back")
        }
        ToolbarItem(placement: .principal) {
            VStack(spacing: 1) {
                Text(groupName)
                    .font(.runeHeadline)
                    .foregroundColor(Color.runTextPrimary)
                    .lineLimit(1)
                    .truncationMode(.tail)
                    .accessibilityIdentifier("group_conversation_title")
                Text(subtitle)
                    .font(.runeCaption2)
                    .foregroundColor(Color.runTextSecondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
            }
        }
        ToolbarItem(placement: .navigationBarTrailing) {
            Button { showInfo = true } label: {
                Image(systemName: "info.circle")
                    .foregroundColor(Color.runTextPrimary)
            }
            .accessibilityIdentifier("group_info_button")
        }
    }

    // MARK: - Subviews

    private var messageList: some View {
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(spacing: 8) {
                    ForEach(shownMessages) { msg in
                        GroupBubble(message: msg)
                            .id(msg.id)
                            .holdToPeek(timePeek, millis: (msg.isSystem || msg.isScreenshotNotice) ? 0 : msg.timestamp) {
                                guard !msg.isSent, !msg.isSystem, !msg.isScreenshotNotice, !msg.senderContactId.isEmpty else { return }
                                // getContact() carries a raw
                                // sharedSecret; project the mnemonic then wipe.
                                let senderRecord = appState.vault?.getContact(contactId: msg.senderContactId)
                                let mnemonic = senderRecord?.mnemonic ?? ""
                                senderRecord?.sharedSecret.secureWipe()
                                memoryPopup = (msg.senderAlias, mnemonic)
                                showMemoryAlert = true
                            }
                    }
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
            }
            .accessibilityIdentifier("group_message_list")
            .overlay(BubbleTimePeekOverlay(peek: timePeek))
            .onChange(of: shownMessages.count) { _ in
                guard let last = shownMessages.last else { return }
                withAnimation { proxy.scrollTo(last.id, anchor: .bottom) }
            }
        }
    }

    /// Relay group: the "removed" and "needs a new invite" states — nothing can be sent any more.
    private var composerLocked: Bool {
        guard isRelay, let st = relayStatus else { return false }
        // Rún 3.0: a member this phone's group key chain cannot open any more is shut out.
        if st.shutOut { return true }
        return st.kind == GroupV2StatusKind.removed || st.kind == GroupV2StatusKind.needsNewInvite
    }

    /// A Join tap on this group's invitation answered "read first" and opened this conversation
    /// (AppState.inviteReadFirstGroupId): one line says why; the invitation waits in the list.
    /// Android sibling: GroupConversationScreen.kt (group_invite_read_first_notice).
    @ViewBuilder
    private var inviteReadFirstNotice: some View {
        if appState.inviteReadFirstGroupId == groupId {
            Text(L10n.contactListGroupInviteReadFirst)
                .font(.runeCaption)
                .foregroundColor(Color.runTextSecondary)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 16)
                .padding(.vertical, 8)
                .background(Color.runSurface)
                .accessibilityIdentifier("group_invite_read_first_notice")
        }
    }

    /// Rún 3.0 (GroupV2GroupStatus.shutOut): the notice above the composer. Android sibling:
    /// GroupConversationScreen.kt (group_shut_out_notice).
    @ViewBuilder
    private var shutOutNotice: some View {
        if isRelay, relayStatus?.shutOut == true {
            Text(L10n.v3GroupShutOut)
                .font(.runeCaption)
                .foregroundColor(Color.runTextSecondary)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 16)
                .padding(.vertical, 8)
                .background(Color.runSurface)
                .accessibilityIdentifier("group_shut_out_notice")
        }
    }

    /// Relay group status: one line above the composer when the group is not fully OK.
    private var statusBannerText: String? {
        guard isRelay, let st = relayStatus else { return nil }
        switch st.kind {
        case GroupV2StatusKind.joining: return L10n.groupStatusJoining
        case GroupV2StatusKind.waitingForAdmin: return L10n.groupStatusWaitingAdmin
        case GroupV2StatusKind.removed: return L10n.groupStatusRemoved
        case GroupV2StatusKind.needsNewInvite: return L10n.groupStatusNeedsInvite
        case GroupV2StatusKind.ok:
            return st.membersNotReceiving > 0 ? L10n.groupStatusNotReceiving(Int(st.membersNotReceiving)) : nil
        default: return nil
        }
    }

    @ViewBuilder
    private var statusBanner: some View {
        if let text = statusBannerText {
            Text(text)
                .font(.runeCaption)
                .foregroundColor(Color.runTextSecondary)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 16)
                .padding(.vertical, 8)
                .background(Color.runBackground)
                .accessibilityIdentifier("group_status_banner")
        }
    }

    private var inputBar: some View {
        // iOS keeps the no-learning composer at EVERY tier (2026-09-21, reverting the
        // 2026-09-20 tier split for iOS only): the
        // password content type is the ONLY modifier that keeps this field out
        // of QuickType's learned vocabulary, and unlike Gboard the iOS keyboard
        // keeps its emoji key in that mode, so there is no emoji cost to pay
        // here. On the Maximum level the field has no system keyboard at all: it is
        // typed on the app's own keys (OwnKeysInput.swift).
        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                ComposerTextField(text: $inputText, copyRequest: $copyRequest,
                                  identifier: "group_message_input",
                                  disabled: composerLocked) { sendMessage() }

                Button { sendMessage() } label: {
                    Image(systemName: "arrow.up.circle.fill")
                        .font(.system(size: 32))
                        .foregroundColor(canSend ? Color.runTextPrimary : Color(hex: 0x333333))
                }
                .disabled(!canSend)
                .accessibilityIdentifier("group_send_button")
            }
        }
        .transaction { $0.animation = nil }    // never animate the input bar
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .background(Color.runBackground)
    }

    /// The composer holds something other than whitespace.
    private var hasDraft: Bool { !inputText.trimmingCharacters(in: .whitespaces).isEmpty }

    /// Tor (when required) is up AND the relay answered — a send can go out now.
    private var transportReady: Bool { appState.isTorConnected && appState.isRelayReachable }

    private var canSend: Bool {
        hasDraft && transportReady && !composerLocked
    }

    // MARK: - Logic

    private func refreshHeader() {
        guard let vault = appState.vault else { return }
        let gid = groupId
        let relay = isRelay
        let gm = appState.controller.groupManager
        // Read the header rows OFF the main actor — this runs after
        // EVERY 3–8 s poll and does 2 SQLCipher decrypts. pollGroup already reads/writes the
        // vault off-main, so a detached read is safe; state + dismiss hop back to main.
        Task.detached(priority: .userInitiated) {
            let group = vault.getGroup(groupId: gid)
            let members = vault.getGroupMembers(groupId: gid)
            // Relay group: roster size + status from the group's own record (takes the
            // group's lock, so never on the main actor).
            let relayCount: Int? = relay ? (gm?.relayGroupMembers(groupId: gid) ?? []).count : nil
            let relayStatusNow: GroupV2GroupStatus? = relay ? gm?.relayGroupStatus(groupId: gid) : nil
            // Plain reads (no relay call): 0 unless this phone administers the group.
            var invitedNow = 0
            if relay, let gm {
                let roster = gm.relayGroupMembers(groupId: gid)
                if roster.contains(where: { $0.isSelf && $0.isAdmin }) {
                    invitedNow = groupHeaderInvitedCount(
                        invitedContactIds: gm.relayGroupInvited(groupId: gid),
                        memberContactIds: Set(roster.compactMap { $0.contactId as String? }))
                }
            }
            await MainActor.run {
                guard let group else {
                    dismiss()   // admin removed us (roster applied during some poll)
                    return
                }
                groupName = group.name
                if relay {
                    if let st = relayStatusNow { relayStatus = st }
                    if invitedNow != invitedCount { invitedCount = invitedNow }
                    let n = (relayCount ?? 0) > 0 ? relayCount ?? 0 : members.count
                    // A count of 0 is "roster not known yet" (a relay group we were invited to,
                    // before the admin's phone added us): no count instead of "0 members".
                    // Admin with invited contacts who have not joined: "1 member, 2 invited".
                    let counted = (group.isAdmin && invitedNow > 0)
                        ? L10n.groupHeaderMembersInvited(L10n.groupInfoMembers(n), invitedNow)
                        : L10n.groupInfoMembers(n)
                    subtitle = n <= 0 ? "" : counted + (group.isAdmin ? " · " + L10n.groupInfoAdminSuffix : "")
                    return
                }
                let resolved = members.filter { $0.contactId != nil }.count + 1   // self
                if members.isEmpty {
                    subtitle = ""
                } else if resolved < members.count {
                    subtitle = L10n.groupInfoMembers(members.count) + " · " + L10n.groupInfoNotReachableSuffix(members.count - resolved)
                } else {
                    subtitle = L10n.groupInfoMembers(members.count) + (group.isAdmin ? " · " + L10n.groupInfoAdminSuffix : "")
                }
            }
        }
    }

    /// RÚN-07: the conversations whose text is in this screen's list right now — this
    /// group alone (the list holds only this group's rows).
    private func screenshotOrigins() -> [ScreenshotOrigin] {
        [ScreenshotOrigin(conversationId: groupId, isGroup: true)]
    }

    // Keep the list ordered by timestamp. Group traffic merges
    // from N pairwise inboxes (shuffled shared-side), so a slower inbox can deliver an
    // OLDER message in a later poll; a plain append placed it BELOW a newer one and the
    // visible HH:mm made the inversion obvious. Insert at the sorted position instead
    // (small in-memory list); `.last` stays the newest so autoscroll is unaffected.
    private func insertByTimestamp(_ msg: GroupChatMessage) {
        let idx = messages.firstIndex { ($0.timestamp, $0.id) > (msg.timestamp, msg.id) } ?? messages.count
        messages.insert(msg, at: idx)
    }

    private func sendMessage() {
        let text = inputText.trimmingCharacters(in: .whitespaces)
        guard !text.isEmpty, appState.isTorConnected else { return }
        inputText = ""

        let msgId = UUID().uuidString
        insertByTimestamp(GroupChatMessage(
            id: msgId, text: text, isSent: true,
            senderAlias: "", senderContactId: "",
            timestamp: Int64(Date().timeIntervalSince1970 * 1000)
        ))
        heldSent.hold(msgId)   // drawn after the hold (1 s); the send below starts now

        // K-03: captured at tap time; the send belongs to this unlocked session only.
        let groupSendEpoch = SendSession.companion.shared.sessionEpoch
        let task = Task { @MainActor in
            // Fan-out (shuffled + jittered) happens inside GroupManager.
            let result = await appState.sendGroupMessage(groupId: groupId, text: text, sessionEpoch: groupSendEpoch)
            if Task.isCancelled { return }
            // K-03: the session ended meanwhile (lock / wipe): write nothing back.
            guard appState.isSendSessionCurrent(groupSendEpoch) else { return }
            // RÚN-05: this send deliberately outlives the screen. If the screen closed
            // meanwhile its list was erased (the sent row is gone): write nothing back —
            // not even the "did not reach N" note below.
            guard messages.contains(where: { $0.id == msgId }) else { return }
            if let idx = messages.firstIndex(where: { $0.id == msgId }) {
                messages[idx].delivered = result?.delivered ?? 0
                messages[idx].total = result?.total ?? 0
                messages[idx].unreachable = result?.unreachable ?? 0
            }
            // Explain the mark once per DISTINCT count (mirrors Android): who got
            // nothing and why, and that there is no later delivery (no backfill).
            let undelivered = result?.undelivered ?? 0
            if undelivered > 0 && undelivered != undeliveredNoticed {
                undeliveredNoticed = undelivered
                let now = Int64(Date().timeIntervalSince1970 * 1000)
                insertByTimestamp(GroupChatMessage(
                    id: "g-sys-local-undelivered-\(now)",
                    text: L10n.groupNoticeNotDelivered(Int(undelivered)),
                    isSent: false, senderAlias: "", senderContactId: "",
                    timestamp: now, isSystem: true
                ))
            }
        }
        sendTasks.append(task)
    }

    private func startPolling() {
        pollTask?.cancel()   // Cancel any prior loop before reassigning
        pollTask = Task { @MainActor in
            var verdictShown = false
            let openedAt = Date()
            var firstPoll = true
            // RÚN-05: the session this loop belongs to — checked after EVERY `await`
            // before `messages` is touched (mirrors ConversationView.startPolling).
            let session = appState.conversationPollToken
            // Announce the fetch on open — only when the relay is reachable; with
            // no relay there are no runes to consult.
            if appState.isRelayReachable {
                withAnimation(.easeIn(duration: 1.3)) { runeWhisper = ConversationRunes.shared.CONSULTING }
            }
            // Load-on-open: every UNEXPIRED persisted notice for this group,
            // oldest first — mirrors ConversationView's load-on-open (docs/
            // screenshot-notice-persistence-design.md §0). Runs ONCE, before
            // the loop below; the loop only ever APPENDS newly arrived
            // notices from here on. Dedupe id keys on receivedAt (the
            // store's stable ordering key), matching the per-tick drain.
            let persistedNotices = await appState.loadScreenshotNotices(conversationId: groupId)
            guard appState.isConversationPollCurrent(session) else { return }
            for n in persistedNotices {
                let stableId = "g-sys-ss-\(n.senderContactId)-\(n.receivedAt)"
                if messages.contains(where: { $0.id == stableId }) { continue }
                insertByTimestamp(GroupChatMessage(
                    id: stableId,
                    text: "\(L10n.commonScreenshotNotice(n.senderAlias)) · \(formatNoticeTime(n.timestamp))",
                    isSent: false,
                    senderAlias: n.senderAlias,
                    senderContactId: n.senderContactId,
                    timestamp: n.timestamp,
                    isScreenshotNotice: true,
                    expiresAt: n.expiresAt
                ))
            }
            while !Task.isCancelled {
                // Cadence (3–8 s; each cycle polls N member inboxes, shuffled inside
                // GroupManager). Skipped before the FIRST poll so the open fetch is
                // immediate (matches the 1:1 screen). Leaving cancels this task, so
                // back is never delayed by it.
                if !firstPoll {
                    try? await Task.sleep(nanoseconds: UInt64(Double.random(in: 3.0...8.0) * 1_000_000_000))
                }
                firstPoll = false
                guard appState.isConversationPollCurrent(session) else { break }
                // The group info sheet lies over this screen: nothing fetched now would be
                // seen, and showing is what lets a fetch be acknowledged (the relay then drops
                // it). A user who leaves the app from the sheet would lose it unseen. Wait
                // until the sheet is closed. Android: GroupConversationScreen `covered`.
                if showInfo { continue }
                // NO per-iteration checkRelayReachability() here (Android parity):
                // AppState.startRelayCheck's 8–12 s health loop owns reachability —
                // and everything that rides along with it (the update nudge, the
                // review prompt, the miss-streak/NEWNYM ladder, relayConnectPhase,
                // relayHandshakeComplete). This screen only READS
                // `appState.isRelayReachable` (whisper, runestone, send gate) and
                // that loop keeps it current. Probing from here put a full onion
                // round-trip in front of every poll, and so in front of every
                // back tap — on top of the fan-out this loop already does.
                // RETRIEVE-ACK: poll UNCOMMITTED (decrypt only), append to the list, THEN
                // commit (persist ratchet / anti-replay state + fire-and-forget ack).
                // Leaving is immediate: this task is cancelled on disappear, and a drain
                // that was not yet shown is abandoned (dropping it is also safe — the
                // relay re-delivers after its lease). awaitDrain returns nil only when
                // this task is cancelled; a drain that lands after that is abandoned by
                // the closure itself. The members' GETs run concurrently (GROUP-FANOUT).
                // Parked items come first in `messages` and leave the buffer only on commit.
                let drained = await awaitDrain { () -> PendingDrain<GroupMessage>? in
                    let d = await appState.pollGroupPending(groupId: groupId)
                    if Task.isCancelled, let d { appState.abandonDrain(d); return nil }
                    return d
                }
                guard let drainOpt = drained, appState.isConversationPollCurrent(session) else {
                    if let d = drained ?? nil { appState.abandonDrain(d) }
                    break
                }
                let drain = drainOpt
                // The info sheet was opened while that fetch was on its way: its messages would
                // be appended and acknowledged behind the sheet without ever being seen. HOLD the
                // fetch, uncommitted, until the sheet is closed, then show and commit it as usual.
                // Not given back: a fetch also carries roster notices (joined, left, new admin)
                // that are handed out once (review 7baa237). Leaving meanwhile abandons it, so
                // nothing is acknowledged unseen. Android: GroupConversationScreen, `while (covered)`.
                while showInfo && !Task.isCancelled {
                    try? await Task.sleep(nanoseconds: 250_000_000)
                }
                if Task.isCancelled || !appState.isConversationPollCurrent(session) {
                    if let d = drain { appState.abandonDrain(d) }
                    break
                }
                let received = (drain?.messages ?? []) as [GroupMessage]
                for gm in received {
                    // Stable dedupe key: pairwise channel + sender counter. System
                    // notices share counter 0, so key those by timestamp instead.
                    // No contact id — the member id keeps the key per sender.
                    let who = gm.senderContactId.isEmpty ? gm.senderKey : gm.senderContactId
                    let stableId = gm.isSystem
                        ? "g-sys-\(who)-\(gm.timestamp)"
                        : "g-\(who)-\(gm.dedupeId)"   // T1: dedupeId is rx-/dr- namespaced
                    if messages.contains(where: { $0.id == stableId }) { continue }
                    insertByTimestamp(GroupChatMessage(
                        id: stableId,
                        text: gm.text,
                        isSent: false,
                        senderAlias: gm.senderAlias,
                        senderContactId: gm.senderContactId,
                        senderKey: gm.senderKey,
                        timestamp: gm.timestamp,
                        isSystem: gm.isSystem
                    ))
                }
                // "Screenshot taken" notices: collected automatically inside the
                // poll above (pollGroup/pollAllControls), drained here — same
                // background context, never main (it resolves the alias from
                // the vault). The RAM buffer drain is destructive (rendered
                // once here), but the notice was ALSO already persisted, so it
                // still shows on the next open via the load-on-open block
                // above. Dedupe id keys on receivedAt (the store's stable
                // ordering key) so it matches the load-on-open id.
                let noticesRS = await appState.drainScreenshotNotices(conversationId: groupId)
                // RÚN-05: append nothing if the screen closed or the app locked during
                // that await; the drain's rows were appended before it and it is committed
                // below as before (after a lock the ack fence makes that a no-op).
                if appState.isConversationPollCurrent(session) {
                    for n in noticesRS {
                        let stableId = "g-sys-ss-\(n.senderContactId)-\(n.receivedAt)"
                        if messages.contains(where: { $0.id == stableId }) { continue }
                        insertByTimestamp(GroupChatMessage(
                            id: stableId,
                            text: "\(L10n.commonScreenshotNotice(n.senderAlias)) · \(formatNoticeTime(n.timestamp))",
                            isSent: false,
                            senderAlias: n.senderAlias,
                            senderContactId: n.senderContactId,
                            timestamp: n.timestamp,
                            isScreenshotNotice: true,
                            expiresAt: n.expiresAt
                        ))
                    }
                }
                // Everything is on screen (the @State list holds the items): COMMIT, off
                // main, and finish it before the next poll of this group starts. NEVER
                // commit from a scenePhase/teardown path — an uncommitted drain is what
                // protects the message across a lock.
                if let drain, !drain.isEmpty { await appState.commitDrain(drain) }
                guard appState.isConversationPollCurrent(session) else { break }
                // Rosters may have been applied during the poll.
                refreshHeader()
                // First successful fetch: hold "Consulting…" then reveal the
                // verdict (mirrors the 1:1 screen). Only when the relay is up.
                if !verdictShown && appState.isRelayReachable {
                    verdictShown = true
                    let foundAny = !messages.isEmpty
                    let elapsed = Date().timeIntervalSince(openedAt)
                    Task { @MainActor in
                        if elapsed < 1.6 {
                            try? await Task.sleep(nanoseconds: UInt64((1.6 - elapsed) * 1_000_000_000))
                        }
                        withAnimation(.easeInOut(duration: 1.2)) {
                            runeWhisper = ConversationRunes.shared.verdict(hasMessages: foundAny)
                        }
                        try? await Task.sleep(nanoseconds: 2_600_000_000)
                        // Clear only if it's still a transient verdict — a leave/consult
                        // state set meanwhile must survive (shared rule; matches 1:1).
                        if ConversationRunes.shared.isTransientVerdict(whisper: runeWhisper) {
                            withAnimation(.easeOut(duration: 1.5)) { runeWhisper = nil }
                        }
                    }
                }
                // Hide any notice row whose TTL passed since it was rendered —
                // cheap (in-memory only), no vault read per tick; the vault-side
                // rows are pruned separately (GroupManager.pruneExpiredScreenshot-
                // Notices on the background control sweep, and ScreenshotNotice-
                // Store on write/read).
                let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
                messages.removeAll { $0.isScreenshotNotice && $0.expiresAt <= nowMs }
            }
        }
    }
}

// MARK: - Group info (member list + admin membership management)

struct GroupInfoView: View {
    @EnvironmentObject private var appState: AppState
    let groupId: String
    let onDismiss: () -> Void
    let onLeft: () -> Void

    @State private var groupName = ""
    @State private var isAdmin = false
    @State private var members: [MemberDisplay] = []
    @State private var eligibleToAdd: [Candidate] = []
    /// Relay group, admin only: contacts invited but not members yet, shown under the members.
    @State private var invited: [Candidate] = []
    /// G-01: relay group, admin only: members whose removal is still under way (shown dimmed, no actions).
    @State private var removing: [MemberDisplay] = []
    /// Rún 3.0 (spec 4 rule 6), relay group, admin only: members left out of the roster's wraps (or
    /// lost by the relay) that are linked to a contact; each row offers "Invite again".
    /// Android sibling: GroupInfoScreen.kt relayInviteAgain.
    @State private var inviteAgain: [MemberDisplay] = []
    /// Rún 3.0 (spec 13.6), the outgoing admin: the successor of the open hand-off, nil without
    /// one. While set the membership is frozen. Android sibling: GroupInfoScreen.kt handoffPending.
    @State private var handoffPending: GroupV2MemberInfo? = nil
    /// A hand-off is open at all (also when its successor is no longer listed): the cancel stays reachable.
    @State private var handoffOpen = false
    @State private var showCancelHandoff = false
    @State private var handoffTooLate = false
    // What reload() last showed — compared by watchRoster() (see there).
    @State private var rosterStamp: String? = nil
    @State private var working = false
    @State private var showAddPicker = false
    @State private var showLeaveConfirm = false
    @State private var showChooseAdmin = false
    /// The relay group's member list has been read at least once (it is read off the main
    /// thread and waits for the group's lock, which a relay call may hold for seconds).
    @State private var relayLoaded = false
    /// "Leave group" was tapped before that: the choice is made when the list has arrived.
    @State private var leaveAsked = false
    @State private var actionMember: MemberDisplay? = nil
    @State private var makeAdminTarget: MemberDisplay? = nil
    @State private var showMakeAdminConfirm = false
    // Remove-from-group confirmation. Android sibling: GroupInfoScreen.kt removeTarget.
    @State private var removeTarget: MemberDisplay? = nil
    @State private var showRemoveConfirm = false
    // Withdraw-invite confirmation: an invited row the admin tapped.
    @State private var withdrawTarget: Candidate? = nil
    @State private var showWithdrawConfirm = false
    // Surfaced when the admin-handoff write fails
    // so we do NOT leave into a permanently unmanageable (no-admin) group.
    @State private var transferFailed = false
    // Relay group (v2): set by reload(); a failed hand-off then reads "not through yet".
    @State private var isRelay = false
    /// Relay group, admin only: per-member key renewal status (nil for a non-admin). Screen
    /// state only: gone with the sheet, never logged. Android sibling: GroupInfoScreen.kt keyStatus.
    @State private var keyStatus: GroupV2KeyRenewalStatus? = nil
    @State private var renewResult: String? = nil
    #if DEBUG
    /// DEBUG only: the state string of `debug_v3_group_state` (nil for an older-format group).
    @State private var debugV3State: String? = nil
    #endif

    /// Spec 13.6: an open hand-off freezes the membership; what the shared layer would refuse is off.
    private var membershipFrozen: Bool {
        isRelay && V3UiBridgeKt.groupMembershipFrozen(isAdmin: isAdmin, handoffPending: handoffOpen || handoffPending != nil)
    }

    struct MemberDisplay: Identifiable {
        let id: String          // memberId
        let contactId: String?
        let alias: String
        let mnemonic: String    // the user's PRIVATE memory of who this is ("" if none)
        let isSelf: Bool
        let isAdmin: Bool
        let resolved: Bool
        // Relay group own row: the "You" tag is shown next to the member's name.
        var youTag: Bool = false
    }

    struct Candidate: Identifiable {
        let id: String          // contactId
        let alias: String
    }

    var body: some View {
        NavigationStack {
            ZStack {
                Color.runBackground.ignoresSafeArea()

                VStack(spacing: 0) {
                    memberSection

                    Button {
                        // An admin must hand the role to someone before leaving
                        // (else nobody can ever change the member list). Force the
                        // choice when there's an eligible successor; if there's
                        // none reachable, fall back to the plain confirm.
                        // Relay group whose member list has not arrived yet: the choice is
                        // made when it has (reloadRelay). Decided on an empty list, an admin
                        // got the plain confirm, the leave was refused (hand the role over
                        // first) and the sheet closed as if the group had been left.
                        if isRelay && !relayLoaded { leaveAsked = true }
                        else { decideLeave() }
                    } label: {
                        Text(L10n.groupInfoLeaveGroup)
                            .font(.runeHeadline)
                            .foregroundColor(.red)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 14)
                            .background(Color.runSurface)
                            .cornerRadius(12)
                            .padding(.horizontal)
                    }
                    // Spec 13.6: while a hand-off is open a leave is refused (it needs that hand-off).
                    .disabled(working || membershipFrozen)
                    .opacity(membershipFrozen ? 0.4 : 1)
                    .accessibilityIdentifier("group_info_leave_button")
                    .padding(.bottom, 12)
                }
            }
            #if DEBUG
            // DEBUG-only e2e hook (helpers/V3Contract.ts): 1 pt clear-ink Text, text = state string.
            // Android sibling: GroupInfoScreen.kt (BuildConfig.DEBUG).
            .overlay(alignment: .topLeading) {
                if let debugV3State {
                    Text(debugV3State)
                        .font(.runeCaption2)
                        .foregroundColor(.clear)
                        .frame(width: 1, height: 1)
                        .clipped()
                        .accessibilityIdentifier("debug_v3_group_state")
                }
            }
            #endif
            .navigationTitle(groupName)
            .navigationBarTitleDisplayMode(.inline)
            .runNavigationBarChrome()
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button(L10n.commonDone) { onDismiss() }
                        .foregroundColor(Color.runTextPrimary)
                        .accessibilityIdentifier("group_info_back")
                }
            }
            .onAppear { reload() }
            .task {
                // Relay group: state check, roster fetch, admin duties when the sheet opens
                // (blocking relay call, off the main thread inside the wrapper).
                if appState.isRelayGroup(groupId: groupId) {
                    _ = await appState.refreshRelayGroup(groupId: groupId)
                    if !Task.isCancelled && !working { reload() }
                }
                await watchRoster()
            }
            // Member actions (admin only): remove / transfer admin. Transfer
            // is offered only for RESOLVED members — an unreachable admin
            // could never coordinate the group. A Rune menu card (tap-outside
            // dismisses), mirroring Android's member-action overlay.
            .overlay { memberActionOverlay }
            // Unread warning + kept note on every OLD-style leave path (see ContactListView's
            // leave dialog): a member who has not read our texts yet drops them on
            // arrival once the leave notice removed us from their roster. Both are false
            // for a relay group (posts stay shown, nothing is kept), so it gets neither.
            .runeDialog(isPresented: $showLeaveConfirm, title: L10n.groupInfoLeaveConfirmTitleIos,
                        message: (isAdmin
                            ? L10n.groupInfoLeaveConfirmAdminMessage
                            : L10n.groupInfoLeaveConfirmMessage)
                            + (isRelay ? "" : "\n\n" + L10n.groupInfoLeaveUnreadWarning
                                + "\n\n" + L10n.groupInfoLeaveKeptNote),
                        // Destructive LAST (safety rule — see RuneDialog in UIComponents).
                        actions: [
                            .secondary(L10n.commonCancel) { },
                            RuneDialogAction(L10n.groupInfoLeaveConfirmAction, color: .runeDanger, a11yId: "group_info_leave_confirm") { leave() },
                        ])
            .runeDialog(isPresented: $showMakeAdminConfirm,
                        title: L10n.groupInfoMakeAdminConfirmTitle(bidiIsolate(makeAdminTarget?.alias ?? "")),
                        message: L10n.groupInfoMakeAdminConfirmBody,
                        a11yId: "make_admin_alert",
                        actions: [
                            .secondary(L10n.commonCancel, a11yId: "make_admin_cancel") { },
                            RuneDialogAction(L10n.groupInfoMakeAdmin, a11yId: "make_admin_confirm") {
                                if let m = makeAdminTarget { transferAdmin(to: m) }
                            },
                        ])
            .runeDialog(isPresented: $showRemoveConfirm,
                        title: L10n.groupInfoRemoveConfirmTitle(bidiIsolate(removeTarget?.alias ?? "")),
                        message: L10n.groupInfoRemoveConfirmBody,
                        a11yId: "group_remove_member_alert",
                        actions: [
                            .secondary(L10n.commonCancel, a11yId: "group_remove_member_cancel") { },
                            RuneDialogAction(L10n.groupInfoRemoveConfirmAction, color: .runeDanger, a11yId: "group_remove_member_confirm") {
                                if let m = removeTarget { remove(m) }
                            },
                        ])
            .runeDialog(isPresented: $showWithdrawConfirm,
                        title: L10n.groupInfoWithdrawConfirmTitle(bidiIsolate(withdrawTarget?.alias ?? "")),
                        message: L10n.groupInfoWithdrawConfirmBody,
                        a11yId: "group_withdraw_invite_alert",
                        actions: [
                            .secondary(L10n.commonCancel, a11yId: "group_withdraw_invite_cancel") { },
                            RuneDialogAction(L10n.groupInfoWithdrawConfirmAction, color: .runeDanger, a11yId: "group_withdraw_invite_confirm") {
                                if let c = withdrawTarget { withdrawInvite(c) }
                            },
                        ])
            // Rún 3.0 (spec 13.6): cancel the open hand-off. OK brings the admin controls back;
            // RETRY_LATER = its roster already goes through. Android sibling: GroupInfoScreen.kt.
            .runeDialog(isPresented: $showCancelHandoff,
                        title: L10n.v3GroupHandoffCancelTitle,
                        message: L10n.v3GroupHandoffCancelMessage,
                        a11yId: "group_handoff_cancel_alert",
                        actions: [
                            .secondary(L10n.v3GroupHandoffKeep, a11yId: "group_handoff_cancel_dismiss") { },
                            RuneDialogAction(L10n.v3GroupHandoffCancel, a11yId: "group_handoff_cancel_confirm") { cancelHandoff() },
                        ])
            .runeDialog(isPresented: $transferFailed,
                        title: isRelay ? L10n.groupInfoTransferPendingTitle : L10n.groupInfoTransferFailedTitle,
                        message: isRelay ? L10n.groupInfoTransferPendingMessage : L10n.groupInfoTransferFailedMessage,
                        actions: [RuneDialogAction(L10n.commonOk, a11yId: "group_info_transfer_failed_ok") { }])
            .sheet(isPresented: $showAddPicker) {
                addPicker
            }
            .sheet(isPresented: $showChooseAdmin) {
                chooseAdminPicker
            }
        }
        .preferredColorScheme(.dark)
    }

    /// The scrollable member list: the admin's add-member row, then one row per member.
    private var memberSection: some View {
        ScrollView {
            LazyVStack(spacing: 0) {
                adminActions
                ForEach(members) { member in
                    memberRow(member)
                }
                if isRelay && isAdmin {
                    ForEach(Array(removing.enumerated()), id: \.element.id) { idx, member in
                        removingRow(member, index: idx)
                    }
                    ForEach(invited) { contact in
                        invitedRow(contact)
                    }
                    ForEach(inviteAgain) { member in
                        inviteAgainRow(member)
                    }
                }
            }
        }
        .accessibilityIdentifier("group_info_member_list")
    }

    /// Admin-only rows above the member list (today: "Add member").
    @ViewBuilder
    private var adminActions: some View {
        if isRelay, V3UiBridgeKt.groupHandoffStatusLine(isAdmin: isAdmin, handoffOpen: handoffOpen, successorKnown: handoffPending != nil) != .hidden {
            handoffSection(handoffPending)
        }
        if isAdmin {
            Button {
                showAddPicker = true
            } label: {
                HStack(spacing: 12) {
                    Image(systemName: "person.badge.plus")
                        .foregroundColor(Color.runTextPrimary)
                        .frame(width: 40, height: 40)
                        .background(Color.runSurface)
                        .clipShape(Circle())
                    Text(L10n.groupInfoAddMember)
                        .font(.runeBody)
                        .foregroundColor(Color.runTextPrimary)
                    Spacer()
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 10)
                .contentShape(Rectangle())
            }
            .disabled(working || membershipFrozen)
            .opacity(membershipFrozen ? 0.4 : 1)
            .accessibilityIdentifier("add_group_member_button")
        }
        if isRelay && isAdmin, let keys = keyStatus {
            keysSection(keys)
        }
    }

    /// Rún 3.0 (spec 13.6), the outgoing admin: "Handing over admin to <name>…", why the member
    /// list is frozen, and "Cancel hand-over" (confirmed first). Android sibling: GroupInfoScreen.kt.
    @ViewBuilder
    private func handoffSection(_ pendingTo: GroupV2MemberInfo?) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            // The successor named while it is listed; else the neutral "admin change not finished".
            Text(pendingTo.map { L10n.v3GroupHandoffPending(bidiIsolate($0.name)) } ?? L10n.groupInfoTransferPendingTitle)
                .font(.runeBody)
                .foregroundColor(Color.runTextPrimary)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("group_handoff_pending")
            Text(L10n.v3GroupHandoffFrozen)
                .font(.runeCaption2)
                .foregroundColor(Color.runTextSecondary)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("group_handoff_frozen_reason")
            Button {
                showCancelHandoff = true
            } label: {
                Text(L10n.v3GroupHandoffCancel)
                    .font(.runeHeadline)
                    .foregroundColor(Color.runTextPrimary)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 14)
                    .background(Color.runSurface)
                    .cornerRadius(12)
            }
            .disabled(working)
            .accessibilityIdentifier("group_handoff_cancel")
            .padding(.top, 4)
            if handoffTooLate {
                Text(L10n.v3GroupHandoffCancelTooLate)
                    .font(.runeCaption2)
                    .foregroundColor(Color.runTextSecondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("group_handoff_cancel_result")
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    /// Admin of a relay group: "Renew keys" with its explanation, result line and admin note.
    @ViewBuilder
    private func keysSection(_ keys: GroupV2KeyRenewalStatus) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(L10n.groupKeysTitle)
                .font(.runeBody)
                .foregroundColor(Color.runTextPrimary)
            Text(L10n.groupKeysExplain)
                .font(.runeCaption2)
                .foregroundColor(Color.runTextSecondary)
            Button {
                renewKeys()
            } label: {
                Text(L10n.groupKeysRenew)
                    .font(.runeHeadline)
                    .foregroundColor(Color.runTextPrimary)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 14)
                    .background(Color.runSurface)
                    .cornerRadius(12)
            }
            .disabled(working)
            .accessibilityIdentifier("group_renew_keys")
            .padding(.top, 4)
            if let result = renewResult {
                Text(result)
                    .font(.runeCaption2)
                    .foregroundColor(Color.runTextSecondary)
                    .accessibilityIdentifier("group_renew_keys_result")
            }
            if keys.adminKeyNotCovered {
                Text(L10n.groupKeysAdminNote)
                    .font(.runeCaption2)
                    .foregroundColor(Color.runTextSecondary)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func renewKeys() {
        runOp {
            let r = await appState.renewRelayGroupKeys(groupId: groupId)
            switch r {
            case .some(.ok), .some(.pending): renewResult = L10n.groupKeysAsked
            case .some(.already): renewResult = L10n.groupKeysRecent
            case .some(.notFound): renewResult = L10n.groupKeysNobody
            default: renewResult = L10n.groupKeysFailed
            }
        }
    }

    /// The admin's status line for a member row: nil for the own row, a non-admin, or no state.
    /// `tag` is the state's word in the accessibility id (`group_member_key_status_<tag>`, the same
    /// four words as on Android), so a device test tells the states apart without reading a text.
    private func keyStatusLine(for member: MemberDisplay) -> (text: String, warning: Bool, tag: String)? {
        guard isRelay, isAdmin, !member.isSelf, let keys = keyStatus,
              let st = (keys.members as [GroupV2MemberKeyStatus]).first(where: { $0.memberId == member.id })
        else { return nil }
        switch st.state {
        case .renewed:
            let fmt = DateFormatter()
            fmt.dateStyle = .medium
            fmt.timeStyle = .none
            let date = Date(timeIntervalSince1970: Double(st.sinceMs) / 1000.0)
            return (L10n.groupKeyRenewed(fmt.string(from: date)), false, "renewed")
        case .waiting: return (L10n.groupKeyWaiting, false, "waiting")
        case .cannot: return (L10n.groupKeyCannot, false, "cannot")
        case .conflict: return (L10n.groupKeyConflict, true, "conflict")
        default: return nil
        }
    }

    /// The admin's member-action card (make admin / remove), shown over the screen.
    @ViewBuilder
    private var memberActionOverlay: some View {
        if let member = actionMember {
            ZStack {
                Color.black.opacity(0.8)
                    .ignoresSafeArea()
                    .onTapGesture { actionMember = nil }
                RuneCard {
                    Text(member.alias)
                        .font(.runeHeadline)
                        .foregroundColor(.runTextPrimary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.horizontal, 24)
                        .padding(.vertical, 10)
                    if member.resolved {
                        Button {
                            // ONE admin per group: this hands the role over, so
                            // confirm first. Android sibling: GroupInfoScreen.kt makeAdminTarget.
                            makeAdminTarget = member
                            actionMember = nil
                            showMakeAdminConfirm = true
                        } label: {
                            Text(L10n.groupInfoMakeAdmin)
                                .font(.runeBody)
                                .foregroundColor(.runTextPrimary)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(.horizontal, 24)
                                .padding(.vertical, 14)
                        }
                        .accessibilityIdentifier("member_action_make_admin")
                    }
                    Button {
                        removeTarget = member
                        actionMember = nil
                        showRemoveConfirm = true
                    } label: {
                        Text(L10n.groupInfoRemoveFromGroup)
                            .font(.runeBody)
                            .foregroundColor(.runError)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.horizontal, 24)
                            .padding(.vertical, 14)
                    }
                    .accessibilityIdentifier("member_action_remove")
                }
                .padding(48)
            }
        }
    }

    // Admin-leave: pick the successor. Lists resolved members with the user's
    // private mnemonic so they can tell who's who before handing over control.
    private var chooseAdminPicker: some View {
        NavigationStack {
            ZStack {
                Color.runBackground.ignoresSafeArea()
                VStack(spacing: 8) {
                    // Tapping a member below hands over AND leaves at once (no further
                    // confirm), so this picker carries the kept-record note of every leave path.
                    Text(L10n.groupInfoChooseAdminSubtitleIos + (isRelay ? "" : "\n\n" + L10n.groupInfoLeaveKeptNote))
                        .font(.runeCaption)
                        .foregroundColor(Color.runTextSecondary)
                        .padding(.horizontal)
                        .padding(.top, 12)
                    ScrollView {
                        LazyVStack(spacing: 0) {
                            ForEach(members.filter { !$0.isSelf && $0.resolved }) { member in
                                Button {
                                    chooseAdminAndLeave(member)
                                } label: {
                                    HStack(spacing: 12) {
                                        ZStack {
                                            Circle().fill(Color(hex: 0x5C6BC0)).frame(width: 40, height: 40)
                                            Text(member.alias.prefix(1).uppercased())
                                                .font(.runeHeadline).foregroundColor(.white)
                                        }
                                        VStack(alignment: .leading, spacing: 2) {
                                            Text(member.alias)
                                                .font(.runeBody).foregroundColor(Color.runTextPrimary)
                                                .lineLimit(1).truncationMode(.tail)
                                            if !member.mnemonic.isEmpty {
                                                Text(member.mnemonic)
                                                    .font(.runeCaption2).foregroundColor(Color.runTextSecondary)
                                                    .lineLimit(2)
                                                    .accessibilityIdentifier("choose_admin_mnemonic_\(member.id)")
                                            }
                                        }
                                        Spacer()
                                    }
                                    .padding(.horizontal, 16).padding(.vertical, 12)
                                    .contentShape(Rectangle())
                                }
                                .disabled(working)
                                .accessibilityIdentifier("choose_admin_row_\(member.id)")
                            }
                        }
                    }
                }
            }
            .navigationTitle(L10n.groupInfoChooseAdminNavTitle)
            .navigationBarTitleDisplayMode(.inline)
            .runNavigationBarChrome()
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button(L10n.commonCancel) { showChooseAdmin = false }
                        .foregroundColor(Color.runTextPrimary)
                }
            }
        }
        .coveredDarkSheet()
    }

    /// G-01: a member whose removal is under way. Drawn like a member row but dimmed, with no
    /// action and no tap target: other members' texts still reach them until the roster without
    /// them is installed.
    private func removingRow(_ member: MemberDisplay, index: Int) -> some View {
        HStack(spacing: 12) {
            ZStack {
                Circle()
                    .fill(Color.runSurface)
                    .frame(width: 40, height: 40)
                Text(member.alias.prefix(1).uppercased())
                    .font(.runeHeadline)
                    .foregroundColor(Color.runTextSecondary)
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(member.alias)
                    .font(.runeBody)
                    .foregroundColor(Color.runTextSecondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
                Text(L10n.groupInfoMemberBeingRemoved)
                    .font(.runeCaption2)
                    .foregroundColor(Color.runTextSecondary)
            }
            Spacer()
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("group_member_removing_\(index)")
    }

    /// Relay group, admin only: a contact who has been invited but is not a member yet. Dimmed:
    /// they are not in the group, and nothing sent to it reaches them. A tap offers to withdraw
    /// the invitation.
    private func invitedRow(_ contact: Candidate) -> some View {
        Button {
            if !working { withdrawTarget = contact; showWithdrawConfirm = true }
        } label: {
        HStack(spacing: 12) {
            ZStack {
                Circle()
                    .fill(Color.runSurface)
                    .frame(width: 40, height: 40)
                Text(contact.alias.prefix(1).uppercased())
                    .font(.runeHeadline)
                    .foregroundColor(Color.runTextSecondary)
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(contact.alias)
                    .font(.runeBody)
                    .foregroundColor(Color.runTextSecondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
                Text(L10n.groupInfoInvited)
                    .font(.runeCaption2)
                    .foregroundColor(Color.runTextSecondary)
                    .accessibilityIdentifier("group_invited_label_\(contact.id)")
            }
            Spacer()
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .contentShape(Rectangle())
        }
        .accessibilityIdentifier("group_invited_row_\(contact.id)")
    }

    /// Rún 3.0 (spec 4 rule 6), relay group, admin only: a member left out of the roster's wraps
    /// (no usable chain) or lost by the relay, linked to a contact. "Invite again" is an ordinary
    /// invite over the 1:1 channel (addGroupMember); it replaces the row with an invited one. Off
    /// while a hand-off is open (frozen). Android sibling: GroupInfoScreen.kt relayInviteAgain.
    @ViewBuilder
    private func inviteAgainRow(_ member: MemberDisplay) -> some View {
        if let cid = member.contactId {
            HStack(spacing: 12) {
                ZStack {
                    Circle()
                        .fill(Color.runSurface)
                        .frame(width: 40, height: 40)
                    Text(member.alias.prefix(1).uppercased())
                        .font(.runeHeadline)
                        .foregroundColor(Color.runTextSecondary)
                }
                VStack(alignment: .leading, spacing: 2) {
                    Text(member.alias)
                        .font(.runeBody)
                        .foregroundColor(Color.runTextSecondary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                    Text(L10n.v3GroupInviteAgainNote)
                        .font(.runeCaption2)
                        .foregroundColor(Color.runTextSecondary)
                }
                Spacer()
                Button {
                    runOp { _ = await appState.addGroupMember(groupId: groupId, contactId: cid) }
                } label: {
                    Text(L10n.v3GroupInviteAgain)
                        .font(.runeCaption)
                        .foregroundColor(Color.runTextPrimary)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 8)
                        .background(Color.runSurface)
                        .cornerRadius(8)
                }
                .disabled(working || membershipFrozen)
                .opacity(working || membershipFrozen ? 0.4 : 1)
                .accessibilityIdentifier("group_invite_again_\(cid)")
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
            // `.contain`: the row's id must not replace the button's (`group_invite_again_<id>`).
            .accessibilityElement(children: .contain)
            .accessibilityIdentifier("group_lost_member_row_\(cid)")
        }
    }

    @ViewBuilder
    private func memberRow(_ member: MemberDisplay) -> some View {
        Button {
            // Only the admin gets member actions, never on their own row (and none while a
            // hand-off freezes the membership, spec 13.6).
            if isAdmin && !member.isSelf && !working && !membershipFrozen { actionMember = member }
        } label: {
            HStack(spacing: 12) {
                ZStack {
                    Circle()
                        .fill(member.resolved ? Color(hex: 0x5C6BC0) : Color.runSurface)
                        .frame(width: 40, height: 40)
                    Text(member.resolved ? member.alias.prefix(1).uppercased() : "?")
                        .font(.runeHeadline)
                        .foregroundColor(.white)
                }
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 0) {
                        Text(member.alias)
                            .font(.runeBody)
                            .foregroundColor(member.resolved ? Color.runTextPrimary : Color.runTextSecondary)
                            .lineLimit(1)
                            .truncationMode(.tail)
                        if member.youTag {
                            Text(" · " + L10n.groupInfoYou)
                                .font(.runeCaption2)
                                .foregroundColor(Color.runTextSecondary)
                                .lineLimit(1)
                                .layoutPriority(1)
                        }
                    }
                    if let line = keyStatusLine(for: member) {
                        Text(line.text)
                            .font(.runeCaption2)
                            .foregroundColor(line.warning ? Color.red : Color.runTextSecondary)
                            .accessibilityIdentifier("group_member_key_status_" + line.tag)
                    }
                    if !member.resolved {
                        Text(L10n.groupInfoNoVerifiedPairing)
                            .font(.runeCaption2)
                            .foregroundColor(Color.runTextSecondary)
                    } else if !member.mnemonic.isEmpty {
                        // The user's own private memory of who this member is —
                        // vault-local, never sent anywhere; shown here because
                        // aliases are pseudonyms and a group is exactly where
                        // you need to remember who's who.
                        Text(member.mnemonic)
                            .font(.runeCaption2)
                            .foregroundColor(Color.runTextSecondary)
                            .lineLimit(2)
                            .accessibilityIdentifier("group_member_mnemonic_\(member.id)")
                    }
                }
                Spacer()
                if member.isAdmin {
                    Text(L10n.groupInfoAdminBadge)
                        .font(.runeCaption)
                        .foregroundColor(Color.runTextPrimary)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 4)
                        .background(Color.runSurface)
                        .cornerRadius(6)
                        .accessibilityIdentifier("group_admin_badge_\(member.id)")
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
            .contentShape(Rectangle())
        }
        .accessibilityIdentifier("group_member_info_row_\(member.id)")
    }

    private var addPicker: some View {
        NavigationStack {
            ZStack {
                Color.runBackground.ignoresSafeArea()
                VStack(spacing: 8) {
                    Text(isRelay ? L10n.groupInfoAddMemberPreconditionRelay : L10n.groupInfoAddMemberPrecondition)
                        .font(.runeCaption)
                        .foregroundColor(Color.runTextSecondary)
                        .padding(.horizontal)
                        .padding(.top, 12)
                    if eligibleToAdd.filter({ !appState.contactV3Waiting($0.id) }).isEmpty {
                        Text(L10n.groupInfoAddMemberEmpty)
                            .font(.runeBody)
                            .foregroundColor(Color.runTextSecondary)
                            .multilineTextAlignment(.center)
                            .padding(24)
                            .accessibilityIdentifier("add_member_empty_state")
                        Spacer()
                    } else {
                        ScrollView {
                            LazyVStack(spacing: 0) {
                                // Rún 3.0: a waiting contact (peer not updated yet) is not offered.
                                ForEach(eligibleToAdd.filter { !appState.contactV3Waiting($0.id) }) { candidate in
                                    Button {
                                        showAddPicker = false
                                        add(candidate)
                                    } label: {
                                        HStack {
                                            Text(candidate.alias)
                                                .font(.runeBody)
                                                .foregroundColor(Color.runTextPrimary)
                                                .lineLimit(1)
                                                .truncationMode(.tail)
                                            Spacer()
                                        }
                                        .padding(.horizontal, 16)
                                        .padding(.vertical, 12)
                                        .contentShape(Rectangle())
                                    }
                                    .accessibilityIdentifier("add_member_row_\(candidate.id)")
                                }
                            }
                        }
                    }
                }
            }
            .navigationTitle(L10n.groupInfoAddMember)
            .navigationBarTitleDisplayMode(.inline)
            .runNavigationBarChrome()
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button(L10n.commonCancel) { showAddPicker = false }
                        .foregroundColor(Color.runTextPrimary)
                }
            }
        }
        .coveredDarkSheet()
    }

    // MARK: logic

    /// A roster applied by the background control sweep while this sheet is open (admin
    /// handed over, member added / removed / resolved) must show without closing and
    /// reopening it: poll the shared roster stamp and reload on a change. Skipped while
    /// our own membership op runs (it reloads when it finishes) and when the vault could
    /// not be read. Android sibling: GroupInfoScreen's LaunchedEffect.
    private func watchRoster() async {
        while !Task.isCancelled {
            try? await Task.sleep(nanoseconds: 2_000_000_000)
            if Task.isCancelled { return }
            guard let vault = appState.vault else { continue }
            let gid = groupId
            let now = await Task.detached(priority: .utility) {
                GroupRosterStampKt.groupRosterStamp(vault: vault, groupId: gid)
            }.value
            if Task.isCancelled { return }
            // Relay group: names / admin role are not in the member rows the stamp covers,
            // so every tick re-reads the roster.
            if now == GroupRosterStampKt.ROSTER_STAMP_UNAVAILABLE || (now == rosterStamp && !isRelay) || working { continue }
            reload()
            if now == nil { return }   // left or removed: reload() called onLeft()
        }
    }

    private func reload() {
        guard let vault = appState.vault else { return }
        guard let group = vault.getGroup(groupId: groupId) else {
            // Left or removed while the sheet was open.
            onLeft()
            return
        }
        rosterStamp = GroupRosterStampKt.groupRosterStamp(vault: vault, groupId: groupId)
        groupName = group.name
        isAdmin = group.isAdmin
        // Relay group (v2): members are not necessarily contacts; each is shown under `info.name` (resolved by the shared code).
        // The roster goes through the group's lock (a relay refresh holds it), so it is
        // read OFF the main thread; the plain presence check above is just a vault read.
        isRelay = appState.isRelayGroup(groupId: groupId)
        if isRelay {
            reloadRelay(vault: vault)
            return
        }
        let rows = vault.getGroupMembers(groupId: groupId)
        members = rows.map { m in
            let isSelf = m.memberId == group.myMemberId
            // getContact() carries a raw sharedSecret;
            // project alias/mnemonic/resolved into locals, THEN wipe — never let
            // the record (or its secret) escape this scope.
            let contact = m.contactId.flatMap { vault.getContact(contactId: $0) }
            let alias = isSelf ? L10n.groupInfoYou : (contact?.alias ?? L10n.groupInfoNotReachable)
            let mnemonic = contact?.mnemonic ?? ""
            let resolved = isSelf || contact != nil
            contact?.sharedSecret.secureWipe()
            return MemberDisplay(
                id: m.memberId,
                contactId: m.contactId,
                alias: alias,
                mnemonic: mnemonic,
                isSelf: isSelf,
                isAdmin: m.memberId == group.adminMemberId,
                resolved: resolved
            )
        }.sorted { a, b in
            if a.isSelf != b.isSelf { return a.isSelf }
            if a.isAdmin != b.isAdmin { return a.isAdmin }
            return a.alias < b.alias
        }
        let memberContactIds = Set(rows.compactMap { $0.contactId })
        // Wipe the UNFILTERED source list —
        // the filtered-out records (the group's own members) still carry a
        // live sharedSecret. Mirrors Android's GroupInfoScreen.kt.
        let allContacts = vault.getAllContacts()
        eligibleToAdd = allContacts
            .filter { !memberContactIds.contains($0.contactId) &&
                      MessageManagerKt.contactFullyPaired(vault: vault, contactId: $0.contactId) }
            .map { Candidate(id: $0.contactId, alias: $0.alias) }
        for contact in allContacts { contact.sharedSecret.secureWipe() }
    }

    /// Relay-group half of [reload]: name rows (own row keeps "You"), the mnemonic only for a
    /// known contact, and add-candidates decided by the shared core (`canAddToRelayGroup`).
    private func reloadRelay(vault: VaultDatabase) {
        let gid = groupId
        Task { @MainActor in
            let infos = await appState.relayGroupMembers(groupId: gid)
            let shown: [MemberDisplay] = infos.map { info in
                // getContact() carries a raw sharedSecret; project alias/mnemonic into
                // locals, THEN wipe — never let the record escape this scope.
                let contact = info.contactId.flatMap { vault.getContact(contactId: $0) }
                let mnemonic = contact?.mnemonic ?? ""
                contact?.sharedSecret.secureWipe()
                return MemberDisplay(
                    id: info.memberId,
                    contactId: info.contactId,
                    alias: info.name,
                    mnemonic: mnemonic,
                    isSelf: info.isSelf,
                    isAdmin: info.isAdmin,
                    resolved: true,
                    youTag: info.isSelf
                )
            }.sorted { a, b in
                if a.isSelf != b.isSelf { return a.isSelf }
                if a.isAdmin != b.isAdmin { return a.isAdmin }
                return a.alias < b.alias
            }
            // Invited, not yet members (oldest invite first), read before anything is shown and
            // published with the members: a contact who has just joined is never in both
            // sections. A contact deleted since is not listed (its invite is withdrawn with it).
            let invitedIds = await appState.relayGroupInvited(groupId: gid)
            let invitedRows: [Candidate] = invitedIds.compactMap { id in
                guard let c = vault.getContact(contactId: id) else { return nil }
                let row = Candidate(id: c.contactId, alias: c.alias)
                c.sharedSecret.secureWipe()
                return row
            }
            members = shown
            #if DEBUG
            debugV3State = await appState.debugV3GroupState(groupId: gid)
            #endif
            // Read with the member list, so it follows every refresh of it (a renewed key
            // changes the member id: matched against this list).
            keyStatus = await appState.relayGroupKeyRenewal(groupId: gid)
            let removingInfos = await appState.relayGroupMembersBeingRemoved(groupId: gid)
            removing = removingInfos.map { info in
                MemberDisplay(
                    id: info.memberId,
                    contactId: info.contactId,
                    alias: info.name,
                    mnemonic: "",
                    isSelf: false,
                    isAdmin: info.isAdmin,
                    resolved: true,
                    youTag: false
                )
            }
            invited = invitedRows.filter { row in !shown.contains { $0.contactId == row.id } }
            // Spec 4 rule 6 / 13.6: plain view reads, no group lock, no relay call.
            let againInfos = await appState.relayGroupInviteAgain(groupId: gid)
            inviteAgain = againInfos.compactMap { info in
                guard let cid = info.contactId,
                      !shown.contains(where: { $0.contactId == cid }),
                      !invitedRows.contains(where: { $0.id == cid }) else { return nil }
                return MemberDisplay(
                    id: info.memberId,
                    contactId: cid,
                    alias: info.name,
                    mnemonic: "",
                    isSelf: false,
                    isAdmin: false,
                    resolved: true,
                    youTag: false
                )
            }
            let ho = await appState.relayGroupHandoffPending(groupId: gid)
            let hoOpen = await appState.relayGroupHandoffOpen(groupId: gid)
            if ho == nil && !hoOpen { handoffTooLate = false }
            handoffPending = ho
            handoffOpen = hoOpen
            relayLoaded = true
            if leaveAsked { leaveAsked = false; decideLeave() }
            let allContacts = vault.getAllContacts()
            let projected = allContacts.map { Candidate(id: $0.contactId, alias: $0.alias) }
            for contact in allContacts { contact.sharedSecret.secureWipe() }
            let ok = await appState.relayGroupAddCandidates(groupId: gid, contactIds: projected.map { $0.id })
            eligibleToAdd = projected.filter { ok.contains($0.id) }
        }
    }

    private func runOp(_ op: @escaping () async -> Void) {
        guard !working else { return }
        working = true
        Task { @MainActor in
            await op()
            working = false
            reload()
        }
    }

    /// Rún 3.0 (spec 13.6): the confirmed "Cancel hand-over".
    private func cancelHandoff() {
        runOp {
            let r = await appState.cancelRelayGroupAdminHandoff(groupId: groupId)
            handoffTooLate = r == GroupV2OpResult.retryLater
        }
    }

    private func add(_ candidate: Candidate) {
        runOp { _ = await appState.addGroupMember(groupId: groupId, contactId: candidate.id) }
    }

    private func withdrawInvite(_ contact: Candidate) {
        runOp { _ = await appState.withdrawGroupInvite(groupId: groupId, contactId: contact.id) }
    }

    private func remove(_ member: MemberDisplay) {
        actionMember = nil
        runOp { _ = await appState.removeGroupMember(groupId: groupId, memberId: member.id) }
    }

    private func transferAdmin(to member: MemberDisplay) {
        actionMember = nil
        runOp {
            let r = await appState.transferGroupAdminOutcome(groupId: groupId, newAdminMemberId: member.id)
            // Relay group: pending = the hand-over is open and being driven (the status line and
            // its cancel action show after the reload): no dialog. Anything but done/pending
            // failed. Old groups keep their silent behaviour.
            if r != GroupAdminTransferOutcome.done && r != GroupAdminTransferOutcome.pending && isRelay {
                transferFailed = true
            }
        }
    }

    /// The plain confirmation, or "choose a successor" for an admin with someone to hand over to.
    private func decideLeave() {
        let eligible = members.contains { !$0.isSelf && $0.resolved }
        if isAdmin && eligible { showChooseAdmin = true }
        else { showLeaveConfirm = true }
    }

    private func leave() {
        guard !working else { return }
        working = true
        Task { @MainActor in
            await appState.leaveGroup(groupId: groupId)
            working = false
            // The call also returns when nothing was left (a relay group's admin who must hand
            // the role over first, a write that failed): then the group is still here and
            // this sheet stays.
            if appState.relayGroupStillHere(groupId: groupId) { reload() } else { onLeft() }
        }
    }

    /// Admin handoff + leave: transfer the role FIRST (must persist while we're
    /// still admin and the group still exists locally), then leave.
    ///
    /// The transfer's success MUST gate the leave.
    /// transferGroupAdmin returns false when the vault write fails (GroupManager
    /// .transferAdmin: insertGroup throws, "transferAdmin persist failed") — and
    /// on that path NO new roster is broadcast, so no peer ever learns of a new
    /// admin. If we left anyway, every remaining member's stored adminMemberId
    /// would keep pointing at us (now departed) and nobody would be flagged admin
    /// (their handleLeave only re-rosters when the RECEIVER is admin) — the exact
    /// frozen, no-admin state this two-step flow exists to prevent. So on failure
    /// we DON'T leave: we stay admin locally (fail-closed), tell the user, and let
    /// them retry. Shared-layer gap (out of scope here): GroupManager itself does
    /// not retry/rollback the transfer, and the Android caller only handles the
    /// thrown-exception case, not the false return — both should mirror this gate.
    private func chooseAdminAndLeave(_ member: MemberDisplay) {
        guard !working else { return }
        working = true
        showChooseAdmin = false
        Task { @MainActor in
            let transferred = await appState.transferGroupAdminOutcome(groupId: groupId, newAdminMemberId: member.id)
            guard transferred == GroupAdminTransferOutcome.done else {
                // Fail-closed (also while the hand-over is only pending): keep the admin role
                // local, reload so the pending line shows, surface the dialog, don't leave.
                working = false
                reload()
                transferFailed = true
                return
            }
            await appState.leaveGroup(groupId: groupId)
            working = false
            onLeft()
        }
    }
}

// MARK: - Group bubble

private struct GroupBubble: View {
    let message: GroupConversationView.GroupChatMessage

    private static let senderColors: [Color] = [
        Color(hex: 0x5C6BC0), Color(hex: 0x26A69A), Color(hex: 0xEF5350),
        Color(hex: 0xAB47BC), Color(hex: 0x42A5F5), Color(hex: 0xFF7043),
        Color(hex: 0x66BB6A), Color(hex: 0xEC407A), Color(hex: 0x8D6E63),
        Color(hex: 0x78909C),
    ]

    var body: some View {
        if message.isScreenshotNotice {
            // Same centered/muted style as a system notice, but a DISTINCT a11y
            // id so e2e can target it specifically (see drainScreenshotNotices).
            Text(message.text)
                .font(.runeCaption)
                .foregroundColor(Color.runTextSecondary)
                .frame(maxWidth: .infinity, alignment: .center)
                .padding(.vertical, 4)
                .accessibilityIdentifier("screenshot_notice_group")
        } else if message.isSystem {
            // Centered, muted system notice — no bubble, no avatar/attribution.
            Text(message.text)
                .font(.runeCaption)
                .foregroundColor(Color.runTextSecondary)
                .frame(maxWidth: .infinity, alignment: .center)
                .padding(.vertical, 4)
                .accessibilityIdentifier("group_system_message")
        } else {
            bubble
        }
    }

    /// Every member copy accepted (the old "✓" condition).
    private var allDelivered: Bool {
        if let delivered = message.delivered, let total = message.total {
            return total > 0 && (total - delivered) + (message.unreachable ?? 0) == 0
        }
        return false
    }

    private var bubble: some View {
        HStack {
            if message.isSent { Spacer(minLength: 60) }

            if message.isSent {
                // Grey + translucent until EVERY member copy is accepted (a refused/partial send
                // never becomes opaque), then opaque + real colour (SentBubbleFade). No ✓ / ·.
                SentBubbleFading(sentAtMs: message.timestamp, delivered: allDelivered) { alpha, mix in
                    column(alpha: alpha, mix: mix)
                }
            } else {
                column(alpha: 1, mix: 1)
            }

            if !message.isSent { Spacer(minLength: 60) }
        }
    }

    private func column(alpha: Double, mix: Double) -> some View {
            VStack(alignment: message.isSent ? .trailing : .leading, spacing: 4) {
                VStack(alignment: .leading, spacing: 2) {
                    if !message.isSent {
                        Text(message.senderAlias)
                            .font(.runeCaption2)
                            .foregroundColor(senderColor)
                    }
                    Text(message.text)
                        .font(.runeBody)
                        .foregroundColor(.white)
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 10)
                .background(
                    ZStack {
                        if message.isSent {
                            Color(hex: Int(SentBubbleFade.shared.PENDING_GREY_RGB))
                            Color.runSentBubble.opacity(mix)
                        } else {
                            Color.runReceivedBubble
                        }
                    }
                    // Owner choice 2026-12-01: the bubble background at FILL_ALPHA (75 %), the text
                    // unchanged. compositingGroup: the grey under the real colour must not show through.
                    .compositingGroup()
                    .opacity(Double(SentBubbleFade.shared.FILL_ALPHA))
                )
                .clipShape(RoundedRectangle(cornerRadius: 18))
                .opacity(alpha)
                .accessibilityIdentifier(message.isSent ? "group_bubble_sent" : "group_bubble_received")

                HStack(spacing: 4) {
                    if message.timestamp > 0 {
                        // Test hook, same idea as the 1:1 bubble's message_sent_*: pending until
                        // the send's result is back, delivered once it came back as sent
                        // (old group: >= 1 member got it; relay group: the relay accepted it).
                        // Clear ink in a 1 pt frame: in the a11y tree, not drawn.
                        if message.isSent {
                            Text("·")
                                .font(.system(size: 9))
                                .foregroundColor(.clear)
                                .frame(width: 1, height: 1)
                                .clipped()
                                .accessibilityIdentifier((message.delivered ?? 0) > 0 ? "group_message_sent_delivered" : "group_message_sent_pending")
                        }
                    }
                    if message.isSent {
                        deliveryMark
                    }
                }
                .padding(.horizontal, 4)
            }
    }

    // e2e: every branch below carries the SAME a11y id — the indicator's text
    // IS the state ("·" pending / "✓" all delivered / "d/t" partial), so tests
    // read the label of the LAST group_delivery_status element. Id must stay
    // byte-identical to the Android testTag (GroupConversationScreen.kt).
    // "·" and "✓" are no longer DRAWN (the bubble's opacity/colour is the signal)
    // but stay in the accessibility tree as a clear-ink Text in a 1 pt frame — a
    // .hidden()/opacity-0 view would be dropped from the XCUITest tree. The failure
    // texts stay visible (red, full opacity).
    @ViewBuilder
    private var deliveryMark: some View {
        if let delivered = message.delivered, let total = message.total {
            let undelivered = (total - delivered) + (message.unreachable ?? 0)
            if undelivered > 0 {
                // Refused copies + members with no resolved contact (no retry, no
                // backfill) — surfaced honestly, in words.
                Text(L10n.groupDeliveryNotDelivered(Int(undelivered))).font(.runeCaption2).foregroundColor(.red)
                    .accessibilityIdentifier("group_delivery_status")
            } else if total > 0 {
                hiddenStatus("✓")
            } else {
                // Nobody addressable (0/0).
                Text(L10n.groupDeliveryNobody).font(.runeCaption2).foregroundColor(.red)
                    .accessibilityIdentifier("group_delivery_status")
            }
        } else {
            hiddenStatus("·")
        }
    }

    private func hiddenStatus(_ glyph: String) -> some View {
        Text(glyph)
            .font(.runeCaption2)
            .foregroundColor(.clear)
            .frame(width: 1, height: 1)
            .clipped()
            .accessibilityIdentifier("group_delivery_status")
    }

    private var senderColor: Color {
        // Relay group: the sender's member id; old group: the contact id.
        let idx = avatarColorIndex(message.senderKey.isEmpty ? message.senderContactId : message.senderKey, count: Self.senderColors.count)
        return Self.senderColors[idx]
    }

    private static func formatTime(_ millis: Int64) -> String {
        let date = Date(timeIntervalSince1970: Double(millis) / 1000.0)
        let fmt = DateFormatter()
        fmt.timeStyle = .short
        fmt.dateStyle = .none
        return fmt.string(from: date)
    }
}

// Screenshot-notice display time: locale-appropriate short time for a capture
// today, "Yesterday <time>" when the calendar day differs — the notice's 24h
// TTL means "differs" can only ever mean yesterday, never further back.
// File-scope (not nested in GroupBubble) so GroupConversationView.startPolling()
// can precompute the full notice string once, on append — mirrors
// ConversationView.swift.
fileprivate func formatNoticeTime(_ millis: Int64) -> String {
    let date = Date(timeIntervalSince1970: Double(millis) / 1000.0)
    let fmt = DateFormatter()
    fmt.timeStyle = .short
    fmt.dateStyle = .none
    let sameDay = Calendar.current.isDate(date, inSameDayAs: Date())
    let time = fmt.string(from: date)
    return sameDay ? time : L10n.commonTimeYesterday(time)
}


/// Header line of a relay group, admin only: how many invited contacts are in no roster yet.
/// A contact who joined between the two reads is a member, never counted as invited. Pure.
/// Android sibling: GroupConversationScreen.kt (groupHeaderInvitedCount).
func groupHeaderInvitedCount(invitedContactIds: [String], memberContactIds: Set<String>) -> Int {
    Set(invitedContactIds).filter { !memberContactIds.contains($0) }.count
}
