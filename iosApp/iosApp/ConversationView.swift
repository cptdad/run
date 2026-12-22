import SwiftUI
import UIKit
import shared

// ---------------------------------------------------------------------------
// ConversationView — message thread with a single contact.
//
// Matches Android implementation:
//   • Runestone dim/bright background crossfade driven by Tor state
//   • Sent messages right-aligned (#2A2A2A bubble)
//   • Received messages left-aligned (#1E1E1E bubble) with burn indicator
//   • No timestamps visible
//   • Polling on a JITTERED ~0.5–1.2 s loop while open (snappy, but per-cycle
//     randomised so it isn't a fixed-period timing beacon). KNOWN LIMITATION:
//     the inbound text inbox is drained only while
//     the conversation is open, so the relay can still infer the active contact
//     from which inbox is read. (The 1–5 s delay elsewhere is the send-retry
//     backoff, not the poll.)
//   • Messages are never persisted — they live in memory only and are gone
//     when the user leaves the conversation
//   • No autocomplete or clipboard hints on text input
//   • Send button pulses while Tor bootstrapping, disabled until ready
// ---------------------------------------------------------------------------

/// Owner request 2026-11-29 (two seconds; lowered to one second 2026-11-30): a NEW sent bubble is drawn one second after the tap, so that people
/// do not leave the app right after sending. Only the DRAWING waits: the send starts at the tap,
/// the list entry is appended at once, and the delivered map keeps using its id.
/// Android twin: `SENT_BUBBLE_SHOW_DELAY_MS` in SentBubbleHold.kt (keep the two in step).
let sentBubbleShowDelayNanos: UInt64 = 1_000_000_000

/// The ids of sent bubbles that are in the list but not drawn yet (lives in ConversationView and
/// GroupConversationView, which both skip these rows). Its timers die with the screen
/// (`cancelAll()` on disappear), so leaving within that second leaves nothing behind.
/// A Retry on an existing bubble never calls `hold`. Android twin: HeldSentBubbles.
@MainActor
final class HeldSentBubbles: ObservableObject {
    @Published private(set) var ids: Set<String> = []
    private var timers: [String: Task<Void, Never>] = [:]

    func isHeld(_ id: String) -> Bool { ids.contains(id) }

    func hold(_ id: String) {
        ids.insert(id)
        timers[id] = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: sentBubbleShowDelayNanos)
            if Task.isCancelled { return }
            self?.ids.remove(id)
            self?.timers[id] = nil
        }
    }

    func cancelAll() {
        for t in timers.values { t.cancel() }
        timers.removeAll()
        ids.removeAll()
    }
}

struct ConversationView: View {
    @EnvironmentObject private var appState: AppState
    @ObservedObject private var theme = RunestoneThemeStore.shared
    @ObservedObject private var plain = PlainModeStore.shared   // plain mode: re-draw on a flip
    @Environment(\.dismiss) private var dismiss
    let contactId: String
    /// NO-PARK (2026-10-06): a GROUP_ECHO bubble's "Open group" — navigates to the
    /// group the way the contact list does (ContentView replaces this screen).
    var onOpenGroup: (String) -> Void = { _ in }

    @State private var messages:  [ChatMessage] = []
    @StateObject private var timePeek = BubbleTimePeek()
    // New sent bubbles are in `messages` at once but drawn only after sentBubbleShowDelayNanos.
    @StateObject private var heldSent = HeldSentBubbles()
    private var shownMessages: [ChatMessage] { messages.filter { !heldSent.isHeld($0.id) } }
    @State private var inputText  = ""
    @State private var copyRequest: DraftCopyRequest? = nil   // Copy / Cut of the draft, waiting for an answer
    @State private var isSending  = false
    @State private var pollTask:  Task<Void, Never>? = nil
    // Discreet, runestone-flavoured feedback shown during the first fetch on open,
    // then faded out: "Consulting the runes…" → "The runes whisper" / "are silent".
    @State private var runeWhisper: String? = nil
    @State private var sendTasks: [Task<Void, Never>] = []
    @State private var sendButtonOpacity: Double = 1.0
    // Instant-QR pairing: until the peer's inbox announce lands, we can
    // receive but not send. Re-checked after every poll (the announce is
    // applied by pollMessages), so the send button unlocks on its own.
    @State private var hasOutbound: Bool = true
    // Older pairing: this contact's pairing kind and the days left before the sunset removes it
    // (nil = unknown just now), read off the main thread when the conversation opens.
    // Android sibling: ConversationScreen.kt (olderPairing / olderDaysLeft).
    @State private var olderPairing: Bool = false
    @State private var olderDaysLeft: Int? = nil
    // Maximum shield (MaximumShield.kt): this contact reported Maximum and THIS device is at MAXIMUM.
    @State private var maximumShield: Bool = false
    // Mirrors appState.isRelayReachable, but snaps off instantly when the
    // relay becomes unreachable so the lit runestone is NEVER visible while
    // the relay is down. Fade-in is still animated.
    @State private var litVisible: Bool = false
    // One-time burn-on-read onboarding (first conversation ever opened per
    // vault; durable vault-meta latch): the concept alert.
    @State private var showBurnNotice = false
    // Report / block actions presented as a SHEET, not a `Menu` (see
    // conversationActionsSheet for why). The chosen action is stamped in
    // `pendingConversationAction` and run in the sheet's onDismiss.
    @State private var showConversationActions = false
    @State private var pendingConversationAction: ConversationAction? = nil
    // "Report" in the ellipsis sheet now confirms
    // before handing off to AbuseReport.compose — see the disclosure dialog
    // in the body's modifier chain (conversation_report stays the same
    // a11y id on the sheet row; only its downstream action changes).
    @State private var showReportConfirm = false
    /// The failed sent bubble whose Retry / Delete popup is open (nil = closed).
    @State private var failedActionId: String? = nil
    // CONVERSATION-SCOPED "I took a screenshot" sender (RÚN-07). Distinct from
    // ScreenshotProtection's app-wide banner (kept, unchanged), which never sends.
    // This screen registers a SCOPE with AppState (onAppear / onDisappear): the
    // conversations whose text is in its list — this 1:1 plus the group of every echo
    // row. AppState's single observer notifies the union of all registered scopes.
    @State private var screenshotScopeToken: UUID? = nil

    struct ChatMessage: Identifiable {
        let id:        String
        let text:      String
        let isSent:    Bool    // true = outbound (right), false = inbound (left) — layout auto-mirrors under RTL (leading/trailing are reading-relative)
        let delivered: Bool    // true = relay accepted
        // A permanently-failed send (all retries exhausted) must
        // NOT look identical to a still-in-flight one — both were `delivered:false`,
        // rendering the same "·". `failed` splits the two so the bubble can be honest.
        let failed:    Bool    // true = gave up after retries (distinct from pending)
        let timestamp: Int64   // millis since epoch, 0 = no timestamp
        // "X may have taken a screenshot" notice — centered/muted, no bubble,
        // never counted as a real message. PERSISTED for 24 h now (docs/
        // screenshot-notice-persistence-design.md) — loaded on open from
        // AppState.loadScreenshotNotices and appended live from
        // AppState.drainScreenshotNotices.
        var isNotice:  Bool = false
        // Local wall-clock deadline (ScreenshotNotice.expiresAt) past which
        // this row is dropped on the next poll tick without a vault read.
        // Non-notice rows never expire.
        var expiresAt: Int64 = Int64.max
        // NO-PARK (2026-10-06): non-nil = a GROUP_ECHO row — a text of this group
        // that this screen's poll fetched. Shown marked, never a 1:1 message.
        var echoGroupId: String? = nil
        var echoGroupName: String = ""
        // False for an echo of a group we are only INVITED to: nothing to open yet.
        var echoGroupJoined: Bool = true
    }

    // MARK: - Body

    /// Plain mode: the stone's dim/lit state was the only sign that the relay cannot be reached
    /// right now, so say it in the existing words. Nothing when connected.
    /// Android sibling: the plain_mode_relay_line Text in ConversationScreen.kt.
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
        ZStack {
            VStack(spacing: 0) {
                plainRelayLine
                // Forward-secrecy-stalled notice — a SIGNAL,
                // never a send gate (MessageManager.forwardSecrecyStalled's KDoc).
                // Non-modal, at the top of the message list; same muted-row visual
                // family as conversationPendingBanner below, not a new banner style.
                // 1:1 conversations only — this view is never used for groups.
                //
                // P1-1 step B: ratchetRefused takes PRECEDENCE when both would show
                // — it is the strictly worse (send-blocking) escalation of the
                // advisory above, so showing both would be redundant.
                if appState.secureChannelLost[contactId] == true {
                    // A lost one-time-key channel outranks both: sends fail until the
                    // contact is removed and paired again, and the user is told why.
                    secureChannelLostNotice
                } else if appState.ratchetRefused[contactId] == true {
                    ratchetRefusedNotice
                } else if appState.forwardSecrecyStalled[contactId] == true {
                    forwardSecrecyStalledNotice
                }
                // An older pairing is removed after the sunset unless paired again: one small,
                // non-interactive line, beside whichever notice above applies.
                if olderPairing {
                    olderPairingNotice
                }
                messageList
                Divider().background(Color.runDivider)
                if !hasOutbound {
                    Text(L10n.conversationPendingBanner)
                        .font(.runeCaption)
                        .foregroundColor(Color.runTextSecondary)
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: .infinity)
                        .padding(.horizontal, 16)
                        .padding(.vertical, 6)
                        .background(Color.runSurface)
                        .accessibilityIdentifier("conversation_pending_banner")
                }
                inputBar
                // The app's own keys, on the Maximum level, while the message field is edited.
            }

            // Discreet, runestone-flavoured fetch feedback (fades on its own).
            if let whisper = runeWhisper {
                // Lower third — sits BELOW the rune (was pinned to the top, above
                // it). Two spacers above to one below ⇒ ~2/3 down the screen,
                // clear of both the rune and the input bar.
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
        // Runestone as a BACKGROUND (full-bleed, ignoresSafeArea) rather than a
        // ZStack sibling: its fixed screen-sized frame (the zoom-proofing) would
        // otherwise force the ZStack full-screen and defeat keyboard avoidance,
        // leaving the input bar behind the on-screen keyboard on a physical
        // device (the cross:multi send failure). As a background it doesn't drive
        // the content's layout, so the input bar rides above the keyboard.
        .background(runestoneBackground)
        // Note: do NOT put an accessibilityIdentifier on this ZStack — it
        // collapses the subtree and hides message_input / send_button /
        // message bubbles from XCUITest. Detect the screen via send_button.
        .navigationBarTitleDisplayMode(.inline)
        .navigationBarBackButtonHidden(true)
        .runNavigationBarChrome()
        .toolbar { conversationToolbar }
        .onReceive(NotificationCenter.default.publisher(for: .contactsChanged)) { _ in
            refreshMaximumShield()
        }
        .onAppear  {
            refreshMaximumShield()
            refreshOlderPairing()
            LogBuffer.shared.append(level: "D", tag: "Chat", message: "conversation opened torConnected=\(appState.isTorConnected) relayReachable=\(appState.isRelayReachable)")
            refreshHasOutbound()
            // Evaluate forwardSecrecyStalled on open. The
            // other evaluation point is after every completed send (see
            // sendMessage below); there is no polling loop for this flag.
            appState.refreshForwardSecrecyStalled(contactId: contactId)
            // P1-1 step B: evaluate ratchetRefused on open too — also re-read on
            // every poll tick inside startPolling (unlike forwardSecrecyStalled,
            // this signal is cleared by an INBOUND ratchet blob, not only by this
            // device's own send landing).
            appState.refreshRatchetRefused(contactId: contactId)
            appState.refreshSecureChannelLost(contactId: contactId)
            startPolling()
            // First-conversation-ever burn-on-read notice (shared helper below,
            // reused by GroupConversationView — same vault-meta latch).
            if let vault = appState.vault { showBurnNotice = consumeBurnNoticeOnce(vault) }
            // Screenshot-taken notice (RÚN-07): best-effort, fire-and-forget, off-main,
            // sent by AppState's one observer to every conversation in this screen's
            // scope — read from the rows at the moment of the screenshot. Registered
            // only while this conversation is on screen — removed in onDisappear below.
            // The send result is logged (counts only) by AppState.screenshotTaken.
            if let old = screenshotScopeToken { appState.unregisterScreenshotScope(old) }
            screenshotScopeToken = appState.registerScreenshotScope { screenshotOrigins() }
        }
        .burnOnReadNotice(isPresented: $showBurnNotice)
        .sheet(isPresented: $showConversationActions, onDismiss: runPendingConversationAction) {
            conversationActionsSheet
        }
        // Reporter disclosure: same consequences as
        // ContactListView's report dialogs — confirm before AbuseReport.compose
        // opens the mailto draft.
        .runeDialog(isPresented: $showReportConfirm, title: L10n.conversationReportConfirmTitle,
                    message: L10n.conversationReportConfirmMessage,
                    actions: [
                        RuneDialogAction(L10n.conversationReportConfirmButton, a11yId: "conversation_report_confirm_button") {
                            AbuseReport.compose(contactAlias: contactAlias(), contactId: contactId)
                        },
                        .secondary(L10n.commonCancel) { },
                    ])
        .draftCopyWarning($copyRequest)
        // Retry / Delete on a failed sent bubble (Android twin: the popup in ConversationScreen.kt;
        // ids failed_bubble_actions / failed_bubble_retry / failed_bubble_delete).
        .runeDialog(isPresented: Binding(get: { failedActionId != nil },
                                         set: { if !$0 { failedActionId = nil } }),
                    a11yId: "failed_bubble_actions",
                    actions: [
                        // The dialog clears its binding before an action runs, so the id is
                        // captured here (at body time), not read from the state in the action.
                        RuneDialogAction(L10n.commonRetry, a11yId: "failed_bubble_retry") { [id = failedActionId] in
                            if let id { retryFailedSend(id) }
                        },
                        RuneDialogAction(L10n.commonDelete, color: .runeDanger, a11yId: "failed_bubble_delete") { [id = failedActionId] in
                            if let id { deleteFailedBubble(id) }
                        },
                    ])
        .onDisappear {
            if let token = screenshotScopeToken {
                appState.unregisterScreenshotScope(token)
                screenshotScopeToken = nil
            }
            pollTask?.cancel()
            // Do NOT cancel in-flight SEND tasks: a send must survive leaving the
            // conversation. Cancelling the task cancelled the awaited POST mid-flight,
            // so under a slow/contended circuit the message was silently lost (never
            // reached the relay → the peer never received it). They finish on their own;
            // just drop our references (a completed task is retained by the runtime,
            // not this disappearing view).
            sendTasks.removeAll()
            let count = messages.count
            heldSent.cancelAll()
            messages.removeAll()
            LogBuffer.shared.append(level: "D", tag: "Chat", message: "conversation closed, \(count) message(s) erased from memory")
        }
    }

    // MARK: - Toolbar

    /// Back chevron (leaves immediately), title + provenance, report/block menu.
    @ToolbarContentBuilder
    private var conversationToolbar: some ToolbarContent {
        // Custom back button (body hides the system back). Leaving is
        // IMMEDIATE (retrieve-ack): the chevron and the edge-swipe-back both pop
        // at once; a drain not yet shown is abandoned on disappear.
        ToolbarItem(placement: .navigationBarLeading) {
            Button { dismiss() } label: {
                // chevron.backward (not chevron.left): an auto-mirroring semantic
                // SF Symbol that points toward reading-start under RTL (ar/fa)
                // instead of a fixed left-pointing glyph.
                Image(systemName: "chevron.backward")
                    .foregroundColor(Color.runTextPrimary)
                    .transaction { $0.animation = nil }  // never animate this control
            }
            .accessibilityIdentifier("conversation_back")
        }
        ToolbarItem(placement: .principal) {
            VStack(spacing: 2) {
                HStack(spacing: 6) {
                    Text(contactAlias())
                        .font(.runeHeadline)
                        .foregroundColor(Color.runTextPrimary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                        .accessibilityIdentifier("conversation_title")
                    if maximumShield {
                        Image(systemName: "shield.fill")
                            .font(.system(size: 13))
                            .foregroundColor(Color.runTextSecondary)
                            .accessibilityLabel(L10n.contactMaximumShieldDescription)
                            .accessibilityIdentifier("conversation_maximum_shield")
                    }
                }
                if vouchedByContactId() != nil {
                    // Same provenance signal + style
                    // family as ContactListView's "Introduced by X" subtitle —
                    // informational only, referred contacts are usable
                    // immediately (transitive trust).
                    Text(introducerAlias().map { L10n.contactListIntroducedBy($0) } ?? L10n.contactListIntroduced)
                        .font(.runeCaption2)
                        .foregroundColor(Color.runTextSecondary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                        .accessibilityIdentifier("conversation_provenance")
                }
            }
        }
        // Guideline 1.2 — report / block the contact from the conversation.
        ToolbarItem(placement: .navigationBarTrailing) {
            Button {
                showConversationActions = true
            } label: {
                Image(systemName: "ellipsis.circle")
                    .foregroundColor(Color.runTextPrimary)
            }
            .accessibilityIdentifier("conversation_menu")
        }
    }

    // MARK: - Runestone background

    private var runestoneBackground: some View {
        // FIXED screen-sized frame (see ContactListView for the full rationale):
        // the "zoom" was geometry, not an asset-size mismatch — .scaledToFill() +
        // .frame(maxWidth/maxHeight: .infinity) re-resolved its box on every
        // message-list layout pass and re-fit the image. A constant CGSize can't
        // re-measure, so the lit glow below is pure opacity — no zoom.
        let screen = UIScreen.main.bounds.size
        let artLevel = appState.controller.displayProtectionLevel()
        return ZStack {
            Color.runBackground

            // Base dim stone — always present, never fades out.
            Image(uiImage: RunestonePictures.image(runestoneAsset("runestone_dim", level: artLevel), choice: theme.choice))
                .resizable()
                .scaledToFill()
                .frame(width: screen.width, height: screen.height)
                .clipped()

            // Lit stone — the chat is only reachable once Tor is up, so this is
            // normally shown; fade it on litVisible. Opacity-only, fixed frame.
            Image(uiImage: RunestonePictures.image(runestoneAsset("runestone_bright_and_lit", level: artLevel), choice: theme.choice))
                .resizable()
                .scaledToFill()
                .frame(width: screen.width, height: screen.height)
                .clipped()
                .opacity(litVisible ? 1 : 0)
                .animation(.easeInOut(duration: 0.6), value: litVisible)
            // What the picture theme has the app draw: falling snow, a candle flame (nothing otherwise).
            RunestoneEffects()

            // Test-only marker — reflects litVisible (see ContactListView).
            runestoneLitMarker(active: litVisible)

            // STATIC dark overlay — fixed.
            Color.black.opacity(0.45)
        }
        .frame(width: screen.width, height: screen.height)
        .ignoresSafeArea()
        // No container animation here: the only animated layer is the lit stone's
        // explicit 0.6 s opacity fade on litVisible above (fixed frame, so no zoom).
        .onAppear { litVisible = appState.isRelayReachable }
        // See ContactListView for why this is .onReceive and not .onChange.
        .onReceive(appState.$isRelayReachable) { reachable in
            if reachable {
                litVisible = true
            } else {
                // Instant — bypass the easeInOut so the lit asset is never
                // shown while the relay is unreachable.
                var t = Transaction(); t.disablesAnimations = true
                withTransaction(t) { litVisible = false }
            }
        }
    }

    // MARK: - Forward-secrecy-stalled notice

    /// Same muted-row visual family as conversationPendingBanner (full-width
    /// runSurface background, centered small text) rather than a new banner
    /// style: a compact, non-modal advisory that a healthy conversation clears
    /// on its own once the peer's first ratchet reply lands (MessageManager
    /// clears the underlying counter on that first landed ratchet send — no
    /// reset here).
    private var forwardSecrecyStalledNotice: some View {
        VStack(spacing: 2) {
            Text(L10n.conversationFsStalledTitle)
                .font(.runeCaption.weight(.semibold))
                .foregroundColor(Color.runTextPrimary)
                .multilineTextAlignment(.center)
            Text(L10n.conversationFsStalledBody)
                .font(.runeCaption2)
                .foregroundColor(Color.runTextSecondary)
                .multilineTextAlignment(.center)
        }
        .frame(maxWidth: .infinity)
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
        .background(Color.runSurface)
        .accessibilityIdentifier("fs_stalled_notice")
    }

    // MARK: - Ratchet-refused notice

    /// Same muted-row visual family as forwardSecrecyStalledNotice above,
    /// title-less: this state is the send-blocking escalation of the advisory
    /// above, so it takes precedence rather than stacking with it. Clears on its
    /// own once an inbound ratchet blob decrypts (MessageManager clears the
    /// underlying latch) — no reset here.
    private var secureChannelLostNotice: some View {
        Text(L10n.conversationSecureChannelLostBody)
            .font(.runeCaption2)
            .foregroundColor(Color.runTextSecondary)
            .multilineTextAlignment(.center)
            .frame(maxWidth: .infinity)
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
            .background(Color.runSurface)
            .accessibilityIdentifier("secure_channel_lost_notice")
    }

    private var olderPairingNotice: some View {
        Text(olderPairingNoticeText)
            .font(.runeCaption2)
            .foregroundColor(Color.runTextSecondary)
            .multilineTextAlignment(.center)
            .frame(maxWidth: .infinity)
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
            .background(Color.runSurface)
            .accessibilityIdentifier("conversation_older_pairing_notice")
    }

    private var olderPairingNoticeText: String {
        if let days = olderDaysLeft, days > 0 { return L10n.conversationOlderPairingNotice(days) }
        return L10n.conversationOlderPairingNoticeSoon
    }

    /// Reads the contact's pairing kind (the row flag, by the shared rule) and the days left,
    /// off the main thread. The source record's secret is wiped at once.
    private func refreshOlderPairing() {
        guard let vault = appState.vault else { return }
        let id = contactId
        Task.detached(priority: .userInitiated) {
            let record = vault.getContact(contactId: id)
            let older = record.map { ContactPairing.shared.isOlder(record: $0) } ?? false
            record?.sharedSecret.secureWipe()
            var days: Int? = nil
            if older {
                let state = OlderPairingSunset.shared.state(vault: vault, nowMs: Int64(Date().timeIntervalSince1970 * 1000))
                days = state.daysLeft.map { $0.intValue }
            }
            await MainActor.run {
                olderPairing = older
                olderDaysLeft = days
            }
        }
    }

    private var ratchetRefusedNotice: some View {
        Text(L10n.conversationRatchetRefusedBody)
            .font(.runeCaption2)
            .foregroundColor(Color.runTextSecondary)
            .multilineTextAlignment(.center)
            .frame(maxWidth: .infinity)
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
            .background(Color.runSurface)
            .accessibilityIdentifier("ratchet_refused_notice")
    }

    // MARK: - Message list

    private var messageList: some View {
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(spacing: 8) {
                    ForEach(shownMessages) { msg in
                        if let echoGroupId = msg.echoGroupId {
                            GroupEchoBubbleView(
                                groupName: msg.echoGroupName,
                                senderAlias: nil,
                                text: msg.text,
                                timestamp: msg.timestamp,
                                onOpenGroup: msg.echoGroupJoined ? { onOpenGroup(echoGroupId) } : nil,
                                bubbleId: "conversation_group_echo_bubble",
                                labelId: "conversation_group_echo_label",
                                openId: "conversation_group_echo_open"
                            )
                            .id(msg.id)
                            .holdToPeek(timePeek, millis: msg.timestamp)
                        } else {
                            MessageBubble(message: msg)
                                .id(msg.id)
                                .holdToPeek(timePeek, millis: msg.timestamp, perform: {
                                    // Only a FAILED sent bubble offers Retry / Delete.
                                    if msg.isSent && msg.failed { failedActionId = msg.id }
                                })
                        }
                    }
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
            }
            .accessibilityIdentifier("message_list")
            .overlay(BubbleTimePeekOverlay(peek: timePeek))
            .onChange(of: shownMessages.count) { _ in
                guard let last = shownMessages.last else { return }
                withAnimation { proxy.scrollTo(last.id, anchor: .bottom) }
            }
        }
    }

    // MARK: - Input bar

    private var inputBar: some View {
        // iOS keeps the no-learning composer at EVERY tier (2026-09-21, reverting the
        // 2026-09-20 tier split for iOS only): the
        // password content type is the ONLY modifier that keeps this field out
        // of QuickType's learned vocabulary, and unlike Gboard the iOS keyboard
        // keeps its emoji key in that mode, so there is no emoji cost to pay
        // here. On the Maximum level the field has no system keyboard at all: it is
        // typed on the app's own keys (OwnKeysInput.swift).
        return HStack(spacing: 8) {
            ComposerTextField(text: $inputText, copyRequest: $copyRequest,
                              identifier: "message_input") { sendMessage() }

            Button { sendMessage() } label: {
                Image(systemName: "arrow.up.circle.fill")
                    .font(.system(size: 32))
                    .foregroundColor(sendButtonColor)
                    .opacity(sendButtonPulseOpacity)
            }
            .disabled(!canSend)
            .accessibilityIdentifier("send_button")
        }
        .transaction { $0.animation = nil }  // never animate the input bar
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .background(Color.runBackground)
    }

    /// The composer holds something other than whitespace.
    private var hasDraft: Bool { !inputText.trimmingCharacters(in: .whitespaces).isEmpty }

    /// Tor (when required) is up AND the relay answered — a send can go out now.
    private var transportReady: Bool { appState.isTorConnected && appState.isRelayReachable }

    private var canSend: Bool {
        hasDraft && !isSending && transportReady && hasOutbound
    }

    private func refreshHasOutbound() {
        guard let vault = appState.vault else { return }
        hasOutbound = vault.getInboxIdForContact(contactId: contactId, direction: "outbound") != nil
    }

    private var sendButtonColor: Color {
        if !hasDraft {
            return Color(hex: 0x333333)
        }
        return transportReady ? Color.runTextPrimary : Color.runTextPrimary.opacity(0.4)
    }

    private var sendButtonPulseOpacity: Double {
        if !transportReady && hasDraft {
            // Pulse effect during Tor bootstrap or relay unreachable
            return 0.4
        }
        return 1.0
    }

    // MARK: - Logic

    /// Maximum shield: false unless this device is provably at MAXIMUM and the contact reported it.
    private func refreshMaximumShield() {
        let claimed = appState.isMaximumShieldClaimed(contactId: contactId)
        if claimed != maximumShield { maximumShield = claimed }
    }

    /// RÚN-07: the conversations whose text is in this screen's list right now — this
    /// 1:1, plus the group of every GROUP_ECHO row (its sender is always this contact:
    /// a 1:1 screen drains only this contact's inboxes). "In the list", not "scrolled
    /// into view": the row-level on-screen state is not reliable, and this errs toward
    /// telling a conversation, never toward missing one. Deduplicated by the shared layer.
    private func screenshotOrigins() -> [ScreenshotOrigin] {
        var origins = [ScreenshotOrigin(conversationId: contactId, isGroup: false, senderContactId: contactId)]
        for msg in messages {
            if let gid = msg.echoGroupId {
                origins.append(ScreenshotOrigin(conversationId: gid, isGroup: true, senderContactId: contactId))
            }
        }
        return origins
    }

    private func contactAlias() -> String {
        guard let vault = appState.vault else { return L10n.conversationContactFallback }
        // getContact() carries a raw sharedSecret;
        // project the alias then wipe before it goes out of scope.
        let record = vault.getContact(contactId: contactId)
        let alias = record?.alias ?? L10n.conversationContactFallback
        record?.sharedSecret.secureWipe()
        return alias
    }

    /// Non-nil only for a contact added via a
    /// referral — mirrors ContactListView's `contact.vouchedByContactId`.
    private func vouchedByContactId() -> String? {
        guard let vault = appState.vault else { return nil }
        // Same project-then-wipe shape as contactAlias() above.
        let record = vault.getContact(contactId: contactId)
        let vouchedBy = record?.vouchedByContactId
        record?.sharedSecret.secureWipe()
        return vouchedBy
    }

    /// The introducer's CURRENT alias, resolved fresh (not cached from the
    /// referral itself) so a renamed introducer's alias stays current —
    /// mirrors ContactListView's `loadContacts()` introducerAlias lookup.
    private func introducerAlias() -> String? {
        guard let vault = appState.vault, let vid = vouchedByContactId() else { return nil }
        // Same project-then-wipe shape as contactAlias() above.
        let record = vault.getContact(contactId: vid)
        let alias = record?.alias
        record?.sharedSecret.secureWipe()
        return alias
    }

    /// Guideline 1.2: block this contact and leave the conversation. The
    /// in-memory thread is erased immediately, BlockStore filters them out of
    /// the list, and we pop back so they vanish from the feed instantly.
    private func blockFromConversation() {
        BlockStore.block(contactId)
        pollTask?.cancel()
        for t in sendTasks { t.cancel() }
        sendTasks.removeAll()
        heldSent.cancelAll()
        messages.removeAll()
        NotificationCenter.default.post(name: .contactsChanged, object: nil)
        dismiss()
    }

    // MARK: - Report / block action sheet (iOS-26 a11y-safe replacement for a Menu)

    private enum ConversationAction { case report, block }

    /// Stamp the chosen action and dismiss the sheet; [runPendingConversationAction]
    /// runs it once the sheet is fully gone — critical for `.block`, whose
    /// `dismiss()` pops the whole conversation and would otherwise race a still-
    /// presented sheet.
    private func pickConversationAction(_ action: ConversationAction) {
        pendingConversationAction = action
        showConversationActions = false
    }

    private func runPendingConversationAction() {
        guard let action = pendingConversationAction else { return }
        pendingConversationAction = nil
        switch action {
        // Don't hand off to AbuseReport.compose here —
        // confirm first (showReportConfirm dialog below in the body). The
        // mailto draft it opens lives outside Rún's sandbox, unencrypted, and
        // survives a Rún wipe.
        case .report: showReportConfirm = true
        case .block:  blockFromConversation()
        }
    }

    /// Report / block presented as a SHEET rather than a SwiftUI `Menu`: Menu
    /// items intermittently fail to surface in the a11y tree on physical iPhones
    /// @ iOS 26 (the same hazard that forced the settings cogwheel Menu → sheet,
    /// and that stalled the cross:multi block step). Same a11y ids as before
    /// (`conversation_report` / `conversation_block`) so nothing downstream changes.
    private var conversationActionsSheet: some View {
        NavigationStack {
            ZStack {
                Color.runBackground.ignoresSafeArea()
                List {
                    Button { pickConversationAction(.report) } label: {
                        Label(L10n.conversationReportAction, systemImage: "exclamationmark.bubble")
                            .foregroundColor(Color.runTextPrimary)
                    }
                    .listRowBackground(Color.runSurface)
                    .accessibilityIdentifier("conversation_report")

                    Button(role: .destructive) { pickConversationAction(.block) } label: {
                        Label(L10n.conversationBlockAction, systemImage: "hand.raised")
                            .foregroundColor(.red)
                    }
                    .listRowBackground(Color.runSurface)
                    .accessibilityIdentifier("conversation_block")
                }
                .scrollContentBackground(.hidden)
                .listStyle(.insetGrouped)
            }
            .navigationTitle(contactAlias())
            .navigationBarTitleDisplayMode(.inline)
            .runNavigationBarChrome()
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button(L10n.commonDone) { showConversationActions = false }
                        .foregroundColor(Color.runAccent)
                        .accessibilityIdentifier("conversation_actions_done")
                }
            }
        }
        .presentationDetents([.medium])
    }

    private func sendMessage() {
        let text = inputText.trimmingCharacters(in: .whitespaces)
        guard !text.isEmpty, appState.isTorConnected else { return }
        inputText = ""
        isSending = true

        // Sent messages are never persisted to the DB — they live in this
        // in-memory list only and disappear when the user leaves the view.
        let msgId = UUID().uuidString
        messages.append(ChatMessage(id: msgId, text: text, isSent: true, delivered: false, failed: false, timestamp: Int64(Date().timeIntervalSince1970 * 1000)))
        heldSent.hold(msgId)   // drawn after the hold (1 s); the send below starts now
        LogBuffer.shared.append(level: "D", tag: "Chat", message: "displayed sent message (pending relay)")
        startSend(msgId: msgId, text: text)
    }

    /// Manual Retry on a FAILED sent bubble: the same bubble goes back to pending and its own
    /// text is sent again through the same path a fresh send uses. No second bubble, no `hold`.
    /// Android twin: the Retry action of the undelivered-bubble popup in ConversationScreen.kt.
    private func retryFailedSend(_ id: String) {
        guard appState.isTorConnected,
              let idx = messages.firstIndex(where: { $0.id == id }),
              messages[idx].isSent, messages[idx].failed else { return }
        let text = messages[idx].text
        messages[idx] = ChatMessage(id: id, text: text, isSent: true, delivered: false, failed: false,
                                    timestamp: messages[idx].timestamp)
        isSending = true
        startSend(msgId: id, text: text)
    }

    /// Delete on a failed sent bubble. A failed bubble has no send loop running (the loop's
    /// epilogue sets `failed` only after it returned), so there is nothing to cancel.
    private func deleteFailedBubble(_ id: String) {
        guard let idx = messages.firstIndex(where: { $0.id == id }), messages[idx].failed else { return }
        messages.remove(at: idx)
    }

    private func startSend(msgId: String, text: String) {
        // The session this send belongs to, captured at tap time. The send Task is
        // NOT cancelled on disappear (see .onDisappear: a send must survive leaving
        // the conversation), so it can outlive a lock or a wipe. What stops it there
        // is this epoch plus isUnlocked, checked before every attempt and before the
        // epilogue's contactId-keyed writes: a send that straddles a lock is never
        // re-planted after the lock's scrub (Android: sessionStillCurrent).
        let sendEpoch = SendSession.companion.shared.sessionEpoch
        let task = Task { @MainActor in
            // The shared 1:1 delivery loop (AppState.runDirectSendLoop): the P1-1
            // ratchet-refusal gate first (zero HTTP), then up to 3 jittered attempts.
            // A failed send is a failed bubble; nothing keeps the text for a later
            // automatic attempt.
            let result = await appState.runDirectSendLoop(contactId: contactId, text: text,
                                                          sessionEpoch: sendEpoch, logTag: "Chat", what: "send")
            if result == .cancelled { return }
            if result == .sessionEnded { isSending = false; return }
            let success = result == .delivered
            if Task.isCancelled { return }
            // The session ended while the loop ran (lock / wipe): write nothing back —
            // no flag refresh under this contactId, no bubble update.
            guard appState.isSendSessionCurrent(sendEpoch) else { isSending = false; return }
            if success {
                LogBuffer.shared.append(level: "D", tag: "Chat", message: "sent message delivered")
            } else {
                LogBuffer.shared.append(level: "E", tag: "Chat",
                    message: "message failed after \(AppState.directSendMaxAttempts) attempts")
            }
            // Re-check the forward-secrecy-stalled signal once the whole
            // retry sequence has concluded — success or exhausted — never per
            // attempt. Already on the MainActor here (this Task's context).
            appState.refreshForwardSecrecyStalled(contactId: contactId)
            // P1-1 step B: re-check the refusal signal too — cleared by an inbound
            // ratchet blob, independent of anything this send did.
            appState.refreshRatchetRefused(contactId: contactId)
            appState.refreshSecureChannelLost(contactId: contactId)
            // Update delivery status in memory.
            if let idx = messages.firstIndex(where: { $0.id == msgId }) {
                let landed = success || messages[idx].delivered
                messages[idx] = ChatMessage(
                    id: msgId,
                    text: text,
                    isSent: true,
                    delivered: landed,
                    failed: !landed,   // L6: retries exhausted → mark failed, not pending
                    timestamp: messages[idx].timestamp
                )
            }
            isSending = false
        }
        sendTasks.append(task)
    }

    private func startPolling() {
        pollTask?.cancel()   // Cancel any prior loop before reassigning
        pollTask = Task { @MainActor in
            var verdictShown = false
            // RÚN-05: the session this loop belongs to. Every `await` below is followed
            // by isConversationPollCurrent(session) before `messages` is touched, so a
            // poll that resumes after this screen closed (onDisappear cancels the task
            // and erases the list) or after a lock appends nothing to it.
            let session = appState.conversationPollToken
            // Announce the fetch the instant the conversation opens (drifts in) —
            // but only when the relay is actually reachable; with no relay there
            // are no runes to consult.
            let openedAt = Date()
            if appState.isRelayReachable {
                withAnimation(.easeIn(duration: 1.3)) { runeWhisper = ConversationRunes.shared.CONSULTING }
            }
            // Load-on-open: every UNEXPIRED persisted notice for this
            // conversation, oldest first — the persistence fix for the
            // production bug where a notice drained by the background sweep
            // while this screen was closed used to be lost forever (docs/
            // screenshot-notice-persistence-design.md §0). Runs ONCE, before
            // the loop below; the loop only ever APPENDS newly arrived
            // notices from here on. Dedupe id keys on receivedAt (the
            // store's stable ordering key), matching the per-tick drain.
            let persistedNotices = await appState.loadScreenshotNotices(conversationId: contactId)
            guard appState.isConversationPollCurrent(session) else { return }
            for n in persistedNotices {
                let stableId = "ss-\(n.senderContactId)-\(n.receivedAt)"
                if messages.contains(where: { $0.id == stableId }) { continue }
                messages.append(ChatMessage(
                    id: stableId,
                    text: L10n.commonScreenshotNotice(n.senderAlias) + " · " + formatNoticeTime(n.timestamp),
                    isSent: false,
                    delivered: true,
                    failed: false,
                    timestamp: n.timestamp,
                    isNotice: true,
                    expiresAt: n.expiresAt
                ))
            }
            while !Task.isCancelled {
                // NO per-iteration checkRelayReachability() here (Android parity):
                // AppState.startRelayCheck's 8–12 s health loop owns reachability —
                // and everything that rides along with it (the update nudge, the
                // review prompt, the miss-streak/NEWNYM ladder, relayConnectPhase,
                // relayHandshakeComplete). This screen only READS
                // `appState.isRelayReachable` (whisper, runestone, send gate) and
                // that loop keeps it current. Probing from here put a full onion
                // round-trip — up to the probe's own multi-attempt budget — in
                // front of every ~1 s poll, and so in front of every back tap.
                // RETRIEVE-ACK: poll UNCOMMITTED (decrypt only), append to the list, THEN
                // commit (persist ratchet / anti-replay state + fire-and-forget ack).
                // Leaving is immediate: this task is cancelled on disappear, and a drain
                // that was not yet shown is abandoned (dropping it is also safe — the
                // relay re-delivers after its lease). awaitDrain returns nil only when
                // this task is cancelled; a drain that lands after that is abandoned by
                // the closure itself. Parked items come first in `messages` and leave
                // the buffer only on commit.
                let drained = await awaitDrain { () -> PendingDrain<DirectItem>? in
                    let d = await appState.pollDirectPending(contactId: contactId)
                    if Task.isCancelled, let d { appState.abandonDrain(d); return nil }
                    return d
                }
                guard let drainOpt = drained, appState.isConversationPollCurrent(session) else {
                    if let d = drained ?? nil { appState.abandonDrain(d) }
                    break
                }
                let drain = drainOpt
                let items = (drain?.messages ?? []) as [DirectItem]
                appState.noteShownDirectEchoes(items)
                let receivedCount = items.count
                if receivedCount > 0 {
                    LogBuffer.shared.append(level: "D", tag: "Chat", message: "displaying \(receivedCount) received message(s)")
                }
                // Stable id from the sender's monotonic counter: a real
                // dedupe key, and skips a blob the relay re-serves. T1: dedupeId is
                // channel-namespaced (rx-/dr-). A GROUP_ECHO row is namespaced by its
                // group so it can never collide with a 1:1 id.
                let rows: [ChatMessage] =
                    items.map { item in
                        ChatMessage(
                            id: item.isGroupEcho ? "ge-\(item.groupId)-\(item.dedupeId)" : item.dedupeId,
                            text: item.text, isSent: false, delivered: true, failed: false,
                            timestamp: item.timestamp,
                            echoGroupId: item.isGroupEcho ? item.groupId : nil,
                            echoGroupName: item.groupName,
                            echoGroupJoined: item.groupJoined
                        )
                    }
                for msg in rows {
                    if messages.contains(where: { $0.id == msg.id }) { continue }
                    messages.append(msg)
                }
                // "Screenshot taken" notices: collected automatically inside the
                // poll above (pollDirect/pollAllControls), drained here — same
                // background context, never main (it resolves the alias from
                // the vault). The RAM buffer drain is destructive (rendered
                // once here), but the notice was ALSO already persisted, so
                // it still shows on the next open via the load-on-open block
                // above. Dedupe id keys on receivedAt (the store's stable
                // ordering key) so it matches the load-on-open id.
                let noticesRS = await appState.drainScreenshotNotices(conversationId: contactId)
                // RÚN-05: the screen may have closed (or the app locked) during that
                // await — append nothing then. The text rows above were appended BEFORE
                // it, so the drain is still committed below exactly as before (a lock
                // has already closed the ack fence, so that commit writes nothing).
                if appState.isConversationPollCurrent(session) {
                    for n in noticesRS {
                        let stableId = "ss-\(n.senderContactId)-\(n.receivedAt)"
                        if messages.contains(where: { $0.id == stableId }) { continue }
                        messages.append(ChatMessage(
                            id: stableId,
                            text: L10n.commonScreenshotNotice(n.senderAlias) + " · " + formatNoticeTime(n.timestamp),
                            isSent: false,
                            delivered: true,
                            failed: false,
                            timestamp: n.timestamp,
                            isNotice: true,
                            expiresAt: n.expiresAt
                        ))
                    }
                }
                // Everything is on screen (the @State list holds the items): COMMIT, off
                // main, and finish it before the next poll of this conversation starts.
                // NEVER commit from a scenePhase/teardown path — an uncommitted drain
                // is what protects the message across a lock.
                if let drain, !drain.isEmpty { await appState.commitDrain(drain) }
                guard appState.isConversationPollCurrent(session) else { break }
                // P1-1 step B: re-read ratchetRefused on every poll tick, not just
                // on open/after-send — an inbound ratchet blob (possibly one that
                // carries no visible text, e.g. a control-channel announce) is what
                // clears the refusal, and this is where those land.
                appState.refreshRatchetRefused(contactId: contactId)
                appState.refreshSecureChannelLost(contactId: contactId)
                // The poll may have applied an in-band inbox announce —
                // unlock the send button without re-entering the screen.
                if !hasOutbound { refreshHasOutbound() }
                if !verdictShown && appState.isRelayReachable {
                    verdictShown = true
                    let foundAny = !messages.isEmpty
                    // Keep "Consulting…" up long enough to read (and to let its slow
                    // fade-in finish) before crossfading to the verdict; then it
                    // lingers and fades out — all unhurried, for a mystic feel.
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
                        // state set meanwhile must survive (shared rule; matches group).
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
                messages.removeAll { $0.isNotice && $0.expiresAt <= nowMs }
                // Poll on a JITTERED ~0.5–1.2 s interval while open (no fixed-period
                // beacon); the first fetch above is immediate. Leaving cancels this
                // task, so back is never delayed by the cadence.
                try? await Task.sleep(nanoseconds: UInt64.random(in: 500...1200) * 1_000_000)
                guard appState.isConversationPollCurrent(session) else { break }
            }
        }
    }

}

// MARK: - Message bubble

private struct MessageBubble: View {
    let message: ConversationView.ChatMessage

    var body: some View {
        if message.isNotice {
            // Centered, muted ephemeral notice — no bubble, no delivery marks.
            // Mirrors the group screen's system-notice style (GroupBubble).
            Text(message.text)
                .font(.runeCaption)
                .foregroundColor(Color.runTextSecondary)
                .frame(maxWidth: .infinity, alignment: .center)
                .padding(.vertical, 4)
                .accessibilityIdentifier("screenshot_notice")
        } else {
            bubble
        }
    }

    private var bubble: some View {
        HStack {
            if message.isSent { Spacer(minLength: 60) }

            if message.isSent {
                // Delivery is the bubble's own opacity/colour (SentBubbleFade, shared with
                // Android): grey + translucent until the relay accepts, then opaque + real
                // colour. No ✓ / · glyphs. A failed send is NOT delivered: it stays grey and
                // translucent and keeps its red ✗ (full opacity, outside the fade).
                SentBubbleFading(sentAtMs: message.timestamp, delivered: message.delivered) { alpha, mix in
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
            Text(message.text)
                .font(.runeBody)
                .foregroundColor(.white)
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
                .accessibilityIdentifier(message.isSent ? "message_bubble_sent" : "message_bubble_received")

            HStack(spacing: 4) {
                if message.timestamp > 0 {
                    // The delivery state for UI tests (the fade is colour only): pending until
                    // the relay accepts the message. Clear ink in a 1 pt frame: in the a11y tree,
                    // not drawn (a .hidden()/opacity-0 view would be dropped from the XCUITest tree).
                    if message.isSent {
                        Text("·")
                            .font(.system(size: 9))
                            .foregroundColor(.clear)
                            .frame(width: 1, height: 1)
                            .clipped()
                            .accessibilityIdentifier(message.delivered ? "message_sent_delivered" : "message_sent_pending")
                    }
                }
                if message.isSent && message.failed {
                    Text("✗")
                        .font(.runeCaption2)
                        .foregroundColor(.red)
                        .accessibilityIdentifier("message_failed")
                }
            }
            .padding(.horizontal, 4)
        }
    }

    // Locale- and device-24h-setting-aware (timeStyle .short), not a hardcoded
    // "HH:mm" — respects the user's system time format preference (matches
    // Android's android.text.format.DateFormat.getTimeFormat).
    private static func formatTime(_ millis: Int64) -> String {
        let date = Date(timeIntervalSince1970: Double(millis) / 1000.0)
        let fmt = DateFormatter()
        fmt.timeStyle = .short
        fmt.dateStyle = .none
        return fmt.string(from: date)
    }
}

// MARK: - NO-PARK marked bubbles (2026-10-06)
//
// Every message a conversation poll fetches is shown in THAT screen — the relay
// burned it at fetch, and parking it in RAM for "its" conversation lost it on every
// lock/relaunch. A group text fetched by a 1:1 poll (or another group's poll) is a
// GROUP_ECHO; a 1:1 text fetched by a group poll is a PRIVATE item (GroupViews.swift).
// Module-level (not a new file) so it needs no Xcode project-membership edit. The
// Android siblings live in MarkedBubbles.kt — keep the colour families in step.

extension Color {
    static let runPrivateBubble     = Color(hex: 0x2A2238)
    static let runPrivateBubbleSent = Color(hex: 0x3A2E50)
    static let runPrivateAccent     = Color(hex: 0xC4B2EA)
    static let runEchoBubble        = Color(hex: 0x1B2C30)
    static let runEchoAccent        = Color(hex: 0x8FC9D3)
}

/// A GROUP_ECHO bubble: received side, distinct colour, group glyph, "Group message
/// in <group>", and an "Open group" action. [senderAlias] is shown in a GROUP screen
/// (several senders); a 1:1 screen passes nil (the sender is that chat's contact).
/// Not replyable. `onOpenGroup` is nil for a group we are only INVITED to
/// (`groupJoined` false): there is no conversation to open until the invitation is
/// answered, so the action is left out.
struct GroupEchoBubbleView: View {
    let groupName: String
    let senderAlias: String?
    let text: String
    let timestamp: Int64
    let onOpenGroup: (() -> Void)?
    let bubbleId: String
    let labelId: String
    let openId: String

    var body: some View {
        HStack {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 5) {
                    Image(systemName: "person.2.fill")
                        .font(.system(size: 10))
                        .foregroundColor(Color.runEchoAccent)
                    Text(L10n.conversationGroupEchoLabel(groupName))
                        .font(.runeCaption2)
                        .foregroundColor(Color.runEchoAccent)
                        .accessibilityIdentifier(labelId)
                }
                if let senderAlias {
                    Text(senderAlias)
                        .font(.runeCaption2)
                        .foregroundColor(Color.runTextSecondary)
                }
                Text(text)
                    .font(.runeBody)
                    .foregroundColor(.white)
                HStack(spacing: 8) {
                    if let onOpenGroup {
                        Button(action: onOpenGroup) {
                            Text(L10n.conversationGroupEchoOpen)
                                .font(.runeCaption)
                                .foregroundColor(Color.runEchoAccent)
                        }
                        .buttonStyle(.plain)
                        .accessibilityIdentifier(openId)
                    }
                    // No time drawn (2026-12-01): hold the bubble to see it (holdToPeek at the call site).
                }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
            .background(Color.runEchoBubble)
            .clipShape(RoundedRectangle(cornerRadius: 18))
            .accessibilityElement(children: .contain)
            .accessibilityIdentifier(bubbleId)
            Spacer(minLength: 60)
        }
    }
}

/// Hold-to-peek message time (2026-12-01): no bubble draws its time; while a finger is HELD on a
/// bubble (long press recognised) a small centered modal shows that message's time, gone the
/// instant the finger lifts or the gesture is cancelled. RAM-only UI state. The Android sibling is
/// `BubbleTimePeek` / `holdToPeek` in SentBubbleLook.kt.
@MainActor
final class BubbleTimePeek: ObservableObject {
    @Published private(set) var timeText: String? = nil

    func show(_ millis: Int64) {
        guard millis > 0 else { return }
        UIImpactFeedbackGenerator(style: .medium).impactOccurred()
        timeText = markedBubbleTime(millis)
    }

    func hide() { timeText = nil }
}

extension View {
    /// Hold a bubble to see its time (owner 2026-12-01): the time shows once the long press is
    /// recognised and stays while the finger is down; it goes the moment the finger lifts or the
    /// gesture is cancelled. [perform] (the bubble's existing long-press action) runs only AFTER a
    /// recognised hold ends with the finger lifted, never together with the time.
    func holdToPeek(_ peek: BubbleTimePeek, millis: Int64, perform: @escaping () -> Void = {}) -> some View {
        modifier(HoldToPeekModifier(peek: peek, millis: millis, perform: perform))
    }
}

/// `onLongPressGesture(onPressingChanged:)` reports "not pressing" as soon as the minimum duration
/// is reached, not when the finger lifts, so it cannot hold the time up. A long press SEQUENCED
/// before a zero-distance drag stays alive until the finger lifts; its @GestureState resets on both
/// the end and a cancel (e.g. the list starts scrolling), so the time can never get stuck on screen.
private struct HoldToPeekModifier: ViewModifier {
    let peek: BubbleTimePeek
    let millis: Int64
    let perform: () -> Void
    @GestureState private var holding = false

    func body(content: Content) -> some View {
        content
            .simultaneousGesture(
                LongPressGesture(minimumDuration: 0.5)
                    .sequenced(before: DragGesture(minimumDistance: 0))
                    .updating($holding) { value, state, _ in
                        if case .second(true, _) = value { state = true }
                    }
                    .onEnded { value in
                        guard case .second(true, _) = value else { return }
                        // After the reset of `holding` (which hides the time).
                        DispatchQueue.main.async { perform() }
                    }
            )
            .onChange(of: holding) { now in
                if now { peek.show(millis) } else { peek.hide() }
            }
    }
}

/// Dimmed backdrop + dialog-style card with the time, drawn in-view (no sheet/alert, which would
/// outlive the finger). Not hit-testable, so it never steals the held gesture.
struct BubbleTimePeekOverlay: View {
    @ObservedObject var peek: BubbleTimePeek

    var body: some View {
        if let text = peek.timeText {
            ZStack {
                Color.black.opacity(0.5).ignoresSafeArea()
                RuneCard {
                    Text(text)
                        .font(.rune(22, relativeTo: .title2))
                        .foregroundColor(.runeParchment)
                        .padding(.horizontal, 32)
                        .padding(.vertical, 20)
                        .accessibilityIdentifier("message_time_peek")
                }
                .fixedSize()
            }
            .allowsHitTesting(false)
        }
    }
}

/// Locale/24h-aware short time for the marked bubbles (same format as MessageBubble).
func markedBubbleTime(_ millis: Int64) -> String {
    let fmt = DateFormatter()
    fmt.timeStyle = .short
    fmt.dateStyle = .none
    return fmt.string(from: Date(timeIntervalSince1970: Double(millis) / 1000.0))
}

// Screenshot-notice display time: locale time for a capture today, "Yesterday
// <time>" when the calendar day differs — the notice's 24h TTL means "differs"
// can only ever mean yesterday, never further back. File-scope (not nested in
// MessageBubble) so ConversationView.startPolling() can precompute the full
// notice string once, on append — mirrors ConversationScreen.kt.
fileprivate func formatNoticeTime(_ millis: Int64) -> String {
    let date = Date(timeIntervalSince1970: Double(millis) / 1000.0)
    let fmt = DateFormatter()
    fmt.timeStyle = .short
    fmt.dateStyle = .none
    let sameDay = Calendar.current.isDate(date, inSameDayAs: Date())
    let time = fmt.string(from: date)
    return sameDay ? time : L10n.commonTimeYesterday(time)
}

// MARK: - Burn-on-read onboarding (shared by 1:1 + group conversations)
//
// Lives here (not a standalone file) so it needs no Xcode project-membership
// edit — Swift makes these module-level declarations visible to
// GroupConversationView too. Shown on the FIRST conversation ever opened per
// vault (whichever type opens first), keyed on a durable vault-meta latch so it
// fires once total. Android mirrors this copy in a Compose AlertDialog
// (BurnOnReadNotice.kt).

private let burnNoticeMetaKey = "onboard_burn_notice_v1"

/// Returns true exactly once per vault: the first call finds the meta absent,
/// writes it, and returns true; later calls (this vault) return false. Durable
/// across relaunch/lock, cleared with the vault on wipe. putMeta is @Throws;
/// try? so a failed write just re-offers the notice next open (fail-safe)
/// rather than crossing the bridge. Mirrors the add-contacts prompt latch.
func consumeBurnNoticeOnce(_ vault: VaultDatabase) -> Bool {
    guard vault.getMeta(key: burnNoticeMetaKey) == nil else { return false }
    try? vault.putMeta(key: burnNoticeMetaKey, value: "1")
    return true
}

extension View {
    /// The first-open onboarding: the burn-on-read CONCEPT. Simple,
    /// pedagogical, no jargon — messages show once and are never stored.
    func burnOnReadNotice(isPresented: Binding<Bool>) -> some View {
        overlay {
            if isPresented.wrappedValue {
                RuneDialogOverlay(
                    title: L10n.burnNoticeTitle,
                    message: L10n.burnNoticeMessage,
                    a11yId: "burn_notice",
                    // Scrim tap = "Got it", matching Android's onDismissRequest.
                    onScrimTap: { isPresented.wrappedValue = false },
                    actions: [
                        RuneDialogAction(L10n.commonGotIt, a11yId: "burn_notice_ok") {
                            isPresented.wrappedValue = false
                        },
                    ]
                )
            }
        }
    }
}
