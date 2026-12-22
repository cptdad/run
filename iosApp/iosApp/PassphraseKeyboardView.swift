import SwiftUI
import UIKit
import shared

// The app's OWN keyboard for the passphrase (owner decision 2026-12-19).
//
// Text typed on the phone's keyboard can stay with the system's keyboard after Rún's own
// process has ended (measured on Android: passphrase words readable in the keyboard's process
// after the lock). So the passphrase is typed on keys the app draws itself: the field is not a
// text field, no text-input session is started for it and no character leaves the process.
// The keys and the reasoning: PassphraseKeyboard (shared). Android twin: PassphraseKeys.kt.

/// Whether this install's passphrase is known to be typeable on the app's keyboard.
///
/// A vault whose passphrase was chosen with the phone's keyboard may hold a character the app's
/// keyboard has no key for. Until one accepted passphrase has shown otherwise, the screens that
/// ask for the CURRENT passphrase offer a way to the phone's keyboard, so nobody is locked out.
/// Once proven, that way is gone and the app's keyboard is the only one.
///
/// It does not stay offered for ever (owner decision 2026-12-22): on the strict level a session
/// opened with a passphrase that does NOT fit the keys is held to a forced change of passphrase
/// right after the unlock (shared `PassphraseChangeGate`; ContentView,
/// `needsForcedPassphraseChange`). The new passphrase is typed on the app's keys, which proves
/// them. That decision takes its fact from the passphrase in hand at the unlock, kept in RAM
/// (`AppState.passphraseLacksKeys`), never from this flag: a write that did not land reads
/// "not proven" for a passphrase that fits. A failed write costs a link that is still shown,
/// never a forced change.
///
/// One Boolean in plain storage (the lock screen reads it before anything is unlocked). It says
/// only "a typed passphrase fitted the app's keys", nothing about the passphrase. A wipe removes
/// it (the key is on `IosUserDefaultsKeys.all`). Never logged.
/// Android sibling: OwnKeyboardStore in PassphraseKeys.kt.
enum OwnKeyboardStore {
    private static var key: String { IosUserDefaultsKeys.shared.OWN_KEYBOARD_PROVEN }

    /// True once an accepted passphrase fitted the app's keys.
    static func proven() -> Bool { UserDefaults.standard.bool(forKey: key) }

    /// Call when `passphrase` has just been ACCEPTED as this vault's passphrase (an unlock, a
    /// finished set-up, a finished change). Keeps the truth about it, in both directions.
    static func noteAccepted(_ passphrase: String) {
        if PassphraseKeyboard.shared.canType(passphrase: passphrase) {
            if !proven() { UserDefaults.standard.set(true, forKey: key) }
        } else {
            UserDefaults.standard.removeObject(forKey: key)
        }
    }

    /// A wipe: nothing is proven about the next vault's passphrase.
    static func forget() { UserDefaults.standard.removeObject(forKey: key) }
}

/// The passphrase field of the app's own keyboard: a row of dots, one per typed character.
/// NOT a text field: nothing here starts a text-input session, shows the phone's keyboard, can
/// be pasted into or be filled in by a password manager. The characters come from
/// `PassphraseKeys` only. Assistive technology gets the dots, never the characters.
struct OwnKeyboardPassphraseField: View {
    let placeholder: String
    @Binding var text: String
    let identifier: String
    var disabled = false

    private var dots: String { String(repeating: "\u{2022}", count: PassphraseKeysText.entries(text)) }

    var body: some View {
        HStack(spacing: 0) {
            if text.isEmpty {
                Text(placeholder).foregroundColor(Color.runTextSecondary)
            } else {
                // A long passphrase keeps its END in view: the newest dot is the one that matters.
                Text(dots).foregroundColor(Color.runTextPrimary).truncationMode(.head)
            }
            Spacer(minLength: 0)
        }
        .lineLimit(1)
        .frame(minHeight: 22)
        #if DEBUG
        // Test seam, debug builds only: the device suites type the passphrase with XCUITest,
        // which needs something holding keyboard focus. Release builds have no such thing.
        .overlay(DebugTypingCatcher(text: $text, identifier: identifier, placeholder: placeholder, disabled: disabled))
        #else
        .accessibilityElement(children: .ignore)
        .accessibilityIdentifier(identifier)
        .accessibilityLabel(placeholder)
        .accessibilityValue(dots)
        #endif
    }
}

#if DEBUG
/// Debug builds only: an invisible view over the dots that takes keyboard FOCUS when tapped
/// and accepts typed characters (XCUITest's typing, a simulator's hardware keyboard). It shows
/// no keyboard of its own (an empty input view). Carries the field's test id and the dots as
/// its value, so the suites' clear-by-backspace sees the field empty out.
private struct DebugTypingCatcher: UIViewRepresentable {
    @Binding var text: String
    let identifier: String
    let placeholder: String
    let disabled: Bool

    func makeUIView(context: Context) -> CatcherView {
        let v = CatcherView()
        v.backgroundColor = .clear
        v.isAccessibilityElement = true
        v.accessibilityIdentifier = identifier
        v.accessibilityTraits = .none
        return v
    }

    func updateUIView(_ v: CatcherView, context: Context) {
        v.current = { text }
        v.change = { new in
            text = PassphraseKeysText.capped(new)
        }
        v.isUserInteractionEnabled = !disabled
        v.accessibilityLabel = placeholder
        v.accessibilityValue = String(repeating: "\u{2022}", count: PassphraseKeysText.entries(text))
    }

    final class CatcherView: UIView, UIKeyInput {
        var current: () -> String = { "" }
        var change: (String) -> Void = { _ in }
        private let noKeyboard = UIView(frame: .zero)

        override var canBecomeFirstResponder: Bool { true }
        override var inputView: UIView? { noKeyboard }
        override func touchesEnded(_ touches: Set<UITouch>, with event: UIEvent?) {
            super.touchesEnded(touches, with: event)
            becomeFirstResponder()
        }

        var hasText: Bool { !current().isEmpty }
        func insertText(_ text: String) {
            // Return / tab are not part of a passphrase.
            let typed = text.filter { !$0.isNewline && $0 != "\t" }
            if !typed.isEmpty { change(current() + typed) }
        }
        func deleteBackward() {
            let s = current()
            // The delete key's own rule: a mark typed after a letter goes alone.
            if !s.isEmpty { change(PassphraseKeysText.deletingLastEntry(s)) }
        }
    }
}
#endif

/// A button that shows no pressed state: someone looking at the screen learns as little from
/// the keys as from the dots (the PIN keypad's rule). A touch is answered by a tick.
private struct QuietKeyStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View { configuration.label }
}

/// The keys. Stateless about the passphrase: a binding in, so every screen keeps its own text
/// exactly as it did with the phone's keyboard.
///
/// Laid out left to right in every language, like a physical keyboard, and as wide as the
/// screen whatever padding the view around it has, so the keys stay finger-sized.
/// How a passphrase is counted and cut on this platform: in UTF-16 units, the unit the shared
/// length limit and Android use. Swift's own `count` joins a letter and a mark typed after
/// it into one character, which showed one dot for two keys, deleted both at once and let
/// the text pass the shared limit.
enum PassphraseKeysText {
    /// Dots to show: one per UTF-16 unit, as on Android.
    static func entries(_ text: String) -> Int { text.utf16.count }

    /// The delete key, by the shared rule (`OwnKeysEditing.deleteBackward`): the one entry
    /// before the end, never half a character.
    static func deletingLastEntry(_ text: String) -> String {
        let end = Int32(text.utf16.count)
        return OwnKeysEditing.shared.deleteBackward(text: text, selStart: end, selEnd: end).text
    }

    /// [text] cut to the shared limit, never through the middle of a character.
    static func capped(_ text: String) -> String {
        let cap = Int(CredentialPolicy.shared.MAX_PASSPHRASE_LENGTH)
        let units = Array(text.utf16)
        guard units.count > cap else { return text }
        // Counted in the limit's own unit, so what stands before the limit is kept whole: a
        // mark typed after the last letter that fits is refused alone, as on the app's keys.
        var end = cap
        if end > 0, UTF16.isLeadSurrogate(units[end - 1]) { end -= 1 }
        return String(decoding: units[..<end], as: UTF16.self)
    }
}

/// One press of the delete key. Tap and hold exclude each other: held down, the key does its
/// hold action (the word, or the whole passphrase) and letting go does nothing more. Before
/// this the let-go also deleted one more character, the blank before the word just removed.
/// A class, kept by the keys as state: noting a press redraws nothing.
final class DeleteKeyPress {
    private var heldThisPress = false

    /// A finger came down on the key: a new press, whatever became of the one before (a
    /// press the system took away ends without any other word to the keys).
    func begin() { heldThisPress = false }
    func held() { heldThisPress = true }

    /// The key's tap action is about to run: false when this press was a hold. Asked once per
    /// press, so a hold let go outside the key cannot take the next tap with it.
    func letGoIsATap() -> Bool {
        let tap = !heldThisPress
        heldThisPress = false
        return tap
    }
}

struct PassphraseKeys: View {
    @Binding var text: String
    var disabled = false
    /// Shown as a key when given: the screen's own "continue".
    var onDone: (() -> Void)? = nil

    var body: some View {
        OwnKeys(groups: PassphraseKeyboard.shared.groups, disabled: disabled,
                // Counted in UTF-16 units, as the shared limit and Android count them: a letter
                // and a mark typed after it are two entries, not one joined character.
                onKey: { key in
                    if text.utf16.count + key.utf16.count <= Int(CredentialPolicy.shared.MAX_PASSPHRASE_LENGTH) { text += key }
                },
                // Always from the end: the dots show no caret to delete at. One key entry
                // at a time: a mark typed after a letter is deleted alone.
                onDelete: { text = PassphraseKeysText.deletingLastEntry(text) },
                // Held down: start over. A typo behind dots cannot be found, only retyped.
                onDeleteHeld: { text = "" },
                onDone: onDone, doneLabel: L10n.commonDone)
    }
}

/// The app's own keys: what the passphrase screens and, on the Maximum level, the message
/// fields are typed on. The keys hold no text; a press is handed to `onKey` / `onDelete`.
/// Layout, look and test ids as on Android (`OwnKeys` in PassphraseKeys.kt).
struct OwnKeys: View {
    /// The alphabets offered (`PassphraseKeyboard.groups` or `ComposerKeyboard.groups`).
    let groups: [PassphraseKeyboard.Group]
    var disabled = false
    let onKey: (String) -> Void
    let onDelete: () -> Void
    /// The delete key held down.
    let onDeleteHeld: () -> Void
    /// Shown as the key right of the space bar when given.
    var onDone: (() -> Void)? = nil
    var doneLabel: String? = nil
    /// The alphabet shown first; by default the app language's.
    var startGroupId: String? = nil

    @State private var groupIndex: Int = -1
    @State private var pageIndex = 0
    /// The delete key's current press, so that a hold is not also a tap when it is let go.
    @State private var deletePress = DeleteKeyPress()
    /// True while a finger is on the delete key. Gesture state falls back by itself when the
    /// press ends AND when the system takes the touch away, so the first movement of every
    /// press finds it false and is seen as the start.
    @GestureState private var deleteFingerDown = false

    private static let gap: CGFloat = 4
    private static let sideKeyMin: CGFloat = 44

    /// The alphabet of the app's language until the user picks another.
    private var shownGroup: Int {
        if groupIndex >= 0 && groupIndex < groups.count { return groupIndex }
        let tag = Bundle.main.preferredLocalizations.first ?? "en"
        let id = startGroupId ?? PassphraseKeyboard.shared.initialGroupId(languageTag: tag)
        return groups.firstIndex { $0.id == id } ?? 0
    }
    private var group: PassphraseKeyboard.Group { groups[shownGroup] }
    private var page: PassphraseKeyboard.Page {
        group.pages[min(max(pageIndex, 0), group.pages.count - 1)]
    }

    var body: some View {
        let screen = UIScreen.main.bounds
        let width = min(screen.width, 480)
        let keyHeight: CGFloat = screen.height < 600 ? 36 : 44
        // One key width for the group, set by its widest row, so the rows line up on every page.
        let columns = max(10, group.pages.map { p in p.rows.map { $0.count }.max() ?? 0 }.max() ?? 10)
        let unit = width / CGFloat(columns)
        // The page key sits beside the third row where that row leaves room for it, else by the space bar.
        let pageKeyInThirdRow = (group.pages.map { $0.rows[2].count }.max() ?? 0) <= 9
        let third = page.rows[2]
        let sides: CGFloat = pageKeyInThirdRow ? 2 : 1
        let thirdWidth = third.isEmpty ? unit : min(unit, (width - Self.sideKeyMin * sides) / CGFloat(third.count))

        VStack(spacing: 6) {
            // Which alphabet: every one is a tap away, whatever language the app is in.
            HStack(spacing: 0) {
                ForEach(groups.indices, id: \.self) { i in
                    Button(action: { chooseGroup(i) }) {
                        Text(groups[i].label)
                            .font(.system(size: 14))
                            .lineLimit(1)
                            .foregroundColor(i == shownGroup ? Color.runTextPrimary : Color.runTextSecondary)
                            .frame(maxWidth: .infinity, minHeight: 36)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(QuietKeyStyle())
                    .accessibilityIdentifier("pk_group_\(groups[i].id)")
                }
            }
            .padding(.horizontal, 4)

            ForEach(0..<2, id: \.self) { r in
                HStack(spacing: 0) {
                    ForEach(page.rows[r], id: \.self) { k in charKey(k, width: unit, height: keyHeight) }
                }
            }

            HStack(spacing: 0) {
                if pageKeyInThirdRow { pageKey(height: keyHeight).frame(maxWidth: .infinity) }
                ForEach(third, id: \.self) { k in charKey(k, width: thirdWidth, height: keyHeight) }
                sideKey(systemImage: "delete.left", id: "pk_delete", label: L10n.commonDelete,
                        height: keyHeight, action: { if deletePress.letGoIsATap() { delete() } })
                    .frame(maxWidth: .infinity)
                    // A finger down starts a new press; the hold, when it comes, takes it.
                    // Noted in the touch's own callback, not at the next redraw: a quick tap
                    // is over before the view is drawn again.
                    .simultaneousGesture(DragGesture(minimumDistance: 0)
                        .updating($deleteFingerDown) { _, down, _ in
                            if !down { deletePress.begin() }
                            down = true
                        })
                    .simultaneousGesture(LongPressGesture(minimumDuration: 0.6).onEnded { _ in
                        deletePress.held()
                        deleteHeld()
                    })
            }

            HStack(spacing: 0) {
                if !pageKeyInThirdRow { pageKey(height: keyHeight).frame(width: unit * 1.6) }
                ForEach(page.beside, id: \.self) { k in charKey(k, width: unit * 1.3, height: keyHeight) }
                sideKey(text: "", id: "pk_space", label: L10n.pinKeySpace, height: keyHeight) {
                    type(PassphraseKeyboard.shared.SPACE)
                }
                .frame(maxWidth: .infinity)
                if let onDone = onDone {
                    sideKey(systemImage: "return", id: "pk_done", label: doneLabel, height: keyHeight) {
                        guard !disabled else { return }
                        tick()
                        onDone()
                    }
                    .frame(width: unit * 2)
                }
            }
        }
        .frame(width: width)
        .opacity(disabled ? 0.5 : 1)
        .environment(\.layoutDirection, .leftToRight)
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("passphrase_keys")
    }

    // MARK: Keys

    /// A key that types `key`. Its test id carries the character's number
    /// (`ComposerKeyboard.keyId`): `pk_u0061` is "a".
    private func charKey(_ key: String, width: CGFloat, height: CGFloat) -> some View {
        let label = PassphraseKeyboard.shared.label(key: key)
        return Button(action: { type(key) }) {
            Text(label)
                .font(.system(size: label.count > 1 ? 12 : 21))
                .lineLimit(1)
                .foregroundColor(Color.runTextPrimary.opacity(0.9))
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(Color.runSurface.opacity(0.6))
                .clipShape(RoundedRectangle(cornerRadius: 6))
                .padding(.horizontal, Self.gap / 2)
                .contentShape(Rectangle())
        }
        .buttonStyle(QuietKeyStyle())
        .frame(width: width, height: height)
        .accessibilityIdentifier(ComposerKeyboard.shared.keyId(key: key))
    }

    private func pageKey(height: CGFloat) -> some View {
        let lit = group.hasCase && pageIndex == 1
        return Group {
            if group.hasCase {
                sideKey(systemImage: lit ? "shift.fill" : "shift", id: "pk_page", label: L10n.pinKeyShift,
                        height: height, lit: lit, action: nextPage)
            } else {
                sideKey(text: PassphraseKeyboard.shared.pageLabel(group: group, page: Int32(pageIndex)),
                        id: "pk_page", label: nil, height: height, action: nextPage)
            }
        }
    }

    /// Shift / page, delete, space, done: a key that does something other than type its label.
    private func sideKey(text: String? = nil, systemImage: String? = nil, id: String, label: String?,
                         height: CGFloat, lit: Bool = false, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Group {
                if let systemImage = systemImage {
                    Image(systemName: systemImage).font(.system(size: 17))
                } else {
                    Text(text ?? "").font(.system(size: 15)).lineLimit(1)
                }
            }
            .foregroundColor(lit ? Color.runTextPrimary : Color.runTextSecondary)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(Color.runSurface.opacity(lit ? 1.0 : 0.6))
            .clipShape(RoundedRectangle(cornerRadius: 6))
            .padding(.horizontal, Self.gap / 2)
            .contentShape(Rectangle())
        }
        .buttonStyle(QuietKeyStyle())
        .frame(height: height)
        .accessibilityIdentifier(id)
        .accessibilityLabel(label ?? text ?? "")
    }

    // MARK: Actions

    private func tick() { UIImpactFeedbackGenerator(style: .light).impactOccurred() }

    private func type(_ key: String) {
        guard !disabled else { return }
        tick()
        onKey(key)
        // One capital, then small letters again.
        if group.hasCase && pageIndex == 1 { pageIndex = 0 }
    }

    private func delete() {
        guard !disabled else { return }
        tick()
        onDelete()
    }

    private func deleteHeld() {
        guard !disabled else { return }
        tick()
        onDeleteHeld()
    }

    private func nextPage() {
        guard !disabled else { return }
        tick()
        pageIndex = (pageIndex + 1) % group.pages.count
    }

    private func chooseGroup(_ i: Int) {
        guard !disabled, i != shownGroup else { return }
        tick()
        groupIndex = i
        pageIndex = 0
    }
}

/// The keys plus, for a vault not yet proven typeable on them, the way to the phone's keyboard.
/// Screens that ask for the CURRENT passphrase pass `offerPhoneKeyboard` from
/// `OwnKeyboardStore.proven()`; screens where a NEW passphrase is chosen never offer it, so a
/// new passphrase always fits the app's keys.
/// A vault that needs the offer on the strict level is made to choose a new passphrase after
/// its next unlock (PassphraseChangeGate), so the offer ends there.
struct PassphraseKeysArea: View {
    @Binding var text: String
    var disabled = false
    var onDone: (() -> Void)? = nil
    var offerPhoneKeyboard = false
    var onUsePhoneKeyboard: () -> Void = {}

    var body: some View {
        VStack(spacing: 4) {
            if offerPhoneKeyboard {
                // Off with the keys: while a check runs, the way out would clear the text under it.
                Button(L10n.pinUsePhoneKeyboard, action: onUsePhoneKeyboard)
                    .font(.runeFootnote)
                    .foregroundColor(Color.runTextSecondary)
                    .padding(.vertical, 6)
                    .disabled(disabled)
                    .accessibilityIdentifier("use_phone_keyboard")
            }
            PassphraseKeys(text: $text, disabled: disabled, onDone: onDone)
        }
    }
}
