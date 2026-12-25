import ObjectiveC
import SwiftUI
import UIKit
import shared

// On the Maximum level EVERY text field is typed on the app's OWN keys (owner decisions
// 2026-12-19: the passphrase first, then messages, then every other field: contact notes,
// group names, the bug report, the recovery code, ...).
//
// Why: what is typed on a keyboard that is another process stays in that process after Rún
// has closed, and the app cannot clear it (measured on Android). On iPhone the system
// keyboard cannot be measured from outside, so the app does not rely on it.
//
// How, in one place: a text field that takes the focus is asked for its `inputView`, the
// view shown in place of the system keyboard. On the strict level every UITextField and
// UITextView of the app (SwiftUI's fields are these underneath) answers with the app's keys
// (`OwnKeysInputView`), so the system keyboard is never brought up for it. The fields stay
// ordinary text fields (caret, selection, paste, a hardware keyboard and the test driver's
// typing work as before) and need no change of their own: a field added later is covered.
// The system lays the keys out where its keyboard would be, sheets and dialogs included.
//
// The one way out is `PhoneKeyboardField`: the lock screen's "Use the phone's keyboard"
// (PassphraseKeyboardView.swift), offered until the app's keys are proven on this phone.
//
// Other levels keep the system keyboard. Android twin: OwnKeysInput.kt.

/// A text field that may keep the system keyboard on the strict level (see above).
protocol PhoneKeyboardField: AnyObject {
    var allowsPhoneKeyboard: Bool { get }
}

enum OwnKeysInput {
    /// True on the level whose text fields are typed on the app's keys. Read when a field
    /// is asked for its keyboard, so also before the unlock. Unset = strict.
    static var strict: () -> Bool = { true }

    private static var installed = false

    /// Once per process, before the first text field takes the focus (AppState.init).
    static func install() {
        guard !installed else { return }
        installed = true
        let original = #selector(getter: UIResponder.inputView)
        exchange(UITextField.self, original, #selector(getter: UITextField.run_ownKeysInputView))
        exchange(UITextView.self, original, #selector(getter: UITextView.run_ownKeysInputView))
        let center = NotificationCenter.default
        for began in [UITextField.textDidBeginEditingNotification, UITextView.textDidBeginEditingNotification] {
            center.addObserver(forName: began, object: nil, queue: .main) { note in
                OwnKeysInputView.shared.target = note.object as? UIResponder
            }
        }
        for ended in [UITextField.textDidEndEditingNotification, UITextView.textDidEndEditingNotification] {
            center.addObserver(forName: ended, object: nil, queue: .main) { note in
                if OwnKeysInputView.shared.target === (note.object as AnyObject) { OwnKeysInputView.shared.target = nil }
            }
        }
    }

    /// Puts `replacement` in the place of `original` on `cls` alone: a class that only
    /// inherits the getter first gets one of its own, so no other responder is touched.
    private static func exchange(_ cls: AnyClass, _ original: Selector, _ replacement: Selector) {
        guard let a = class_getInstanceMethod(cls, original),
              let b = class_getInstanceMethod(cls, replacement) else { return }
        if class_addMethod(cls, original, method_getImplementation(b), method_getTypeEncoding(b)) {
            class_replaceMethod(cls, replacement, method_getImplementation(a), method_getTypeEncoding(a))
        } else {
            method_exchangeImplementations(a, b)
        }
    }

    /// The app's keys for `responder`, or nil where the system keyboard stays.
    fileprivate static func keys(for responder: UIResponder) -> UIView? {
        if let field = responder as? PhoneKeyboardField, field.allowsPhoneKeyboard { return nil }
        return strict() ? OwnKeysInputView.shared : nil
    }
}

extension UITextField {
    /// Stands in for `inputView` (OwnKeysInput.install); the call below reaches the original.
    @objc var run_ownKeysInputView: UIView? { OwnKeysInput.keys(for: self) ?? self.run_ownKeysInputView }
}

extension UITextView {
    /// Stands in for `inputView` (OwnKeysInput.install); the call below reaches the original.
    @objc var run_ownKeysInputView: UIView? { OwnKeysInput.keys(for: self) ?? self.run_ownKeysInputView }
}

/// What the key right of the space bar does in the field being typed in.
private enum OwnKeysDone {
    case done, send, newLine

    var label: String {
        switch self {
        case .done: return L10n.commonDone
        case .send: return L10n.reportBugSend
        case .newLine: return L10n.conversationKeyNewLine
        }
    }
}

private final class OwnKeysModel: ObservableObject {
    @Published var done = OwnKeysDone.done
    /// The field takes a number: the keys open on the digits.
    @Published var numeric = false
}

/// The secure text field that carries the keys' view for the screenshot block: a container
/// only. It is never first responder, shows no caret, text, placeholder, clear button or
/// background, and is not itself an accessibility element (its subtree is).
private final class KeysSecureField: UITextField {
    override var canBecomeFirstResponder: Bool { false }

    init() {
        super.init(frame: .zero)
        borderStyle = .none
        backgroundColor = .clear
        clearButtonMode = .never
        autocorrectionType = .no
        spellCheckingType = .no
        smartQuotesType = .no
        smartDashesType = .no
        smartInsertDeleteType = .no
        isAccessibilityElement = false
        accessibilityElementsHidden = false
        isOpaque = false
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError("not used") }
}

/// The app's keys, shown by the system in place of its keyboard. One for the whole app; it
/// types into the field that is being edited (`target`).
final class OwnKeysInputView: UIInputView {
    static let shared = OwnKeysInputView()

    /// The text field being edited.
    weak var target: UIResponder? {
        didSet {
            guard let target = target else { return }
            model.done = target is UITextView ? .newLine : (target is DraftTextField ? .send : .done)
            let type = (target as? UITextInputTraits)?.keyboardType ?? .default
            model.numeric = [.numberPad, .decimalPad, .phonePad, .numbersAndPunctuation].contains(type)
        }
    }

    private let model = OwnKeysModel()
    private var host: UIHostingController<OwnKeysBoard>?
    private var intrinsicHeightSeen: CGFloat = 0
    /// The secure text field the keys sit in (screenshot block); never takes the focus,
    /// shows nothing of its own. Its subtree stays accessible and takes touches.
    private let keysField = KeysSecureField()
    /// The secure field's content view while the keys are covered.
    private var canvas: UIView?

    private init() {
        super.init(frame: CGRect(x: 0, y: 0, width: UIScreen.main.bounds.width, height: 280), inputViewStyle: .keyboard)
        allowsSelfSizing = true
        translatesAutoresizingMaskIntoConstraints = false
        backgroundColor = UIColor(Color.runBackground)
        let board = OwnKeysBoard(model: model,
                                 onKey: { [weak self] in self?.type($0) },
                                 onDelete: { [weak self] in self?.delete() },
                                 onDeleteHeld: { [weak self] in self?.deleteWord() },
                                 onDone: { [weak self] in self?.done() })
        let host = UIHostingController(rootView: board)
        host.view.backgroundColor = .clear
        // Placed by frame, never by Auto Layout constraints to this view, and (on a build
        // with the screenshot block) as a real subview of a secure text field's content
        // view, so a screenshot or recording leaves the keys out. The view tree and the
        // layer tree agree: UIKit re-adding this shared input view needs no repair.
        host.view.translatesAutoresizingMaskIntoConstraints = true
        self.host = host
        if let canvas = ScreenshotProtection.shared.secureCanvas(for: keysField) {
            keysField.gestureRecognizers?.forEach { $0.isEnabled = false }
            addSubview(keysField)
            canvas.addSubview(host.view)
            self.canvas = canvas
        } else {
            addSubview(host.view)
        }
        ScreenshotProtection.shared.registerOwnKeys(container: self, field: keysField, content: host.view)
    }

    /// The keys end where the home indicator's strip begins; the plate goes on to the edge.
    private var keysHeight: CGFloat {
        let width = bounds.width > 0 ? bounds.width : UIScreen.main.bounds.width
        return ceil(host?.view.sizeThatFits(CGSize(width: width, height: .greatestFiniteMagnitude)).height ?? 280)
    }

    override var intrinsicContentSize: CGSize {
        CGSize(width: UIView.noIntrinsicMetric, height: keysHeight + safeAreaInsets.bottom)
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        guard let view = host?.view else { return }
        let size = CGSize(width: bounds.width, height: max(0, bounds.height - safeAreaInsets.bottom))
        let rect = CGRect(origin: .zero, size: size)
        if let canvas = canvas {
            if keysField.frame != rect {
                keysField.frame = rect
                keysField.layoutIfNeeded()
            }
            if canvas.frame != rect { canvas.frame = rect }
            if view.frame != rect { view.frame = rect }
        } else if view.frame != rect {
            view.frame = rect
        }
        if keysHeight + safeAreaInsets.bottom != intrinsicHeightSeen {
            intrinsicHeightSeen = keysHeight + safeAreaInsets.bottom
            invalidateIntrinsicContentSize()
        }
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError("not used") }

    private var input: (UIResponder & UITextInput)? { target as? (UIResponder & UITextInput) }

    private func type(_ key: String) {
        input?.insertText(key)
        changed()
    }

    private func delete() {
        input?.deleteBackward()
        changed()
    }

    /// The delete key held down: the word before the caret (the shared rule).
    private func deleteWord() {
        guard let input = input, let selection = input.selectedTextRange,
              let all = input.textRange(from: input.beginningOfDocument, to: input.endOfDocument),
              let text = input.text(in: all) else { return }
        let start = input.offset(from: input.beginningOfDocument, to: selection.start)
        let end = input.offset(from: input.beginningOfDocument, to: selection.end)
        let edit = OwnKeysEditing.shared.deleteWordBackward(text: text, selStart: Int32(start), selEnd: Int32(end))
        guard let from = input.position(from: input.beginningOfDocument, offset: Int(edit.caret)),
              let gone = input.textRange(from: from, to: selection.end) else { return }
        input.replace(gone, withText: "")
        changed()
    }

    /// The key right of the space bar: what Return does in this field.
    private func done() {
        if let view = target as? UITextView {
            view.insertText("\n")
            changed()
        } else if let field = target as? UITextField {
            if field.delegate?.textFieldShouldReturn?(field) == nil { field.resignFirstResponder() }
        }
    }

    /// Tells the field's owner, as a key press on the system keyboard does.
    private func changed() {
        if let field = target as? UITextField {
            field.sendActions(for: .editingChanged)
        } else if let view = target as? UITextView {
            view.delegate?.textViewDidChange?(view)
        }
    }
}

private struct OwnKeysBoard: View {
    @ObservedObject var model: OwnKeysModel
    let onKey: (String) -> Void
    let onDelete: () -> Void
    let onDeleteHeld: () -> Void
    let onDone: () -> Void

    var body: some View {
        OwnKeys(groups: ComposerKeyboard.shared.groups,
                onKey: onKey, onDelete: onDelete, onDeleteHeld: onDeleteHeld,
                onDone: onDone, doneLabel: model.done.label,
                startGroupId: model.numeric ? "signs" : nil)
            .id(model.numeric)   // a number field opens on the digits
            .padding(.vertical, 6)
            .frame(maxWidth: .infinity)
            .background(Color.runBackground)
    }
}
