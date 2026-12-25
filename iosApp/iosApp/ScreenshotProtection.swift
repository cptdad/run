import SwiftUI
import UIKit
@preconcurrency import shared

// ---------------------------------------------------------------------------
// ScreenshotProtection — keeps the app's content out of screenshots and
// recordings, and covers the remaining capture paths.
//
// What it does, so callers don't over-promise:
//   • Screenshot block (store builds): every app window's layer is moved under
//     the content layer of a UITextField whose isSecureTextEntry is true. iOS
//     leaves that layer, and everything under it, out of screenshots and
//     screen recordings, so a manual screenshot (side button + volume up)
//     comes out without the app's content. Only public API is used: a
//     public view's `subviews`, and CALayer's `superlayer` / `sublayers` /
//     `addSublayer`. Nothing in the view hierarchy moves, so touches,
//     VoiceOver, accessibility identifiers, layout and presentations are as
//     before; only where the window's layer is drawn from changes.
//     Release builds always try it; debug builds only with the launch
//     argument --test-screenshot-block (the e2e suites take and compare
//     screenshots, which the block would blank).
//   • If the text field or the window does not have the shape the code
//     expects (a future iOS), nothing is moved, the app stays as it is, and
//     `blocksScreenshots` is false: the screenshot is then only DETECTED, as
//     before — a warning to the user and the notice to the contact.
//   • Screen recording / AirPlay mirroring → an opaque black cover while
//     UIScreen.isCaptured (kept as a second layer of defence).
//   • App-switcher snapshot → an opaque cover added synchronously on
//     willResignActive (kept as a second layer of defence).
//
// Usage: Call ScreenshotProtection.shared.enable() on app launch.
// ---------------------------------------------------------------------------

final class ScreenshotProtection {
    static let shared = ScreenshotProtection()

    private var enabled = false
    private var captureCover: UIView?
    private var snapshotCover: UIView?
    private var screenshotWarning: UIView?

    /// Decided once in enable(): this build wants the block, and a secure text
    /// field on this iOS has the shape the block relies on.
    private var blockWanted = false
    /// One app window whose layer has been moved under a secure text field.
    private struct BlockedWindow {
        weak var window: UIWindow?
        /// Kept alive here: it owns the content layer the window's layer now sits in.
        let field: UITextField
        let canvasLayer: CALayer
        /// Keeps the field the size of the window when it rotates or resizes.
        let sizeObservation: NSKeyValueObservation
    }
    private var blockedWindows: [ObjectIdentifier: BlockedWindow] = [:]
    /// Set when moving a window's layer did not go as expected; the block then
    /// stays off for the rest of the process (see blocksScreenshots).
    private var blockFailed = false

    private init() {}

    /// THE one answer the rest of the app reads: true while every visible app
    /// window is under a secure text field, so a screenshot or a recording
    /// taken now comes out without the app's content. Checked live (the layer
    /// chain is walked each time), so if UIKit ever put a window's layer back
    /// this is false at once and the screenshot warning and the notice to the
    /// contact work as before. Main thread only.
    var blocksScreenshots: Bool {
        guard blockWanted, !blockFailed else { return false }
        let windows = appWindows()
        guard !windows.isEmpty else { return false }
        // The app's own keys sit in the keyboard window. While they are on screen and
        // not under a secure field the picture shows their layout, so the block does
        // not count: the warning and the notice stay. Keys not on screen change nothing
        // (typed text is not in that view).
        if let keys = ownKeysContainer, keys.window != nil, !isOwnKeysBlockIntact() { return false }
        return windows.allSatisfy { isBlockIntact(on: $0) }
    }

    func enable() {
        guard !enabled else { return }
        enabled = true

        #if DEBUG
        // DEBUG-only escape hatch: a build launched with --disable-capture-protection
        // skips ALL capture defenses so the App Store review screencast can be
        // recorded on a device. The isSecureTextEntry trick AND the isCaptured
        // black cover otherwise render screen recordings entirely black. Compiled
        // out of Release and gated on an explicit launch arg, so it can never ship
        // or trigger for a real user (mirrors --test-wipe-on-launch). Pair with
        // --test-wipe-on-launch to record a fresh first run (EULA → PIN → …).
        if ProcessInfo.processInfo.arguments.contains("--disable-capture-protection") {
            return
        }
        #endif

        // The screenshot block: decided once, here, before any window exists.
        // A release build always wants it and has no way to turn it off. A debug
        // build leaves it off (the e2e suites take and compare screenshots) unless
        // launched with --test-screenshot-block, so a test can prove it.
        #if DEBUG
        let buildWantsBlock = ProcessInfo.processInfo.arguments.contains("--test-screenshot-block")
        #else
        let buildWantsBlock = true
        #endif
        blockWanted = buildWantsBlock && Self.secureFieldHasExpectedShape()
        if buildWantsBlock && !blockWanted {
            LogBuffer.shared.append(level: "W", tag: "Screen",
                message: "screenshot block not tried: the secure text field has an unexpected shape; screenshots are detected only")
        }

        // Every window that becomes visible (the first one, and a new one after
        // the scene is torn down and connected again) gets the block. Only the
        // app's own normal-level windows are touched; the keyboard's windows sit
        // at higher levels and are left as they are.
        NotificationCenter.default.addObserver(
            forName: UIWindow.didBecomeVisibleNotification, object: nil, queue: .main
        ) { [weak self] note in
            guard let window = note.object as? UIWindow else { return }
            self?.applyBlock(to: window)
        }

        // Screen-recording / AirPlay defense: kept alongside the screenshot block
        // (which also leaves the app out of recordings) because the block can be
        // off (debug builds, the fallback). Observe active capture
        // (UIScreen.isCaptured) and cover the window opaquely while recording or
        // mirroring is active. Block-based observer so this class needn't be
        // an NSObject.
        NotificationCenter.default.addObserver(
            forName: UIScreen.capturedDidChangeNotification, object: nil, queue: .main
        ) { [weak self] _ in self?.updateCaptureCover() }

        // App-switcher snapshot defense: iOS
        // captures the task-switcher snapshot during the .inactive phase, which
        // precedes .background. Relying on a SwiftUI `scenePhase`-driven overlay
        // is timing-dependent and may not be composited into the captured frame.
        // The reliable, Apple-documented path is a UIKit window-level cover added
        // synchronously on willResignActive and removed on didBecomeActive — so
        // an opaque view is GUARANTEED to be in the hierarchy when the snapshot
        // is taken, blanking any unlocked content (conversation/contacts/etc.).
        NotificationCenter.default.addObserver(
            forName: UIApplication.willResignActiveNotification, object: nil, queue: .main
        ) { [weak self] _ in self?.showSnapshotCover() }
        NotificationCenter.default.addObserver(
            forName: UIApplication.didBecomeActiveNotification, object: nil, queue: .main
        ) { [weak self] _ in
            self?.hideSnapshotCover()
            // Puts the block back on any window whose layer UIKit moved while the
            // app was away (no-op when everything is still in place).
            self?.applyBlockToAllWindows()
        }

        // capturedDidChange only fires on a
        // TRANSITION, and the one-shot evaluation at the bottom of enable() runs against
        // whatever window existed 0.1 s after launch. A process background-launched by a
        // silent push (or one whose key window arrives late) therefore never installed a
        // cover, for its entire lifetime, even with a screen recording already running.
        // willEnterForeground re-evaluates on every background→foreground transition,
        // INCLUDING "silently launched in the background, then the user taps the icon" —
        // once the process is already running from the push wake, the user opening it is
        // a genuine background→foreground transition, so this fires. It was originally
        // ALSO wired to didBecomeActive, but that fires on every foreground activation
        // including immediately after this one on the exact same transition (and,
        // separately, on a true cold launch — already covered by enable()'s own one-shot
        // evaluation) — so the cover was being torn down and rebuilt twice per foreground
        // for no additional coverage. willEnterForeground alone is both necessary (covers
        // the silent-push case) and sufficient (didBecomeActive never fires without a
        // preceding willEnterForeground for a background-launched process, since it never
        // reaches `.active` during the silent wake itself).
        NotificationCenter.default.addObserver(
            forName: UIApplication.willEnterForegroundNotification, object: nil, queue: .main
        ) { [weak self] _ in
            self?.applyBlockToAllWindows()
            self?.updateCaptureCover()
        }

        // Manual-screenshot DETECTION: iOS still posts this notification when the
        // block is in place, but the picture it saved then holds none of the app's
        // content, so the warning ("saved to Photos, NOT encrypted") would be
        // wrong. It is shown only while the block is NOT in place (a debug build
        // without --test-screenshot-block, or the fallback on an iOS whose text
        // field looks different). Fires after the screenshot is already taken.
        NotificationCenter.default.addObserver(
            forName: UIApplication.userDidTakeScreenshotNotification, object: nil, queue: .main
        ) { [weak self] _ in
            guard let self, !self.blocksScreenshots else { return }
            self.showScreenshotWarning()
        }

        DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) { [weak self] in
            guard let self else { return }
            // The first window may have become visible before the observer above
            // was added; this catches it.
            self.applyBlockToAllWindows()
            if self.blockWanted, !self.blockFailed, !self.blocksScreenshots {
                LogBuffer.shared.append(level: "W", tag: "Screen",
                    message: "screenshot block not in place at start-up; screenshots are detected only")
            }
            self.updateCaptureCover()
        }
    }

    // MARK: - Screenshot block

    /// The app's own visible windows on every connected scene. The keyboard and
    /// other system windows sit above the normal level and are not included.
    private func appWindows() -> [UIWindow] {
        UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .flatMap { $0.windows }
            .filter { !$0.isHidden && $0.windowLevel == .normal }
    }

    /// True if [window]'s layer still sits in the content layer of its secure
    /// text field, and that field still hangs in the window's old place.
    private func isBlockIntact(on window: UIWindow) -> Bool {
        guard let entry = blockedWindows[ObjectIdentifier(window)], entry.window === window else { return false }
        return entry.field.isSecureTextEntry
            && window.layer.superlayer === entry.canvasLayer
            && entry.canvasLayer.superlayer === entry.field.layer
            && entry.field.layer.superlayer != nil
    }

    /// A fresh secure text field must have its content view as its first
    /// subview, with a visible, unclipped layer at the field's own origin. That
    /// is the shape the block relies on; anything else (a future iOS) means the
    /// block is not tried at all and the app keeps the detection and warning.
    /// Only public API: `subviews` and the layer's own public properties.
    private static func secureFieldHasExpectedShape() -> Bool {
        let field = UITextField(frame: CGRect(x: 0, y: 0, width: 100, height: 100))
        field.isSecureTextEntry = true
        field.layoutIfNeeded()
        return contentLayer(of: field) != nil
    }

    /// The layer of [field]'s first subview, if it has the expected shape.
    private static func contentLayer(of field: UITextField) -> CALayer? {
        guard let canvas = field.subviews.first else { return nil }
        let layer = canvas.layer
        guard layer.superlayer === field.layer,
              !canvas.isHidden, !layer.isHidden, layer.opacity == 1,
              !layer.masksToBounds, layer.mask == nil,
              layer.frame.origin == .zero,
              CATransform3DIsIdentity(layer.transform),
              CATransform3DIsIdentity(layer.sublayerTransform)
        else { return nil }
        return layer
    }

    private func applyBlockToAllWindows() {
        for window in appWindows() { applyBlock(to: window) }
    }

    /// Moves [window]'s layer under the content layer of a new secure text field,
    /// which takes the window layer's old place among its siblings. The view
    /// hierarchy is not changed. Any check that fails leaves the window exactly as
    /// it was and turns the block off for the process (fail soft: the app works
    /// as before, with the screenshot detection and warning).
    private func applyBlock(to window: UIWindow) {
        guard blockWanted, !blockFailed,
              !window.isHidden, window.windowLevel == .normal else { return }
        if isBlockIntact(on: window) { return }

        let windowLayer = window.layer
        // A window whose layer UIKit moved back: drop the old, now empty field.
        if let stale = blockedWindows.removeValue(forKey: ObjectIdentifier(window)) {
            stale.sizeObservation.invalidate()
            // Still inside the old field, but that field was taken out of the tree:
            // where the window belongs is no longer known, so touch nothing more.
            if windowLayer.superlayer === stale.canvasLayer {
                return blockNotInPlace("the window layer was left in a detached field")
            }
            stale.field.layer.removeFromSuperlayer()
        }
        // Forget windows that are gone.
        blockedWindows = blockedWindows.filter { $0.value.window != nil }

        // Not placed yet: try again at the next chance (the start-up pass, the
        // next activation). Until then blocksScreenshots is false.
        guard let host = windowLayer.superlayer,
              let index = host.sublayers?.firstIndex(where: { $0 === windowLayer })
        else { return }
        guard windowLayer.frame.origin == .zero else {
            return blockNotInPlace("the window does not start at its host's origin")
        }

        let field = UITextField(frame: CGRect(origin: .zero, size: windowLayer.bounds.size))
        field.isUserInteractionEnabled = false
        field.isAccessibilityElement = false
        field.accessibilityElementsHidden = true
        field.isSecureTextEntry = true
        field.layoutIfNeeded()
        guard let canvasLayer = Self.contentLayer(of: field) else {
            return blockNotInPlace("the secure text field has an unexpected shape")
        }

        let before = windowLayer.convert(windowLayer.bounds, to: host)
        host.insertSublayer(field.layer, at: UInt32(index))
        canvasLayer.addSublayer(windowLayer)
        let after = windowLayer.convert(windowLayer.bounds, to: host)

        guard after == before,
              windowLayer.superlayer === canvasLayer,
              field.layer.superlayer === host
        else {
            // Put the window layer back in its old place among its siblings.
            field.layer.removeFromSuperlayer()
            host.insertSublayer(windowLayer, at: UInt32(index))
            return blockNotInPlace("the window moved when its layer was moved")
        }

        // The field (and with it the content layer) follows the window's size,
        // so a rotation keeps the whole window inside it.
        let observation = windowLayer.observe(\.bounds, options: [.new]) { [weak field] layer, _ in
            let size = layer.bounds.size
            DispatchQueue.main.async {
                guard let field, field.bounds.size != size else { return }
                field.frame = CGRect(origin: .zero, size: size)
                field.layoutIfNeeded()
            }
        }
        blockedWindows[ObjectIdentifier(window)] = BlockedWindow(
            window: window, field: field, canvasLayer: canvasLayer, sizeObservation: observation
        )
    }

    // MARK: - The app's own keys

    /// The app's own on-screen keys (OwnKeysInput.swift) are an input view: the system
    /// shows them in its keyboard window, which the window block above does not touch.
    /// They are covered at the VIEW level: the input view holds a secure text field
    /// (never first responder) and the keys' hosting view is a real subview of the
    /// field's content view. The view tree and the layer tree agree, so nothing is
    /// re-parented behind UIKit's back and showing the input view again, in a new
    /// window or for another field, needs no repair. Only public API: `subviews`
    /// and the layer's own public properties.
    private weak var ownKeysContainer: UIView?
    private weak var ownKeysField: UITextField?
    private weak var ownKeysContent: UIView?

    /// The content view of [field] made secure, for the keys to be placed in; nil when
    /// the block is not wanted or has failed, or the field's shape is not the expected
    /// one (then the keys are shown normally and `blocksScreenshots` is false while
    /// they are on screen).
    func secureCanvas(for field: UITextField) -> UIView? {
        guard blockWanted, !blockFailed else { return nil }
        field.isSecureTextEntry = true
        field.layoutIfNeeded()
        guard Self.contentLayer(of: field) != nil,
              let canvas = field.subviews.first, canvas.layer.delegate === canvas
        else {
            LogBuffer.shared.append(level: "W", tag: "Screen",
                message: "own keys not covered (the secure text field has an unexpected shape); a screenshot with the keys up is detected only")
            return nil
        }
        return canvas
    }

    /// Tells the block where the keys are, covered or not. Called once when they are built.
    func registerOwnKeys(container: UIView, field: UITextField, content: UIView) {
        ownKeysContainer = container
        ownKeysField = field
        ownKeysContent = content
    }

    /// True while the keys' view sits inside the content view of a secure field that is
    /// in the input view.
    private func isOwnKeysBlockIntact() -> Bool {
        guard let container = ownKeysContainer, let field = ownKeysField, let content = ownKeysContent,
              field.isSecureTextEntry, field.superview === container,
              let canvas = field.subviews.first, canvas.layer.superlayer === field.layer,
              content.superview === canvas
        else { return false }
        return true
    }

    private func blockNotInPlace(_ why: String) {
        blockFailed = true
        LogBuffer.shared.append(level: "W", tag: "Screen",
            message: "screenshot block not in place (\(why)); screenshots are detected only")
    }

    private func keyWindow() -> UIWindow? {
        let scene = UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .first
        return scene?.windows.first { $0.isKeyWindow } ?? scene?.windows.first
    }

    /// Add an opaque cover synchronously so it is present in the task-switcher
    /// snapshot taken on resign-active. Idempotent.
    private func showSnapshotCover() {
        guard let window = keyWindow() else { return }
        if snapshotCover != nil { return }
        let cover = UIView(frame: window.bounds)
        cover.backgroundColor = .black
        cover.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        cover.isUserInteractionEnabled = false
        cover.layer.zPosition = .greatestFiniteMagnitude
        window.addSubview(cover)
        snapshotCover = cover
    }

    private func hideSnapshotCover() {
        snapshotCover?.removeFromSuperview()
        snapshotCover = nil
    }

    /// Transient banner shown after a manual screenshot: iOS gives no way to
    /// prevent it, so we tell the user the captured image is NOT encrypted.
    /// Auto-dismisses; idempotent (replaces any visible one).
    private func showScreenshotWarning() {
        guard let window = keyWindow() else { return }
        screenshotWarning?.removeFromSuperview()

        let banner = UIView()
        banner.translatesAutoresizingMaskIntoConstraints = false
        banner.backgroundColor = UIColor(red: 0.55, green: 0.06, blue: 0.06, alpha: 0.97)
        banner.layer.cornerRadius = 12
        banner.layer.zPosition = .greatestFiniteMagnitude
        banner.isUserInteractionEnabled = false

        let label = UILabel()
        label.translatesAutoresizingMaskIntoConstraints = false
        label.numberOfLines = 0
        label.textColor = .white
        label.font = .systemFont(ofSize: 13, weight: .semibold)
        label.text = L10n.conversationScreenshotWarningBanner
        banner.addSubview(label)
        window.addSubview(banner)
        screenshotWarning = banner

        NSLayoutConstraint.activate([
            banner.leadingAnchor.constraint(equalTo: window.leadingAnchor, constant: 16),
            banner.trailingAnchor.constraint(equalTo: window.trailingAnchor, constant: -16),
            banner.topAnchor.constraint(equalTo: window.safeAreaLayoutGuide.topAnchor, constant: 8),
            label.leadingAnchor.constraint(equalTo: banner.leadingAnchor, constant: 14),
            label.trailingAnchor.constraint(equalTo: banner.trailingAnchor, constant: -14),
            label.topAnchor.constraint(equalTo: banner.topAnchor, constant: 10),
            label.bottomAnchor.constraint(equalTo: banner.bottomAnchor, constant: -10),
        ])

        banner.alpha = 0
        UIView.animate(withDuration: 0.2) { banner.alpha = 1 }
        DispatchQueue.main.asyncAfter(deadline: .now() + 4.5) { [weak self, weak banner] in
            UIView.animate(withDuration: 0.3, animations: { banner?.alpha = 0 }) { _ in
                banner?.removeFromSuperview()
                if self?.screenshotWarning === banner { self?.screenshotWarning = nil }
            }
        }
    }

    private func updateCaptureCover() {
        // Use the resolved key window (not connectedScenes.first, which is not
        // guaranteed to be the foreground scene) and check the capture state of the
        // screen THAT WINDOW is on. UIScreen.isCaptured is set for both a local screen
        // recording and an AirPlay mirror of that content, so this covers the same
        // threat as the old all-screens scan — and more tightly (an unrelated external
        // display showing OTHER content shouldn't blank our window). UIScreen.screens
        // was deprecated in iOS 16; window.screen is the surface we're protecting.
        guard let window = keyWindow() else { return }
        let isCaptured = window.screen.isCaptured
        if isCaptured {
            if captureCover == nil {
                let cover = UIView(frame: window.bounds)
                cover.backgroundColor = .black
                cover.autoresizingMask = [.flexibleWidth, .flexibleHeight]
                cover.isUserInteractionEnabled = false
                cover.layer.zPosition = .greatestFiniteMagnitude
                window.addSubview(cover)
                captureCover = cover
            }
        } else {
            captureCover?.removeFromSuperview()
            captureCover = nil
        }
    }
}

// MARK: - SwiftUI privacy cover (moved from ContentView.swift)

/// Opaque cover shown whenever the scene is not active, so the iOS app-switcher
/// snapshot never captures unlocked content.
struct PrivacyCoverView: View {
    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()
            Image(systemName: "lock.shield.fill")
                .font(.system(size: 56))
                .foregroundColor(.white.opacity(0.85))
        }
    }
}

/// Applies the privacy cover whenever the scene is not active. Apply to the root
/// AND to every separately-presented sheet / fullScreenCover: those live in
/// their own presentation layer above the root, so the root's cover does not
/// reach them (IOS-SEC-2 — an app-switcher snapshot of an open AddContact code
/// or ChangePin keypad).
private struct PrivacyCoverModifier: ViewModifier {
    @Environment(\.scenePhase) private var scenePhase
    func body(content: Content) -> some View {
        content.overlay {
            if scenePhase != .active { PrivacyCoverView() }
        }
    }
}

extension View {
    func privacyCovered() -> some View { modifier(PrivacyCoverModifier()) }

    /// A sheet / fullScreenCover root that is privacy-covered and forced dark.
    /// Sheets don't reliably inherit the root's forced dark scheme, so it is
    /// re-asserted here or the sheet can render light. The modifier order does not
    /// matter: `preferredColorScheme` sets a preference the presenting host resolves
    /// for the whole presentation, an overlay forwards its content's preferences,
    /// and PrivacyCoverView uses only explicit colours.
    func coveredDarkSheet() -> some View {
        self
            .privacyCovered()
            .preferredColorScheme(.dark)
    }
}
