import SwiftUI
import UIKit
import shared

/// Which runestone theme the screens show (RunestoneThemes.kt in commonMain has the rules).
///
/// The relay's theme, kept from the last session that got one, lives in plain app storage
/// (UserDefaults) OUTSIDE the vault: the passphrase screen shows the runestone before anything
/// is unlocked, and the value is one short line that is the same on every phone. It is never
/// logged. Android sibling: RunestoneThemeStore.kt.
final class RunestoneThemeStore: ObservableObject {
    static let shared = RunestoneThemeStore()

    private static let storageKey = "runestone_theme_relay"
    /// Debug builds only: an e2e run that ignores the relay theme (set by RunApp from a launch argument).
    static let ignoreRelayKey = "e2e_ignore_relay_theme"
    private let builtIn: RunestoneChoice
    @Published private(set) var choice: RunestoneChoice

    /// The kept relay theme; nothing while an e2e run ignores it. Always the kept value in release.
    private static func storedRelay() -> String? {
        #if DEBUG
        if UserDefaults.standard.bool(forKey: ignoreRelayKey) { return nil }
        #endif
        return UserDefaults.standard.string(forKey: storageKey)
    }

    private init() {
        let text = Bundle.main.resourceURL.flatMap {
            try? String(contentsOf: $0.appendingPathComponent("Runestone/THEME"), encoding: .utf8)
        }
        let builtIn = RunestoneThemes.shared.builtIn(themeFileText: text)
        self.builtIn = builtIn
        self.choice = RunestoneThemes.shared.current(
            stored: Self.storedRelay(), builtIn: builtIn)
        // A new day can change what is shown (a layer of one day, a theme's end date) while the
        // app has been in the background: looked at again every time the app comes to the front.
        NotificationCenter.default.addObserver(
            forName: UIApplication.didBecomeActiveNotification, object: nil, queue: .main
        ) { [weak self] _ in
            guard let self else { return }
            let now = RunestoneThemes.shared.current(
                stored: Self.storedRelay(), builtIn: self.builtIn)
            if now != self.choice { self.choice = now }
        }
    }

    /// Keeps what the relay answered, if it changed anything, and shows it.
    @MainActor
    func apply(_ answer: RelayTheme.Answer) {
        guard answer.changed else { return }
        #if DEBUG
        if UserDefaults.standard.bool(forKey: Self.ignoreRelayKey) { return }
        #endif
        if UserDefaults.standard.string(forKey: Self.storageKey) == answer.stored { return }
        if let stored = answer.stored {
            UserDefaults.standard.set(stored, forKey: Self.storageKey)
        } else {
            UserDefaults.standard.removeObject(forKey: Self.storageKey)
        }
        choice = RunestoneThemes.shared.current(stored: answer.stored, builtIn: builtIn)
    }

    /// A wipe: drops the kept relay theme and goes back to the built-in one.
    @MainActor
    func forget() {
        UserDefaults.standard.removeObject(forKey: Self.storageKey)
        choice = builtIn
    }
}

/// Plain mode: one switch, default off. On = the system font instead of Metamorphous and no
/// runestone picture or picture effect anywhere (only the connection text tells the state).
///
/// Kept in plain app storage (UserDefaults) OUTSIDE the vault, like the relay theme: the
/// passphrase screen is drawn before anything is unlocked. It is not vault state, never travels
/// with a device move and is never sent anywhere; the relay's theme is still read and kept as
/// before, plain mode only stops the drawing. Never logged. A wipe resets it to off
/// (`clearWipeResidue()`; the key is on `IosUserDefaultsKeys.all`).
/// Android sibling: PlainModeStore.kt.
final class PlainModeStore: ObservableObject {
    static let shared = PlainModeStore()

    private static let storageKey = "plain_mode_on"
    @Published private(set) var enabled: Bool

    private init() {
        enabled = UserDefaults.standard.bool(forKey: Self.storageKey)
    }

    /// Applies the choice at once and keeps it.
    @MainActor
    func set(_ on: Bool) {
        guard on != enabled else { return }
        if on {
            UserDefaults.standard.set(true, forKey: Self.storageKey)
        } else {
            UserDefaults.standard.removeObject(forKey: Self.storageKey)
        }
        enabled = on
    }

    /// A wipe: drops the kept choice; plain mode is off again.
    @MainActor
    func forget() {
        UserDefaults.standard.removeObject(forKey: Self.storageKey)
        enabled = false
    }
}

/// Where each snowflake is at a given time. Pure arithmetic on the flake's number and the
/// time, so there is no state to keep and the same time always gives the same picture.
/// Android draws the same snowfall from the same numbers
/// (androidApp/src/main/java/com/vg/run/RunestoneEffects.kt): change both together.
///
/// x and y are fractions of the picture, a little outside 0..1 so a flake is off the edge
/// before it wraps round. A flake's depth (0 far .. 1 near) sets its size, opacity and speed:
/// near flakes are larger, clearer and faster. One crossing of the screen takes 12 to 33 s.
enum Snowfall {
    static let flakes = 110

    /// A fixed pseudo-random number 0..1 for flake `i`, stream `k`.
    private static func rnd(_ i: Int, _ k: Int) -> Double {
        let v = sin(Double(i) * 12.9898 + Double(k) * 78.233) * 43758.5453
        return v - floor(v)
    }

    private static let depth = (0..<flakes).map { rnd($0, 0) }
    private static let x0 = (0..<flakes).map { rnd($0, 1) }
    private static let y0 = (0..<flakes).map { rnd($0, 2) }
    private static let phase = (0..<flakes).map { rnd($0, 3) * 2 * Double.pi }
    private static let sway = (0..<flakes).map { 0.006 + 0.014 * rnd($0, 4) }
    private static let swayRate = (0..<flakes).map { 0.35 + 0.5 * rnd($0, 5) }

    static func x(_ i: Int, _ seconds: Double) -> Double {
        let drift = 0.004 + 0.008 * depth[i]                    // a light wind from the left
        let across = x0[i] + drift * seconds
        return (across - floor(across)) * 1.06 - 0.03 + sway[i] * sin(phase[i] + swayRate[i] * seconds)
    }

    static func y(_ i: Int, _ seconds: Double) -> Double {
        let fallen = y0[i] + (0.030 + 0.050 * depth[i]) * seconds
        return (fallen - floor(fallen)) * 1.06 - 0.03
    }

    /// Radius in points.
    static func radius(_ i: Int) -> Double { 0.7 + 1.7 * depth[i] * depth[i] }

    static func alpha(_ i: Int) -> Double { 0.30 + 0.5 * depth[i] }

    /// Snow under a night sky: white with a little blue.
    static let colour = Color(red: 0xDD / 255.0, green: 0xE6 / 255.0, blue: 0xFA / 255.0)
}

/// Where a point of the background picture is on the screen. The pictures are 624 x 1254 and
/// every screen shows them filling its whole area, cropped round the middle (scaledToFill in
/// a frame of the screen's size), so a point of the picture is found from the size of that
/// area alone. Points are given in picture pixels, as scripts/art/winter-theme.py paints them.
enum RunestonePicture {
    static let width: Double = 624
    static let height: Double = 1254

    /// Points on the screen per picture pixel in an area `w` x `h`.
    static func scale(_ w: Double, _ h: Double) -> Double { max(w / width, h / height) }

    static func x(_ px: Double, _ w: Double, _ h: Double) -> Double { w / 2 + (px - width / 2) * scale(w, h) }

    static func y(_ py: Double, _ w: Double, _ h: Double) -> Double { h / 2 + (py - height / 2) * scale(w, h) }
}

/// The candle in the snow lantern (the `lantern` layer): how its light flickers. The lantern is
/// a CLOSED dome of snowballs, so no flame is seen, only its light between the balls and on the
/// snow round it. The picture has that light painted still; the app lays a little more of it on
/// top, which grows, fades and wanders a little. Pure arithmetic on the time, like the snowfall,
/// and the same numbers on Android (androidApp/src/main/java/com/vg/run/RunestoneEffects.kt):
/// change both together.
///
/// `x`, `y` is the foot of the flame in picture pixels. The painter puts the candle there
/// (FLAME_X, FLAME_Y in scripts/art/winter-theme.py); the Android test LanternFlameTest reads
/// the numbers below and fails when the three disagree.
enum LanternFlame {
    static let x: Double = 150
    static let y: Double = 1137
    /// In picture pixels: how far above the flame's foot the middle of the light is, how far it wanders sideways, how far it reaches.
    static let rise: Double = 24
    static let wander: Double = 3
    static let light: Double = 80
    /// How much of the light colour is laid on at the middle when the flame is at its brightest, and at 0.45 of the reach.
    static let strength: Double = 0.26
    static let strengthMid: Double = 0.09

    /// How far the flame leans sideways, -1...1.
    static func lean(_ seconds: Double) -> Double {
        0.50 * sin(3.1 * seconds) + 0.30 * sin(7.3 * seconds + 2.0) + 0.20 * sin(12.9 * seconds + 4.0)
    }

    /// How strongly it shines, 0.68...1.
    static func glow(_ seconds: Double) -> Double {
        0.84 + 0.08 * sin(4.3 * seconds + 0.2) + 0.05 * sin(10.9 * seconds + 2.2) + 0.03 * sin(17.3 * seconds + 1.0)
    }

    /// The flicker: `glow` spread over 0...1 (0 = the picture's own painted light only).
    static func flicker(_ seconds: Double) -> Double { min(1, max(0, (glow(seconds) - 0.68) / 0.32)) }

    static let lightColour = Color(red: 1.0, green: 0xA0 / 255.0, blue: 0x40 / 255.0)
    static let outerColour = Color(red: 1.0, green: 0x7A / 255.0, blue: 0x1A / 255.0)
    static let bodyColour = Color(red: 1.0, green: 0xB8 / 255.0, blue: 0x4D / 255.0)
    static let coreColour = Color(red: 1.0, green: 0xF3 / 255.0, blue: 0xC4 / 255.0)
}

/// The candles of the Lucia crown (the `lucia` layer): where each flame stands and how it
/// flutters. The picture has the candles with a bright spot at each wick; the flames are drawn
/// here, each on its own beat. The same numbers on Android
/// (androidApp/src/main/java/com/vg/run/RunestoneEffects.kt) and in the painter
/// (WICKS_FOR_THE_APPS in scripts/art/lucia-layer.py): the Android test LuciaCandlesTest reads
/// the numbers below and fails when the three disagree.
enum LuciaCandles {
    /// For each candle: x and y of the flame's foot in picture pixels, then its size against the nearest candle.
    static let wicks: [Double] = [
        339.2, 210.6, 0.87, 274.9, 208.0, 0.87, 225.5, 239.7, 0.95, 388.3, 236.9, 0.95,
        255.8, 242.5, 0.99, 358.0, 246.4, 0.99, 307.3, 247.0, 1.0,
    ]
    /// In picture pixels, for the nearest candle: the flame at rest, and how far its light reaches.
    static let height: Double = 12
    static let width: Double = 5.4
    static let light: Double = 26
    /// Seconds between one candle's beat and the next one's, so no two flutter alike.
    static let apart: Double = 1.9

    /// The time candle number `candle` reads its flutter at.
    static func time(_ seconds: Double, _ candle: Int) -> Double { seconds + apart * Double(candle) }

    /// A flame's height as a share of `height`, 0.8...1.2.
    static func stretch(_ seconds: Double) -> Double {
        1.0 + 0.10 * sin(5.7 * seconds + 0.5) + 0.06 * sin(11.3 * seconds + 1.1) + 0.04 * sin(19.1 * seconds + 3.0)
    }
}

/// What the active picture theme has the app draw between the background picture and the
/// screen's content: gently falling snow (`RunestoneChoice.snowfall`), the flicker of the
/// candle in the snow lantern (`RunestoneChoice.flame`) and the flames of the Lucia crown
/// (`RunestoneChoice.candles`), all from `RunestoneThemeStore`. Draws nothing unless the theme
/// asks for it, and nothing at all in plain mode.
///
/// Redrawn 30 times a second while the screen is shown. With Reduce Motion on, everything
/// stands still.
///
/// The flame is placed from the size of the area this view fills, so that area must be the
/// picture's own frame. As a sibling of a picture framed to the screen's size it takes the
/// same fixed frame (a keyboard that changes the layout must not move the snow or the
/// flame). As an `.overlay` of the picture, pass `inPictureFrame: true`: it then fills
/// exactly the frame the picture was given.
struct RunestoneEffects: View {
    var inPictureFrame = false
    @ObservedObject private var theme = RunestoneThemeStore.shared
    @ObservedObject private var plain = PlainModeStore.shared
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var start = Date()

    var body: some View {
        // Plain mode: no snow, no candle light, no crown flames.
        if !plain.enabled && (theme.choice.snowfall || theme.choice.flame || theme.choice.candles) {
            let screen = UIScreen.main.bounds.size
            Group {
                if reduceMotion {
                    canvas(at: 0)
                } else {
                    TimelineView(.animation(minimumInterval: 1.0 / 30.0)) { ctx in
                        canvas(at: ctx.date.timeIntervalSince(start))
                    }
                }
            }
            .frame(width: inPictureFrame ? nil : screen.width, height: inPictureFrame ? nil : screen.height)
            .allowsHitTesting(false)
            .accessibilityHidden(true)
        }
    }

    private func canvas(at seconds: Double) -> some View {
        Canvas { ctx, size in
            if theme.choice.flame {
                Self.drawLanternLight(ctx, size, seconds)      // first: the snow falls in front of the lantern
            }
            if theme.choice.candles {
                Self.drawLuciaFlames(ctx, size, seconds)
            }
            if theme.choice.snowfall {
                for i in 0..<Snowfall.flakes {
                    let r = Snowfall.radius(i)
                    let box = CGRect(x: Snowfall.x(i, seconds) * size.width - r,
                                     y: Snowfall.y(i, seconds) * size.height - r,
                                     width: 2 * r, height: 2 * r)
                    ctx.fill(Path(ellipseIn: box), with: .color(Snowfall.colour.opacity(Snowfall.alpha(i))))
                }
            }
        }
    }

    /// The flames of the Lucia crown's candles, each with the light it throws round itself.
    private static func drawLuciaFlames(_ ctx: GraphicsContext, _ size: CGSize, _ seconds: Double) {
        let s = RunestonePicture.scale(size.width, size.height)
        let wicks = LuciaCandles.wicks
        for i in 0..<(wicks.count / 3) {
            let t = LuciaCandles.time(seconds, i)
            let k = wicks[3 * i + 2] * s
            let bx = RunestonePicture.x(wicks[3 * i], size.width, size.height)
            let by = RunestonePicture.y(wicks[3 * i + 1], size.width, size.height)
            let glow = LanternFlame.glow(t)
            let h = LuciaCandles.height * k * LuciaCandles.stretch(t)
            let w = LuciaCandles.width * k
            let tip = LanternFlame.lean(t) * 0.22 * h
            let centre = CGPoint(x: bx, y: by - 0.45 * h)
            let reach = LuciaCandles.light * k
            let light = Gradient(stops: [
                .init(color: LanternFlame.lightColour.opacity(0.30 * glow), location: 0),
                .init(color: LanternFlame.lightColour.opacity(0.10 * glow), location: 0.4),
                .init(color: LanternFlame.lightColour.opacity(0), location: 1),
            ])
            ctx.fill(Path(ellipseIn: CGRect(x: centre.x - reach, y: centre.y - reach, width: 2 * reach, height: 2 * reach)),
                     with: .radialGradient(light, center: centre, startRadius: 0, endRadius: reach))
            ctx.fill(teardrop(bx, by + 0.04 * h, w * 1.45, h * 1.14, tip * 1.1), with: .color(LanternFlame.outerColour.opacity(0.50 * glow)))
            ctx.fill(teardrop(bx, by, w, h, tip), with: .color(LanternFlame.bodyColour.opacity(0.95)))
            ctx.fill(teardrop(bx, by - 0.05 * h, w * 0.5, h * 0.55, tip * 0.45), with: .color(LanternFlame.coreColour))
        }
    }

    /// A flame's outline: round at the foot (`bx`, `by`), pointed at the tip, which leans `tip` sideways.
    private static func teardrop(_ bx: Double, _ by: Double, _ w: Double, _ h: Double, _ tip: Double) -> Path {
        var p = Path()
        p.move(to: CGPoint(x: bx, y: by))
        p.addCurve(to: CGPoint(x: bx + tip, y: by - h),
                   control1: CGPoint(x: bx - 0.75 * w, y: by),
                   control2: CGPoint(x: bx - 0.55 * w + 0.35 * tip, y: by - 0.55 * h))
        p.addCurve(to: CGPoint(x: bx, y: by),
                   control1: CGPoint(x: bx + 0.55 * w + 0.35 * tip, y: by - 0.55 * h),
                   control2: CGPoint(x: bx + 0.75 * w, y: by))
        p.closeSubpath()
        return p
    }

    /// The candle's flickering light over the lantern and the snow next to it, where the picture has the candle.
    private static func drawLanternLight(_ ctx: GraphicsContext, _ size: CGSize, _ seconds: Double) {
        let s = RunestonePicture.scale(size.width, size.height)
        let k = LanternFlame.flicker(seconds)
        let centre = CGPoint(
            x: RunestonePicture.x(LanternFlame.x, size.width, size.height) + LanternFlame.lean(seconds) * LanternFlame.wander * s,
            y: RunestonePicture.y(LanternFlame.y, size.width, size.height) - LanternFlame.rise * s)
        let reach = LanternFlame.light * s
        let light = Gradient(stops: [
            .init(color: LanternFlame.lightColour.opacity(LanternFlame.strength * k), location: 0),
            .init(color: LanternFlame.lightColour.opacity(LanternFlame.strengthMid * k), location: 0.45),
            .init(color: LanternFlame.lightColour.opacity(0), location: 1),
        ])
        ctx.fill(Path(ellipseIn: CGRect(x: centre.x - reach, y: centre.y - reach, width: 2 * reach, height: 2 * reach)),
                 with: .radialGradient(light, center: centre, startRadius: 0, endRadius: reach))
    }
}
