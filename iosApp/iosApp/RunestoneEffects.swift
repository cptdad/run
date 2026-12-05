import SwiftUI
import UIKit

/// What the active picture theme asks the app to draw over the background pictures.
/// The words come from the theme's EFFECT file; scripts/sync-runestone-assets.sh writes them
/// into the asset catalog (`runestone_effect` data set). "none" for a theme without any.
enum RunestoneTheme {
    private static let effects: Set<String> = {
        guard let data = NSDataAsset(name: "runestone_effect")?.data,
              let words = String(data: data, encoding: .utf8) else { return [] }
        return Set(words.split(whereSeparator: { $0 == " " || $0.isNewline }).map(String.init))
    }()

    /// Gently falling snow.
    static let snowfall = effects.contains("snowfall")
    /// The flame of the candle in the snow lantern.
    static let flame = effects.contains("flame")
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

/// The candle flame in the snow lantern of the `christmas` theme: how it flutters. Pure
/// arithmetic on the time, like the snowfall, and the same numbers on Android
/// (androidApp/src/main/java/com/vg/run/RunestoneEffects.kt): change both together.
///
/// `x`, `y` is the foot of the flame in picture pixels. The painter puts the candle there
/// (FLAME_X, FLAME_Y in scripts/art/winter-theme.py); the Android test LanternFlameTest reads
/// the numbers below and fails when the three disagree.
enum LanternFlame {
    static let x: Double = 150
    static let y: Double = 1137
    /// Size in picture pixels: the flame at rest, and how far its light reaches.
    static let height: Double = 19
    static let width: Double = 8.5
    static let light: Double = 80

    /// How far the tip leans sideways, -1...1.
    static func lean(_ seconds: Double) -> Double {
        0.50 * sin(3.1 * seconds) + 0.30 * sin(7.3 * seconds + 2.0) + 0.20 * sin(12.9 * seconds + 4.0)
    }

    /// The flame's height as a share of `height`, 0.8...1.2.
    static func stretch(_ seconds: Double) -> Double {
        1.0 + 0.10 * sin(5.7 * seconds + 0.5) + 0.06 * sin(11.3 * seconds + 1.1) + 0.04 * sin(19.1 * seconds + 3.0)
    }

    /// How strongly it shines, 0.68...1.
    static func glow(_ seconds: Double) -> Double {
        0.84 + 0.08 * sin(4.3 * seconds + 0.2) + 0.05 * sin(10.9 * seconds + 2.2) + 0.03 * sin(17.3 * seconds + 1.0)
    }

    static let lightColour = Color(red: 1.0, green: 0xA0 / 255.0, blue: 0x40 / 255.0)
    static let outerColour = Color(red: 1.0, green: 0x7A / 255.0, blue: 0x1A / 255.0)
    static let bodyColour = Color(red: 1.0, green: 0xB8 / 255.0, blue: 0x4D / 255.0)
    static let coreColour = Color(red: 1.0, green: 0xF3 / 255.0, blue: 0xC4 / 255.0)
}

/// What the active picture theme has the app draw between the background picture and the
/// screen's content: gently falling snow (`RunestoneTheme.snowfall`) and the flame of the
/// candle in the snow lantern (`RunestoneTheme.flame`). Draws nothing unless the theme asks
/// for it.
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
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var start = Date()

    var body: some View {
        if RunestoneTheme.snowfall || RunestoneTheme.flame {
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
            if RunestoneTheme.flame {
                Self.drawLanternFlame(ctx, size, seconds)      // first: the snow falls in front of the lantern
            }
            if RunestoneTheme.snowfall {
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

    /// The flame and the light it throws on the lantern round it, where the picture has the candle.
    private static func drawLanternFlame(_ ctx: GraphicsContext, _ size: CGSize, _ seconds: Double) {
        let s = RunestonePicture.scale(size.width, size.height)
        let bx = RunestonePicture.x(LanternFlame.x, size.width, size.height)
        let by = RunestonePicture.y(LanternFlame.y, size.width, size.height)
        let glow = LanternFlame.glow(seconds)
        let h = LanternFlame.height * s * LanternFlame.stretch(seconds)
        let w = LanternFlame.width * s
        let tip = LanternFlame.lean(seconds) * 0.22 * h
        let centre = CGPoint(x: bx, y: by - 0.45 * h)
        let reach = LanternFlame.light * s
        let light = Gradient(stops: [
            .init(color: LanternFlame.lightColour.opacity(0.34 * glow), location: 0),
            .init(color: LanternFlame.lightColour.opacity(0.12 * glow), location: 0.4),
            .init(color: LanternFlame.lightColour.opacity(0), location: 1),
        ])
        ctx.fill(Path(ellipseIn: CGRect(x: centre.x - reach, y: centre.y - reach, width: 2 * reach, height: 2 * reach)),
                 with: .radialGradient(light, center: centre, startRadius: 0, endRadius: reach))
        ctx.fill(teardrop(bx, by + 0.04 * h, w * 1.45, h * 1.14, tip * 1.1), with: .color(LanternFlame.outerColour.opacity(0.50 * glow)))
        ctx.fill(teardrop(bx, by, w, h, tip), with: .color(LanternFlame.bodyColour.opacity(0.95)))
        ctx.fill(teardrop(bx, by - 0.05 * h, w * 0.5, h * 0.55, tip * 0.45), with: .color(LanternFlame.coreColour))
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
}
