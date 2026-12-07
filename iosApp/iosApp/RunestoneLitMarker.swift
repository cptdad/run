import SwiftUI
import UIKit
import shared

// ---------------------------------------------------------------------------
// runestoneLitMarker — invisible test marker tracking whether the
// `runestone_bright_and_lit` background image is the one being shown.
// Emits a zero-size view whose accessibility identifier is
// `runestone_lit_active` when the lit image is being rendered,
// `runestone_lit_inactive` otherwise.
//
// Callers feed this from the *rendered* lit state (e.g. ContactListView's
// `litVisible`, not `appState.isRelayReachable`) so the marker would catch
// a regression where the boolean state is correct but the image layer
// fails to fade in.
// ---------------------------------------------------------------------------

// Per-protection-level runestone art. Each connection-state base name
// (runestone_dim / runestone_bright / runestone_bright_and_lit) comes in three
// tiers: plain (Casual), blue base ring (Private), full blue forcefield
// (Maximum) — the forcefield tiers replaced the old Ægishjálmr-projection
// max-level variants. `level` is the ProtectionLevel storage value from
// IosAppController.currentProtectionLevel().
func runestoneAsset(_ base: String, level: String) -> String {
    switch level {
    case "private": return base + "_ring"
    case "maximum": return base + "_forcefield"
    default: return base
    }
}

/// The runestone pictures of a theme: the look's file from the app bundle's `Runestone` folder with
/// each of the choice's picture layers drawn over it (same size, plain source-over). A look file
/// that is missing or cannot be decoded falls back to the default look; a missing layer file is
/// skipped. In plain mode there is no picture at all. Android sibling: RunestonePictures in RunestoneArt.kt.
enum RunestonePictures {
    private static let cache: NSCache<NSString, UIImage> = {
        let c = NSCache<NSString, UIImage>()
        c.countLimit = 6
        return c
    }()

    static func image(_ tile: String, choice: RunestoneChoice) -> UIImage {
        // Plain mode (PlainModeStore): EVERY runestone picture goes through here and none is
        // decoded; an empty image draws nothing. Views that observe the store re-ask on a flip.
        if PlainModeStore.shared.enabled { return UIImage() }
        let key = "\(choice.pictureKey)/\(tile)" as NSString
        if let hit = cache.object(forKey: key) { return hit }
        guard let base = load(RunestoneThemes.shared.lookPath(look: choice.look, tile: tile))
                ?? load(RunestoneThemes.shared.lookPath(look: RunestoneThemes.shared.DEFAULT_LOOK, tile: tile)) else {
            return UIImage()
        }
        let layers = choice.pictureLayers.compactMap {
            load(RunestoneThemes.shared.layerPath(layer: $0, look: choice.look, tile: tile))
        }
        let image: UIImage
        if layers.isEmpty {
            image = base
        } else {
            let format = UIGraphicsImageRendererFormat()
            format.scale = 1
            format.opaque = true
            image = UIGraphicsImageRenderer(size: base.size, format: format).image { _ in
                let rect = CGRect(origin: .zero, size: base.size)
                base.draw(in: rect)
                for layer in layers { layer.draw(in: rect) }
            }
        }
        cache.setObject(image, forKey: key)
        return image
    }

    private static func load(_ path: String) -> UIImage? {
        guard let root = Bundle.main.resourceURL else { return nil }
        return UIImage(contentsOfFile: root.appendingPathComponent("Runestone/" + path).path)
    }
}

@ViewBuilder
func runestoneLitMarker(active: Bool) -> some View {
    // 1×1 invisible Color so XCUITest surfaces the node — zero-sized views
    // are typically excluded from the accessibility tree.
    Color.clear
        .frame(width: 1, height: 1)
        .accessibilityIdentifier(active ? "runestone_lit_active" : "runestone_lit_inactive")
        .accessibilityElement()
}
