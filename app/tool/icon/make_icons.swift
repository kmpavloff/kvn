// Generates the app icons from a glyph in assets/icon/<design>.svg:
//
//   swift tool/icon/make_icons.swift [design] [--previews DIR]
//
// (from app/; design defaults to the one in assets/icon/DESIGN). Writes
//
// - Android: the adaptive icon (background colour, foreground and
//   monochrome layers as vector drawables, round variant), legacy PNGs
//   for API 24-25 in every density, the notification icon ic_stat_kvn and
//   the splash icon;
// - macOS: Runner/Assets.xcassets/AppIcon.appiconset, 16-1024 px, a
//   rounded tile with margins and a shadow, as macOS icons are drawn;
// - with --previews: <design>-512.png, <design>-android-512.png and
//   <design>-strip.png (48/72/96 px on light and dark backgrounds) in DIR.
//
// Needs only macOS (AppKit draws SVG); nothing is downloaded. The glyph
// SVG may contain only <path> elements: filled (fill-rule may be evenodd)
// or stroked (fill="none", stroke-width, stroke-linecap, stroke-linejoin);
// their colours are ignored and set here.
import AppKit
import Foundation

// MARK: - Colours (lib/ui/theme.dart, palette "calm")

let primary = "#2D5DA1" // KvnPalette.light.primary: the icon's background
let tileTop = "#3B6EB6" // macOS tile gradient
let tileBottom = "#24508F"
let glyphColor = "#FFFFFF"
let lightBackground = "#F2F4F7" // KvnPalette.light.background
let darkBackground = "#0F141A" // KvnPalette.dark.background
// Android 13+ themed icons in a blue wallpaper theme (for the previews
// only; the launcher picks the real colours).
let themedLight = ("#D4E3F9", "#1C3D6E")
let themedDark = ("#1F3453", "#D4E3F9")

// MARK: - Arguments

let fm = FileManager.default
let appDir = URL(fileURLWithPath: fm.currentDirectoryPath)
guard fm.fileExists(atPath: appDir.appendingPathComponent("pubspec.yaml").path) else {
    fatalError("run from app/")
}
var args = Array(CommandLine.arguments.dropFirst())
var previewDir: URL?
if let i = args.firstIndex(of: "--previews"), i + 1 < args.count {
    previewDir = URL(fileURLWithPath: args[i + 1])
    args.removeSubrange(i...(i + 1))
}
let iconDir = appDir.appendingPathComponent("assets/icon")
let design = args.first ?? (try! String(contentsOf: iconDir.appendingPathComponent("DESIGN"), encoding: .utf8))
    .trimmingCharacters(in: .whitespacesAndNewlines)
let source = iconDir.appendingPathComponent("\(design).svg")

// MARK: - The glyph

struct GlyphPath {
    var d: String
    var stroked: Bool
    var evenOdd: Bool
    var strokeWidth: String
    var lineCap: String
    var lineJoin: String
}

final class GlyphParser: NSObject, XMLParserDelegate {
    var paths: [GlyphPath] = []
    var viewBox = ""

    func parser(_ parser: XMLParser, didStartElement name: String, namespaceURI: String?, qualifiedName: String?,
                attributes a: [String: String] = [:]) {
        switch name {
        case "svg":
            viewBox = a["viewBox"] ?? ""
        case "path":
            paths.append(GlyphPath(
                d: a["d"] ?? "",
                stroked: a["fill"] == "none",
                evenOdd: a["fill-rule"] == "evenodd",
                strokeWidth: a["stroke-width"] ?? "1",
                lineCap: a["stroke-linecap"] ?? "butt",
                lineJoin: a["stroke-linejoin"] ?? "miter"))
        default:
            fatalError("\(source.path): only <svg> and <path> are supported, found <\(name)>")
        }
    }
}

let parser = XMLParser(contentsOf: source)!
let glyph = GlyphParser()
parser.delegate = glyph
guard parser.parse(), glyph.viewBox == "0 0 108 108", !glyph.paths.isEmpty else {
    fatalError("\(source.path): expected paths on a 0 0 108 108 canvas")
}

/// The glyph as SVG elements in one colour.
func glyphSVG(_ color: String) -> String {
    glyph.paths.map { p in
        if p.stroked {
            return "<path fill=\"none\" stroke=\"\(color)\" stroke-width=\"\(p.strokeWidth)\" stroke-linecap=\"\(p.lineCap)\" stroke-linejoin=\"\(p.lineJoin)\" d=\"\(p.d)\"/>"
        }
        return "<path fill=\"\(color)\"\(p.evenOdd ? " fill-rule=\"evenodd\"" : "") d=\"\(p.d)\"/>"
    }.joined(separator: "\n")
}

/// The glyph as vector drawable <path> elements in one colour.
func glyphVector(_ color: String, indent: String) -> String {
    let argb = "#FF" + color.dropFirst()
    return glyph.paths.map { p in
        var a = ["android:pathData=\"\(p.d)\""]
        if p.stroked {
            a += ["android:strokeColor=\"\(argb)\"", "android:strokeWidth=\"\(p.strokeWidth)\"",
                  "android:strokeLineCap=\"\(p.lineCap)\"", "android:strokeLineJoin=\"\(p.lineJoin)\""]
        } else {
            a.append("android:fillColor=\"\(argb)\"")
            if p.evenOdd { a.append("android:fillType=\"evenOdd\"") }
        }
        return indent + "<path\n" + a.map { indent + "    " + $0 }.joined(separator: "\n") + " />"
    }.joined(separator: "\n")
}

/// The glyph moved from the 108 canvas: scaled by s around the centre,
/// the centre put at (cx, cy).
func placed(_ inner: String, s: Double, cx: Double, cy: Double) -> String {
    "<g transform=\"translate(\(cx) \(cy)) scale(\(s)) translate(-54 -54)\">\(inner)</g>"
}

// MARK: - Icon pictures (SVG)

func svgDoc(_ w: Double, _ h: Double, _ body: String) -> String {
    "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 \(w) \(h)\" width=\"\(w)\" height=\"\(h)\">\(body)</svg>"
}

/// An Android launcher icon of size n at (x, y): the adaptive icon's
/// visible 72x72 middle in a circle (round) or a rounded square.
func androidIcon(x: Double, y: Double, n: Double, round: Bool, bg: String = primary, fg: String = glyphColor) -> String {
    let s = n / 72
    let shape = round
        ? "<circle cx=\"\(x + n / 2)\" cy=\"\(y + n / 2)\" r=\"\(n / 2)\" fill=\"\(bg)\"/>"
        : "<rect x=\"\(x)\" y=\"\(y)\" width=\"\(n)\" height=\"\(n)\" rx=\"\(n * 0.22)\" fill=\"\(bg)\"/>"
    return shape + placed(glyphSVG(fg), s: s, cx: x + n / 2, cy: y + n / 2)
}

/// The macOS tile of size n at (x, y): a rounded square (824 of 1024,
/// corner 185) with the glyph; the shadow is drawn separately.
func macTile(x: Double, y: Double, n: Double, id: String) -> String {
    let k = n / 1024
    let defs = "<defs><linearGradient id=\"\(id)\" x1=\"0\" y1=\"0\" x2=\"0\" y2=\"1\"><stop offset=\"0\" stop-color=\"\(tileTop)\"/><stop offset=\"1\" stop-color=\"\(tileBottom)\"/></linearGradient></defs>"
    let tile = "<rect x=\"\(x + 100 * k)\" y=\"\(y + 100 * k)\" width=\"\(824 * k)\" height=\"\(824 * k)\" rx=\"\(185 * k)\" fill=\"url(#\(id))\"/>"
    return defs + tile + placed(glyphSVG(glyphColor), s: 9.4 * k, cx: x + n / 2, cy: y + n / 2)
}

// MARK: - Rendering

let tmp = fm.temporaryDirectory.appendingPathComponent("kvn-icon-\(getpid())")
try! fm.createDirectory(at: tmp, withIntermediateDirectories: true)
defer { try? fm.removeItem(at: tmp) }
var tmpCount = 0

/// Draws an SVG document into a w x h PNG (pixels).
func render(_ svg: String, w: Int, h: Int, to url: URL, shadow: NSShadow? = nil) {
    tmpCount += 1
    let file = tmp.appendingPathComponent("\(tmpCount).svg")
    try! svg.write(to: file, atomically: true, encoding: .utf8)
    guard let img = NSImage(contentsOf: file) else { fatalError("AppKit cannot read the SVG") }
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: w, pixelsHigh: h, bitsPerSample: 8,
                               samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                               colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    rep.size = NSSize(width: w, height: h)
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    NSGraphicsContext.current?.imageInterpolation = .high
    shadow?.set()
    img.draw(in: NSRect(x: 0, y: 0, width: w, height: h))
    NSGraphicsContext.restoreGraphicsState()
    let out = rep.retagging(with: .sRGB) ?? rep
    try! fm.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
    try! out.representation(using: .png, properties: [:])!.write(to: url)
}

func macShadow(_ n: Double) -> NSShadow {
    let s = NSShadow()
    s.shadowOffset = NSSize(width: 0, height: -n * 0.012)
    s.shadowBlurRadius = n * 0.022
    s.shadowColor = NSColor.black.withAlphaComponent(0.3)
    return s
}

func write(_ text: String, _ path: String) {
    let url = appDir.appendingPathComponent(path)
    try! fm.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
    try! text.write(to: url, atomically: true, encoding: .utf8)
}

let generated = "Generated by tool/icon/make_icons.swift from assets/icon/\(design).svg; do not edit."

// MARK: - Android

let res = "android/app/src/main/res"

func vector(_ comment: String, size: String, viewport: Int, body: String) -> String {
    """
    <?xml version="1.0" encoding="utf-8"?>
    <!-- \(comment)
         \(generated) -->
    <vector xmlns:android="http://schemas.android.com/apk/res/android"
        android:width="\(size)"
        android:height="\(size)"
        android:viewportWidth="\(viewport)"
        android:viewportHeight="\(viewport)">
    \(body)
    </vector>

    """
}

/// The glyph in a group: scaled by s around the 108 canvas' centre, then
/// centred at c.
func group(_ s: Double, _ c: Double, _ color: String) -> String {
    func f(_ v: Double) -> String { String(format: "%.4g", v) }
    let t = c - 54 * s
    return """
        <group
            android:scaleX="\(f(s))"
            android:scaleY="\(f(s))"
            android:translateX="\(f(t))"
            android:translateY="\(f(t))">
    \(glyphVector(color, indent: "        "))
        </group>
    """
}

write(vector("Foreground of the adaptive launcher icon.", size: "108dp", viewport: 108,
             body: glyphVector(glyphColor, indent: "    ")), "\(res)/drawable/ic_launcher_foreground.xml")
write(vector("Monochrome layer of the adaptive launcher icon (Android 13+ themed icons; the launcher tints it).",
             size: "108dp", viewport: 108, body: glyphVector("#000000", indent: "    ")),
      "\(res)/drawable/ic_launcher_monochrome.xml")
// The notification icon: the glyph in the 20dp middle of a 24dp square
// (white on transparent, as Android requires).
let noteScale = 0.4
write(vector("Small notification icon (the VPN's notifications): the app's glyph in white.",
             size: "24dp", viewport: 24, body: group(noteScale, 12, "#FFFFFF")),
      "\(res)/drawable/ic_stat_kvn.xml")
// The splash icon (Android 12+: windowSplashScreenAnimatedIcon, drawn in
// a 192dp circle of a 288dp square; older: centred on launch_background).
write(vector("Splash screen icon: the launcher icon's disc with the glyph.", size: "288dp", viewport: 288,
             body: """
                 <path
                     android:fillColor="#FF\(primary.dropFirst())"
                     android:pathData="M144,64a80,80 0,1 1,0 160a80,80 0,1 1,0 -160z" />
             \(group(160.0 / 72, 144, glyphColor))
             """), "\(res)/drawable/splash_icon.xml")
for name in ["ic_launcher", "ic_launcher_round"] {
    write("""
        <?xml version="1.0" encoding="utf-8"?>
        <!-- \(generated) -->
        <adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">
            <background android:drawable="@color/ic_launcher_background" />
            <foreground android:drawable="@drawable/ic_launcher_foreground" />
            <monochrome android:drawable="@drawable/ic_launcher_monochrome" />
        </adaptive-icon>

        """, "\(res)/mipmap-anydpi-v26/\(name).xml")
}
write("""
    <?xml version="1.0" encoding="utf-8"?>
    <!-- \(generated) -->
    <resources>
        <color name="ic_launcher_background">\(primary)</color>
    </resources>

    """, "\(res)/values/ic_launcher_background.xml")
// Legacy icons (API 24-25): 48dp with a 2dp margin.
for (dpi, scale) in [("mdpi", 1.0), ("hdpi", 1.5), ("xhdpi", 2.0), ("xxhdpi", 3.0), ("xxxhdpi", 4.0)] {
    let n = 48 * scale, m = 2 * scale
    for round in [false, true] {
        let svg = svgDoc(n, n, androidIcon(x: m, y: m, n: n - 2 * m, round: round))
        render(svg, w: Int(n), h: Int(n),
               to: appDir.appendingPathComponent("\(res)/mipmap-\(dpi)/ic_launcher\(round ? "_round" : "").png"))
    }
}

// MARK: - macOS

for n in [16, 32, 64, 128, 256, 512, 1024] {
    let d = Double(n)
    render(svgDoc(d, d, macTile(x: 0, y: 0, n: d, id: "g")), w: n, h: n,
           to: appDir.appendingPathComponent("macos/Runner/Assets.xcassets/AppIcon.appiconset/app_icon_\(n).png"),
           shadow: n >= 64 ? macShadow(d) : nil)
}

// MARK: - Previews

if let dir = previewDir {
    render(svgDoc(512, 512, macTile(x: 0, y: 0, n: 512, id: "g")), w: 512, h: 512,
           to: dir.appendingPathComponent("\(design)-512.png"), shadow: macShadow(512))
    render(svgDoc(512, 512, androidIcon(x: 0, y: 0, n: 512, round: true)), w: 512, h: 512,
           to: dir.appendingPathComponent("\(design)-android-512.png"))

    // Rows: light, dark. Groups: Android round, Android rounded square,
    // macOS tile, themed (monochrome), notification icon (24, 48).
    let sizes: [Double] = [48, 72, 96]
    let gap = 16.0, pad = 24.0, rowH = 96 + 2 * pad
    var body = ""
    var width = 0.0
    for (row, (bg, themed, note)) in [(lightBackground, themedLight, "#1C2430"),
                                      (darkBackground, themedDark, "#FFFFFF")].enumerated() {
        let y0 = Double(row) * rowH
        var x = pad
        var items = ""
        func place(_ n: Double, _ draw: (Double, Double) -> String) {
            items += draw(x, y0 + pad + (96 - n) / 2)
            x += n + gap
        }
        for n in sizes { place(n) { androidIcon(x: $0, y: $1, n: n, round: true) } }
        x += gap * 2
        for n in sizes { place(n) { androidIcon(x: $0, y: $1, n: n, round: false) } }
        x += gap * 2
        for n in sizes {
            // The tile's visible square (824 of 1024) where the others are.
            place(n) { macTile(x: $0 - 100 * n / 824, y: $1 - 100 * n / 824, n: n * 1024 / 824, id: "t\(row)\(Int(n))") }
        }
        x += gap * 2
        for n in sizes { place(n) { androidIcon(x: $0, y: $1, n: n, round: true, bg: themed.0, fg: themed.1) } }
        x += gap * 2
        for n in [24.0, 48.0] {
            place(n) { placed(glyphSVG(note), s: noteScale * n / 24, cx: $0 + n / 2, cy: $1 + n / 2) }
        }
        width = max(width, x + pad - gap)
        body += "<rect x=\"0\" y=\"\(y0)\" width=\"10000\" height=\"\(rowH)\" fill=\"\(bg)\"/>" + items
    }
    render(svgDoc(width, 2 * rowH, body), w: Int(width), h: Int(2 * rowH),
           to: dir.appendingPathComponent("\(design)-strip.png"))
}

print("icons: \(design)")
