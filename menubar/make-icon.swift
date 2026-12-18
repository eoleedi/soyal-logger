// Regenerate menubar/AppIcon.icns: swiftc -o /tmp/mkicon menubar/make-icon.swift && mkdir -p /tmp/AppIcon.iconset && /tmp/mkicon /tmp/AppIcon.iconset && iconutil -c icns -o menubar/AppIcon.icns /tmp/AppIcon.iconset
import AppKit
// Draws the app icon: white fingerprint (SF Symbol touchid) on a green macOS-style rounded square.
let out = CommandLine.arguments[1]
let sizes: [(String, Int)] = [("16x16",16),("16x16@2x",32),("32x32",32),("32x32@2x",64),("128x128",128),
                              ("128x128@2x",256),("256x256",256),("256x256@2x",512),("512x512",512),("512x512@2x",1024)]
for (name, px) in sizes {
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: px, pixelsHigh: px, bitsPerSample: 8,
                               samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
                               bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    let s = CGFloat(px), inset = s * 0.1, r = NSRect(x: inset, y: inset, width: s - 2*inset, height: s - 2*inset)
    let path = NSBezierPath(roundedRect: r, xRadius: r.width * 0.225, yRadius: r.width * 0.225)
    NSGradient(starting: NSColor(calibratedRed: 0.20, green: 0.78, blue: 0.45, alpha: 1),
               ending: NSColor(calibratedRed: 0.05, green: 0.55, blue: 0.35, alpha: 1))!.draw(in: path, angle: -90)
    let cfg = NSImage.SymbolConfiguration(pointSize: r.width * 0.55, weight: .regular)
        .applying(.init(paletteColors: [.white]))
    let sym = NSImage(systemSymbolName: "touchid", accessibilityDescription: nil)!.withSymbolConfiguration(cfg)!
    let sz = sym.size, d = NSRect(x: (s - sz.width)/2, y: (s - sz.height)/2, width: sz.width, height: sz.height)
    sym.draw(in: d)
    NSGraphicsContext.restoreGraphicsState()
    try! rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: "\(out)/icon_\(name).png"))
}
