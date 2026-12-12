import AppKit
// usage: render <in.svg> <out.png> <px> [padFraction]
let a = CommandLine.arguments
let img = NSImage(contentsOf: URL(fileURLWithPath: a[1]))!
let px = Int(a[3])!
let pad = a.count > 4 ? Double(a[4])! : 0
let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: px, pixelsHigh: px, bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
rep.size = NSSize(width: px, height: px)
NSGraphicsContext.saveGraphicsState()
NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
NSGraphicsContext.current!.imageInterpolation = .high
NSColor.clear.set(); NSRect(x: 0, y: 0, width: px, height: px).fill()
let inset = Double(px) * pad
img.draw(in: NSRect(x: inset, y: inset, width: Double(px) - 2*inset, height: Double(px) - 2*inset), from: .zero, operation: .sourceOver, fraction: 1)
NSGraphicsContext.restoreGraphicsState()
try! rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: a[2]))
