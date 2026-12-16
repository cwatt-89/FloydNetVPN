// Renders the FloydNet VPN icon in the FloydNet Terminal style, matching the suite:
// black ground, hairline frame, stretched Times New Roman "V" with the accent period
// over a tunnel: two endpoints joined by a bright link through a hairline pipe.
import AppKit

let size: CGFloat = 1024
let out = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "icon_1024.png"
func hex(_ v: UInt32) -> NSColor {
    NSColor(srgbRed: CGFloat((v >> 16) & 0xFF) / 255, green: CGFloat((v >> 8) & 0xFF) / 255, blue: CGFloat(v & 0xFF) / 255, alpha: 1)
}

let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(size), pixelsHigh: Int(size), bitsPerSample: 8,
                           samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
                           bytesPerRow: 0, bitsPerPixel: 0)!
NSGraphicsContext.saveGraphicsState()
NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
let ctx = NSGraphicsContext.current!.cgContext

let plate = NSRect(x: 100, y: 100, width: 824, height: 824)
hex(0x000000).setFill()
NSBezierPath(roundedRect: plate, xRadius: 185, yRadius: 185).fill()

let frame = plate.insetBy(dx: 96, dy: 96)
hex(0x2A2A2A).setStroke()
let fp = NSBezierPath(rect: frame)
fp.lineWidth = 6
fp.stroke()

// Stretched serif "P" with the accent period.
let font = NSFont(name: "TimesNewRomanPSMT", size: 230) ?? NSFont.systemFont(ofSize: 230)
let str = NSMutableAttributedString(string: "V", attributes: [.font: font, .foregroundColor: hex(0xF2F2F2)])
str.append(NSAttributedString(string: ".", attributes: [.font: font, .foregroundColor: hex(0x17D97A)]))
ctx.saveGState()
ctx.translateBy(x: frame.minX + 50, y: frame.minY + 300)
ctx.scaleBy(x: 1, y: 1.55)
str.draw(at: .zero)
ctx.restoreGState()

// Tunnel: hairline pipe, a node at each end, a bright link between them.
let left = frame.minX + 56, right = frame.maxX - 56
let pipe = NSRect(x: left + 70, y: frame.minY + 135, width: right - left - 140, height: 60)
hex(0x444444).setStroke()
let pp = NSBezierPath(rect: pipe); pp.lineWidth = 6; pp.stroke()
hex(0x3DFFA0).setFill()
NSRect(x: pipe.minX, y: pipe.midY - 7, width: pipe.width, height: 14).fill()
hex(0xF2F2F2).setFill()
NSRect(x: left, y: pipe.midY - 45, width: 90, height: 90).fill()
hex(0x17D97A).setFill()
NSRect(x: right - 90, y: pipe.midY - 45, width: 90, height: 90).fill()

NSGraphicsContext.restoreGraphicsState()
try! rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: out))
print("wrote \(out)")
