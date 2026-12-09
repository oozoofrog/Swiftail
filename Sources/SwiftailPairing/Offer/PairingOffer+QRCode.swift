import CoreGraphics
import CoreImage
import CoreImage.CIFilterBuiltins
import Foundation

extension PairingOffer {
    static let quietZoneModules = 4

    public func qrCode(base: URL) -> CGImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(url(base: base).absoluteString.utf8)
        filter.correctionLevel = "M"
        let context = CIContext(options: [.useSoftwareRenderer: true])
        guard let output = filter.outputImage,
              let rendered = context.createCGImage(
                  output, from: output.extent, format: .L8, colorSpace: CGColorSpaceCreateDeviceGray()),
              let symbol = QRSymbol(rendered)
        else { return nil }
        return symbol.image(quietZone: Self.quietZoneModules)
    }
}

struct QRSymbol {
    let side: Int
    let modules: [Bool]

    init?(_ image: CGImage) {
        guard image.bitsPerComponent == 8, image.bitsPerPixel == 8, let data = image.dataProvider?.data as Data?,
              data.count >= image.bytesPerRow * (image.height - 1) + image.width
        else { return nil }
        let isDark = { (x: Int, y: Int) in data[data.startIndex + y * image.bytesPerRow + x] < 128 }
        let rows = (0..<image.height).filter { y in (0..<image.width).contains { isDark($0, y) } }
        let columns = (0..<image.width).filter { x in (0..<image.height).contains { isDark(x, $0) } }
        guard let top = rows.first, let bottom = rows.last, let left = columns.first, let right = columns.last,
              bottom - top == right - left
        else { return nil }
        side = bottom - top + 1
        modules = (top...bottom).flatMap { y in (left...right).map { isDark($0, y) } }
    }

    func image(quietZone: Int) -> CGImage? {
        let size = side + 2 * quietZone
        var pixels = [UInt8](repeating: 0xFF, count: size * size)
        for (index, isDark) in modules.enumerated() where isDark {
            pixels[(index / side + quietZone) * size + index % side + quietZone] = 0
        }
        guard let provider = CGDataProvider(data: Data(pixels) as CFData) else { return nil }
        return CGImage(
            width: size, height: size, bitsPerComponent: 8, bitsPerPixel: 8, bytesPerRow: size,
            space: CGColorSpaceCreateDeviceGray(), bitmapInfo: CGBitmapInfo(rawValue: CGImageAlphaInfo.none.rawValue),
            provider: provider, decode: nil, shouldInterpolate: false, intent: .defaultIntent)
    }
}
