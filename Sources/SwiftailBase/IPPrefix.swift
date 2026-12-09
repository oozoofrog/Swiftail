public struct IPPrefix: Hashable, Sendable, LosslessStringConvertible {
    public let address: IPAddress
    public let length: Int

    public init?(address: IPAddress, length: Int) {
        guard (0...address.bytes.count * 8).contains(length),
              let masked = IPAddress(bytes: Self.mask(address.bytes, length: length))
        else { return nil }
        self.address = masked
        self.length = length
    }

    public init?(_ description: String) {
        let parts = description.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2,
              let address = IPAddress(String(parts[0])),
              let length = Self.parseLength(parts[1])
        else { return nil }
        self.init(address: address, length: length)
    }

    package var isSingleAddress: Bool {
        length == address.bytes.count * 8
    }

    public func contains(_ other: IPAddress) -> Bool {
        other.isIPv4 == address.isIPv4 && Self.mask(other.bytes, length: length) == address.bytes
    }

    public var description: String { "\(address)/\(length)" }

    private static func mask(_ bytes: [UInt8], length: Int) -> [UInt8] {
        bytes.enumerated().map { index, byte in
            let keptBits = min(max(length - index * 8, 0), 8)
            return byte & UInt8(truncatingIfNeeded: 0xFF00 >> keptBits)
        }
    }

    private static func parseLength(_ text: Substring) -> Int? {
        guard (1...3).contains(text.count),
              text.allSatisfy({ ("0"..."9").contains($0) }),
              text == "0" || !text.hasPrefix("0")
        else { return nil }
        return Int(text)
    }
}
