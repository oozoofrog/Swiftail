import Foundation
import Network

public struct IPAddress: Hashable, Sendable, LosslessStringConvertible {
    public let bytes: [UInt8]

    public init?(_ description: String) {
        guard description.utf8.allSatisfy({ $0 == UInt8(ascii: ":") || $0 == UInt8(ascii: ".") || Character(UnicodeScalar($0)).isHexDigit }) else {
            return nil
        }
        if let v4 = IPv4Address(description) {
            bytes = Array(v4.rawValue)
            guard Self.dottedDecimal(bytes) == description else { return nil }
        } else if let v6 = IPv6Address(description), Self.hasDottedDecimalTail(description),
                  description.split(separator: ":").allSatisfy({ $0.count <= 4 || $0.contains(".") }) {
            bytes = Array(v6.rawValue)
        } else {
            return nil
        }
    }

    public init?(bytes: some Collection<UInt8>) {
        let bytes = Array(bytes)
        guard bytes.count == 4 || bytes.count == 16 else { return nil }
        self.bytes = bytes
    }

    public var isIPv4: Bool { bytes.count == 4 }

    private static let ipv4MappedPrefix: [UInt8] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF]

    package var isIPv4Mapped: Bool {
        bytes.count == 16 && bytes.starts(with: Self.ipv4MappedPrefix)
    }

    package var unmapped: IPAddress {
        isIPv4Mapped ? (IPAddress(bytes: bytes.dropFirst(12)) ?? self) : self
    }

    package var mappedIPv6Bytes: [UInt8] {
        isIPv4 ? Self.ipv4MappedPrefix + bytes : bytes
    }

    package var isTailscaleAddress: Bool {
        if isIPv4 {
            let inCGNAT = bytes[0] == 100 && bytes[1] & 0xC0 == 64
            let inChromeOSRange = bytes[0] == 100 && bytes[1] == 115 && bytes[2] & 0xFE == 92
            return inCGNAT && !inChromeOSRange
        }
        return bytes.starts(with: [0xFD, 0x7A, 0x11, 0x5C, 0xA1, 0xE0])
    }

    public var description: String {
        if isIPv4 {
            return Self.dottedDecimal(bytes)
        }
        return IPv6Address(Data(bytes)).map { "\($0)" } ?? bytes.hex
    }

    private static func hasDottedDecimalTail(_ text: String) -> Bool {
        guard let tail = text.split(separator: ":").last, tail.contains(".") else { return true }
        return IPAddress(String(tail))?.isIPv4 == true
    }

    private static func dottedDecimal(_ bytes: [UInt8]) -> String {
        bytes.map(String.init).joined(separator: ".")
    }
}
