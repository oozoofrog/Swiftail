import SwiftailBase

public struct IPPacket: Sendable, Equatable {
    public enum TransportProtocol: Sendable, Equatable {
        case tcp, udp, sctp, icmpv4, icmpv6, tsmp
        case other(UInt8)
    }

    public enum ParseError: Error, Sendable, Equatable {
        case malformed, fragment, extensionHeader
    }

    public let bytes: [UInt8]
    public let source: IPAddress
    public let destination: IPAddress
    public let transportProtocol: TransportProtocol
    public let sourcePort: UInt16
    public let destinationPort: UInt16
    public let isTCPSYN: Bool

    let protocolNumber: UInt8
    let transportOffset: Int

    public init(parsing bytes: [UInt8]) throws(ParseError) {
        guard let header = IPHeader(parsing: bytes) else { throw .malformed }
        guard !header.isFragment else { throw .fragment }
        if !header.isIPv4, [0, 43, 50, 51, 60, 135, 139, 140].contains(header.protocolNumber) {
            throw .extensionHeader
        }

        let packet = Array(bytes[..<header.totalLength])
        let offset = header.headerLength
        let transportLength = packet.count - offset
        let isIPv4 = header.isIPv4

        var sourcePort: UInt16 = 0
        var destinationPort: UInt16 = 0
        var isTCPSYN = false
        let transportProtocol: TransportProtocol
        switch header.protocolNumber {
        case 6:
            guard transportLength >= 20 else { throw .malformed }
            let dataOffset = Int(packet[offset + 12] >> 4) * 4
            guard dataOffset >= 20, dataOffset <= transportLength else { throw .malformed }
            sourcePort = packet.bigEndianUInt16(at: offset)
            destinationPort = packet.bigEndianUInt16(at: offset + 2)
            isTCPSYN = packet[offset + 13] & 0x12 == 0x02
            transportProtocol = .tcp
        case 17:
            guard transportLength >= 8 else { throw .malformed }
            sourcePort = packet.bigEndianUInt16(at: offset)
            destinationPort = packet.bigEndianUInt16(at: offset + 2)
            transportProtocol = .udp
        case 132:
            guard transportLength >= 12 else { throw .malformed }
            sourcePort = packet.bigEndianUInt16(at: offset)
            destinationPort = packet.bigEndianUInt16(at: offset + 2)
            transportProtocol = .sctp
        case 1 where isIPv4, 58 where !isIPv4:
            guard transportLength >= 8 else { throw .malformed }
            transportProtocol = isIPv4 ? .icmpv4 : .icmpv6
        case 99:
            transportProtocol = .tsmp
        case 0, 255:
            throw .malformed
        case let number:
            transportProtocol = .other(number)
        }

        self.bytes = packet
        source = header.source
        destination = header.destination
        self.transportProtocol = transportProtocol
        self.sourcePort = sourcePort
        self.destinationPort = destinationPort
        self.isTCPSYN = isTCPSYN
        protocolNumber = header.protocolNumber
        transportOffset = offset
    }

    var icmpTypeAndCode: (type: UInt8, code: UInt8)? {
        switch transportProtocol {
        case .icmpv4, .icmpv6: (bytes[transportOffset], bytes[transportOffset + 1])
        default: nil
        }
    }
}
