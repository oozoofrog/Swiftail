import SwiftailBase

enum ServiceIP {
    static let ipv4Text = "100.100.100.100"
    static let ipv6Text = "fd7a:115c:a1e0::53"
    static let ipv4 = IPAddress(ipv4Text)
    static let ipv6 = IPAddress(ipv6Text)

    static func contains(_ address: IPAddress) -> Bool {
        address == ipv4 || address == ipv6
    }
}

struct TransportChecksum: Sendable {
    let offset: Int
    let usesPseudoHeader: Bool
    let zeroBecomesAllOnes: Bool

    static let udp = TransportChecksum(offset: 6, usesPseudoHeader: true, zeroBecomesAllOnes: true)
    static let tcp = TransportChecksum(offset: 16, usesPseudoHeader: true, zeroBecomesAllOnes: false)
    static let icmpv4 = TransportChecksum(offset: 2, usesPseudoHeader: false, zeroBecomesAllOnes: false)
    static let icmpv6 = TransportChecksum(offset: 2, usesPseudoHeader: true, zeroBecomesAllOnes: false)

    func compute(over transport: [UInt8], source: [UInt8], destination: [UInt8], protocolNumber: UInt8) -> UInt16 {
        var checksum = InternetChecksum()
        if usesPseudoHeader {
            checksum.addPseudoHeader(
                source: source, destination: destination, protocolNumber: protocolNumber, length: transport.count)
        }
        checksum.add(transport)
        let sum = checksum.value
        return sum == 0 && zeroBecomesAllOnes ? 0xFFFF : sum
    }
}

enum ServiceIPReply {
    static let hopLimit: UInt8 = 64

    static func udp(payload: [UInt8], inReplyTo datagram: IPPacket) -> [UInt8]? {
        guard datagram.transportProtocol == .udp else { return nil }
        let length = 8 + payload.count
        guard length <= Int(UInt16.max) else { return nil }
        let transport = datagram.destinationPort.bigEndianBytes + datagram.sourcePort.bigEndianBytes
            + UInt16(length).bigEndianBytes + [0, 0] + payload
        return reply(to: datagram, protocolNumber: 17, transport: transport, checksum: .udp)
    }

    static func icmpEchoReply(inReplyTo request: IPPacket) -> [UInt8]? {
        guard let (type, code) = request.icmpTypeAndCode, code == 0 else { return nil }
        let isIPv4 = request.transportProtocol == .icmpv4
        guard type == (isIPv4 ? 8 : 128) else { return nil }
        let transport: [UInt8] = [isIPv4 ? 0 : 129, 0, 0, 0] + request.bytes[(request.transportOffset + 4)...]
        return reply(to: request, protocolNumber: isIPv4 ? 1 : 58, transport: transport, checksum: isIPv4 ? .icmpv4 : .icmpv6)
    }

    static func tcpReset(inReplyTo segment: IPPacket) -> [UInt8]? {
        guard segment.transportProtocol == .tcp else { return nil }
        let bytes = segment.bytes
        let offset = segment.transportOffset
        let flags = bytes[offset + 13]
        guard flags & 0x04 == 0 else { return nil }

        let sequence: UInt32
        let acknowledgement: UInt32
        let replyFlags: UInt8
        if flags & 0x10 != 0 {
            sequence = bytes.bigEndianUInt32(at: offset + 8)
            acknowledgement = 0
            replyFlags = 0x04
        } else {
            let headerLength = Int(bytes[offset + 12] >> 4) * 4
            let payloadLength = bytes.count - offset - headerLength
            let flagLength = (flags & 0x02 != 0 ? 1 : 0) + (flags & 0x01 != 0 ? 1 : 0)
            sequence = 0
            acknowledgement = bytes.bigEndianUInt32(at: offset + 4) &+ UInt32(truncatingIfNeeded: payloadLength + flagLength)
            replyFlags = 0x14
        }

        let transport = segment.destinationPort.bigEndianBytes + segment.sourcePort.bigEndianBytes
            + sequence.bigEndianBytes + acknowledgement.bigEndianBytes + [0x50, replyFlags, 0, 0, 0, 0, 0, 0]
        return reply(to: segment, protocolNumber: 6, transport: transport, checksum: .tcp)
    }

    static func reply(to request: IPPacket, protocolNumber: UInt8, transport: [UInt8], checksum: TransportChecksum) -> [UInt8]? {
        let isIPv4 = request.source.isIPv4
        let identification = isIPv4 ? ~request.bytes.bigEndianUInt16(at: 4) : 0
        let flowLabel = isIPv4 ? 0 : ~request.bytes.bigEndianUInt32(at: 0) & 0x000F_FFFF
        guard let header = IPHeader.makeHeader(
            source: request.destination, destination: request.source, protocolNumber: protocolNumber,
            payloadLength: transport.count, hopLimit: hopLimit,
            ipv4Identification: identification, ipv6FlowLabel: flowLabel
        ) else { return nil }
        var transport = transport
        let sum = checksum.compute(
            over: transport, source: request.destination.bytes, destination: request.source.bytes, protocolNumber: protocolNumber)
        transport.replaceBigEndian(sum, at: checksum.offset)
        return header + transport
    }
}
