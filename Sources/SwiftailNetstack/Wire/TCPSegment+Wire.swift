import SwiftailBase

extension TCPSegment {
    package static func sackOptionLength(blockCount: Int) -> Int {
        blockCount == 0 ? 0 : 4 + 8 * blockCount
    }

    package init(parsingIPPacket bytes: [UInt8]) throws(ParseError) {
        guard let ip = IPHeader(parsing: bytes) else { throw .malformed }
        guard ip.protocolNumber == 6 else { throw .notTCP }
        if ip.isIPv4 {
            guard !ip.isFragment else { throw .malformed }
            guard InternetChecksum.checksum(of: bytes[..<ip.headerLength]) == 0 else { throw .badChecksum }
        }

        let segment = bytes[ip.headerLength..<ip.totalLength]
        guard segment.count >= 20 else { throw .malformed }
        let headerLength = Int(segment[segment.startIndex + 12] >> 4) * 4
        guard headerLength >= 20, headerLength <= segment.count else { throw .malformed }

        var checksum = InternetChecksum()
        checksum.addPseudoHeader(
            source: ip.source.bytes, destination: ip.destination.bytes, protocolNumber: 6, length: segment.count)
        checksum.add(segment)
        guard checksum.value == 0 else { throw .badChecksum }

        let flags = Flags(rawValue: segment[segment.startIndex + 13] & 0x1F)
        let options = try Options(
            parsing: segment[(segment.startIndex + 20)..<(segment.startIndex + headerLength)])
        let isSYN = flags.contains(.syn)
        let defaultMSS: UInt16 = ip.isIPv4 ? 536 : 1220

        self.init(
            source: IPEndpoint(address: ip.source, port: segment.bigEndianUInt16(at: 0)),
            destination: IPEndpoint(address: ip.destination, port: segment.bigEndianUInt16(at: 2)),
            sequenceNumber: SequenceNumber(segment.bigEndianUInt32(at: 4)),
            acknowledgmentNumber: SequenceNumber(segment.bigEndianUInt32(at: 8)),
            flags: flags,
            window: segment.bigEndianUInt16(at: 14),
            maximumSegmentSize: isSYN ? options.maximumSegmentSize.map { $0 == 0 ? defaultMSS : $0 } : nil,
            windowScale: isSYN ? options.windowScale.map { min($0, 14) } : nil,
            sackPermitted: isSYN && options.sackPermitted,
            sackBlocks: isSYN ? [] : options.sackBlocks,
            payload: Array(segment[(segment.startIndex + headerLength)...])
        )
    }

    package func ipPacket(hopLimit: UInt8 = 64) -> [UInt8]? {
        let isSynchronize = flags.contains(.syn)
        guard isSynchronize || sackBlocks.count <= Self.maximumSACKBlockCount else { return nil }
        let optionsLength = isSynchronize
            ? (maximumSegmentSize == nil ? 0 : 4) + (sackPermitted ? 4 : 0) + (windowScale == nil ? 0 : 4)
            : Self.sackOptionLength(blockCount: sackBlocks.count)
        let segmentLength = 20 + optionsLength + payload.count
        guard let ipHeader = IPHeader.makeHeader(
            source: source.address, destination: destination.address, protocolNumber: 6,
            payloadLength: segmentLength, hopLimit: hopLimit, ipv4FlagsAndOffset: 0x4000
        ) else { return nil }

        var packet = ipHeader
        packet.reserveCapacity(ipHeader.count + segmentLength)
        packet.appendBigEndian(source.port)
        packet.appendBigEndian(destination.port)
        packet.appendBigEndian(sequenceNumber.rawValue)
        packet.appendBigEndian(acknowledgmentNumber.rawValue)
        packet.append(UInt8((20 + optionsLength) / 4) << 4)
        packet.append(flags.rawValue)
        packet.appendBigEndian(window)
        packet += [0, 0, 0, 0]
        if isSynchronize {
            if let maximumSegmentSize { packet += [2, 4] + maximumSegmentSize.bigEndianBytes }
            if sackPermitted { packet += [1, 1, 4, 2] }
            if let windowScale { packet += [1, 3, 3, windowScale] }
        } else if !sackBlocks.isEmpty {
            packet += [1, 1, 5, UInt8(2 + 8 * sackBlocks.count)]
            for block in sackBlocks {
                packet.appendBigEndian(block.leftEdge.rawValue)
                packet.appendBigEndian(block.rightEdge.rawValue)
            }
        }
        packet += payload

        var checksum = InternetChecksum()
        checksum.addPseudoHeader(
            source: source.address.bytes, destination: destination.address.bytes, protocolNumber: 6, length: segmentLength)
        checksum.add(packet[ipHeader.count...])
        packet.replaceBigEndian(checksum.value, at: ipHeader.count + 16)
        return packet
    }

    private struct Options {
        var maximumSegmentSize: UInt16?
        var windowScale: UInt8?
        var sackPermitted = false
        var sackBlocks: [SACKBlock] = []

        init(parsing region: ArraySlice<UInt8>) throws(ParseError) {
            var index = region.startIndex
            while index < region.endIndex {
                switch region[index] {
                case 0: return
                case 1: index += 1
                case let kind:
                    guard index + 1 < region.endIndex else { throw .malformed }
                    let length = Int(region[index + 1])
                    guard length >= 2, length <= region.endIndex - index else { throw .malformed }
                    let rel = index - region.startIndex
                    switch (kind, length) {
                    case (2, 4): maximumSegmentSize = region.bigEndianUInt16(at: rel + 2)
                    case (3, 3): windowScale = region[index + 2]
                    case (4, 2): sackPermitted = true
                    case (5, let length) where length > 2 && (length - 2).isMultiple(of: 8):
                        sackBlocks = stride(from: rel + 2, to: rel + length, by: 8).map {
                            SACKBlock(
                                leftEdge: SequenceNumber(region.bigEndianUInt32(at: $0)),
                                rightEdge: SequenceNumber(region.bigEndianUInt32(at: $0 + 4)))
                        }
                    default: break
                    }
                    index += length
                }
            }
        }
    }
}
