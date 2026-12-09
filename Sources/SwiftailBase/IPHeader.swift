package struct IPHeader: Sendable, Equatable {
    package let isIPv4: Bool
    package let headerLength: Int
    package let totalLength: Int
    package let protocolNumber: UInt8
    package let isFragment: Bool
    package let source: IPAddress
    package let destination: IPAddress

    package init?(parsing bytes: [UInt8]) {
        guard let first = bytes.first else { return nil }
        switch first >> 4 {
        case 4:
            guard bytes.count >= 20 else { return nil }
            let headerLength = Int(bytes[0] & 0x0F) * 4
            let totalLength = Int(bytes.bigEndianUInt16(at: 2))
            guard headerLength >= 20, headerLength <= totalLength, totalLength <= bytes.count,
                  let source = IPAddress(bytes: bytes[12..<16]),
                  let destination = IPAddress(bytes: bytes[16..<20])
            else { return nil }
            (isIPv4, self.headerLength, self.totalLength) = (true, headerLength, totalLength)
            protocolNumber = bytes[9]
            isFragment = bytes.bigEndianUInt16(at: 6) & 0x3FFF != 0
            (self.source, self.destination) = (source, destination)
        case 6:
            guard bytes.count >= 40 else { return nil }
            let totalLength = 40 + Int(bytes.bigEndianUInt16(at: 4))
            guard totalLength <= bytes.count,
                  let source = IPAddress(bytes: bytes[8..<24]),
                  let destination = IPAddress(bytes: bytes[24..<40])
            else { return nil }
            (isIPv4, headerLength, self.totalLength) = (false, 40, totalLength)
            protocolNumber = bytes[6]
            isFragment = protocolNumber == 44
            (self.source, self.destination) = (source, destination)
        default:
            return nil
        }
    }

    package static func makeHeader(
        source: IPAddress, destination: IPAddress, protocolNumber: UInt8, payloadLength: Int,
        hopLimit: UInt8 = 64, ipv4Identification: UInt16 = 0, ipv4FlagsAndOffset: UInt16 = 0, ipv6FlowLabel: UInt32 = 0
    ) -> [UInt8]? {
        let isIPv4 = source.isIPv4
        guard destination.isIPv4 == isIPv4 else { return nil }
        let ipHeaderLength = isIPv4 ? 20 : 40
        guard payloadLength >= 0, payloadLength <= Int(UInt16.max) - (isIPv4 ? ipHeaderLength : 0) else { return nil }
        if isIPv4 {
            var header = [0x45, 0] + UInt16(ipHeaderLength + payloadLength).bigEndianBytes
                + ipv4Identification.bigEndianBytes + ipv4FlagsAndOffset.bigEndianBytes
                + [hopLimit, protocolNumber, 0, 0] + source.bytes + destination.bytes
            header.replaceBigEndian(InternetChecksum.checksum(of: header), at: 10)
            return header
        }
        return (UInt32(0x6000_0000) | (ipv6FlowLabel & 0x000F_FFFF)).bigEndianBytes
            + UInt16(payloadLength).bigEndianBytes + [protocolNumber, hopLimit] + source.bytes + destination.bytes
    }
}
