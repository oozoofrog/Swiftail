import SwiftailBase

enum STUNMessage {
    static let headerLength = 20
    static let magicCookie: [UInt8] = [0x21, 0x12, 0xa4, 0x42]

    private static let software = Array("tailnode".utf8)
    private static let softwareAttribute: UInt16 = 0x8022
    private static let fingerprintAttribute: UInt16 = 0x8028
    private static let fingerprintXOR: UInt32 = 0x5354_554e
    private static let mappedAddress: UInt16 = 0x0001
    private static let xorMappedAddress: UInt16 = 0x0020
    private static let xorMappedAddressAlternate: UInt16 = 0x8020

    static func bindingRequest(_ txID: TransactionID) -> [UInt8] {
        var bytes: [UInt8] = [0x00, 0x01]
        bytes += UInt16(4 + software.count + 8).bigEndianBytes
        bytes += magicCookie + txID.bytes
        bytes += softwareAttribute.bigEndianBytes + UInt16(software.count).bigEndianBytes + software
        let fingerprint = CRC32.checksum(bytes) ^ fingerprintXOR
        bytes += fingerprintAttribute.bigEndianBytes + UInt16(4).bigEndianBytes + fingerprint.bigEndianBytes
        return bytes
    }

    static func looksLikeSTUN(_ bytes: [UInt8]) -> Bool {
        hasSTUNHeader(bytes) && bytes[1] == 0x01
    }

    static func hasSTUNHeader(_ bytes: [UInt8]) -> Bool {
        bytes.count >= headerLength && bytes[0] & 0b1100_0000 == 0 && bytes[4..<8].elementsEqual(magicCookie)
    }

    static func parseBindingResponse(_ bytes: [UInt8]) -> (TransactionID, IPEndpoint)? {
        guard hasSTUNHeader(bytes), bytes[0] == 0x01, bytes[1] == 0x01,
              let txID = TransactionID(bytes[8..<headerLength])
        else { return nil }
        let declared = Int(bytes.bigEndianUInt16(at: 2))
        guard declared <= bytes.count - headerLength else { return nil }
        let end = headerLength + declared

        var xor: IPEndpoint?
        var mapped: IPEndpoint?
        var offset = headerLength
        while offset < end {
            guard end - offset >= 4 else { return nil }
            let type = bytes.bigEndianUInt16(at: offset)
            let length = Int(bytes.bigEndianUInt16(at: offset + 2))
            let paddedLength = (length + 3) & ~3
            let value = offset + 4
            guard paddedLength <= end - value else { return nil }
            let attribute = bytes[value..<value + length]
            switch type {
            case xorMappedAddress, xorMappedAddressAlternate:
                guard let endpoint = address(in: attribute, xoring: txID) else { return nil }
                xor = endpoint
            case mappedAddress:
                guard let endpoint = address(in: attribute, xoring: nil) else { return nil }
                mapped = endpoint
            default:
                break
            }
            offset = value + paddedLength
        }
        guard let endpoint = xor ?? mapped else { return nil }
        return (txID, endpoint)
    }

    private static func address(in attribute: ArraySlice<UInt8>, xoring txID: TransactionID?) -> IPEndpoint? {
        let base = attribute.startIndex
        guard attribute.count >= 4 else { return nil }
        let addressLength: Int
        switch attribute[base + 1] {
        case 0x01: addressLength = 4
        case 0x02: addressLength = 16
        default: return nil
        }
        guard attribute.count - 4 >= addressLength else { return nil }
        var port = attribute.bigEndianUInt16(at: 2)
        var address = Array(attribute[base + 4..<base + 4 + addressLength])
        if let txID {
            port ^= magicCookie.bigEndianUInt16(at: 0)
            let mask = magicCookie + txID.bytes
            for index in address.indices {
                address[index] ^= mask[index]
            }
        }
        guard let ip = IPAddress(bytes: address)?.unmapped else { return nil }
        return IPEndpoint(address: ip, port: port)
    }
}

private enum CRC32 {
    private static let table: [UInt32] = (0..<256).map { index in
        (0..<8).reduce(UInt32(index)) { value, _ in
            value & 1 == 1 ? (value >> 1) ^ 0xEDB8_8320 : value >> 1
        }
    }

    static func checksum(_ bytes: [UInt8]) -> UInt32 {
        ~bytes.reduce(UInt32.max) { crc, byte in
            table[Int(UInt8(truncatingIfNeeded: crc) ^ byte)] ^ (crc >> 8)
        }
    }
}
