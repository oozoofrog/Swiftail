package struct InternetChecksum: Sendable {
    private var sum: UInt64 = 0
    private var nextIsHighByte = true

    package init() {}

    package mutating func add(_ bytes: ArraySlice<UInt8>) {
        var index = bytes.startIndex
        if !nextIsHighByte, index < bytes.endIndex {
            sum += UInt64(bytes[index])
            nextIsHighByte = true
            index += 1
        }
        while bytes.endIndex - index >= 2 {
            sum += UInt64(bytes[index]) << 8 | UInt64(bytes[index + 1])
            index += 2
        }
        if index < bytes.endIndex {
            sum += UInt64(bytes[index]) << 8
            nextIsHighByte = false
        }
    }

    package mutating func add(_ bytes: [UInt8]) {
        add(bytes[...])
    }

    package mutating func addPseudoHeader(source: [UInt8], destination: [UInt8], protocolNumber: UInt8, length: Int) {
        let length = UInt32(truncatingIfNeeded: length)
        add(source)
        add(destination)
        if source.count == 4 {
            add([0, protocolNumber] + UInt16(truncatingIfNeeded: length).bigEndianBytes)
        } else {
            add(length.bigEndianBytes + [0, 0, 0, protocolNumber])
        }
    }

    package var value: UInt16 {
        var folded = sum
        while folded > 0xFFFF {
            folded = (folded & 0xFFFF) + (folded >> 16)
        }
        return ~UInt16(truncatingIfNeeded: folded)
    }

    package static func checksum(of bytes: ArraySlice<UInt8>) -> UInt16 {
        var checksum = InternetChecksum()
        checksum.add(bytes)
        return checksum.value
    }

    package static func checksum(of bytes: [UInt8]) -> UInt16 {
        checksum(of: bytes[...])
    }
}
