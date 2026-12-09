package struct InternetChecksum: Sendable {
    @usableFromInline var sum: UInt64 = 0
    @usableFromInline var nextIsHighByte = true

    @inlinable
    package init() {}

    @inlinable
    package mutating func add(_ bytes: ArraySlice<UInt8>) {
        var index = bytes.startIndex
        let end = bytes.endIndex
        if !nextIsHighByte, index < end {
            sum += UInt64(bytes[index])
            nextIsHighByte = true
            index += 1
        }
        while end - index >= 8 {
            let first = UInt64(bytes[index]) << 24 | UInt64(bytes[index + 1]) << 16
                | UInt64(bytes[index + 2]) << 8 | UInt64(bytes[index + 3])
            let second = UInt64(bytes[index + 4]) << 24 | UInt64(bytes[index + 5]) << 16
                | UInt64(bytes[index + 6]) << 8 | UInt64(bytes[index + 7])
            sum += first + second
            index += 8
        }
        while end - index >= 2 {
            sum += UInt64(bytes[index]) << 8 | UInt64(bytes[index + 1])
            index += 2
        }
        if index < end {
            sum += UInt64(bytes[index]) << 8
            nextIsHighByte = false
        }
    }

    @inlinable
    package mutating func add(_ bytes: [UInt8]) {
        add(bytes[...])
    }

    @inlinable
    package mutating func addPseudoHeader(source: [UInt8], destination: [UInt8], protocolNumber: UInt8, length: Int) {
        let length = UInt32(truncatingIfNeeded: length)
        add(source)
        add(destination)
        if source.count == 4 {
            addWord(UInt16(protocolNumber))
            addWord(UInt16(truncatingIfNeeded: length))
        } else {
            addWord(UInt16(truncatingIfNeeded: length >> 16))
            addWord(UInt16(truncatingIfNeeded: length))
            addWord(0)
            addWord(UInt16(protocolNumber))
        }
    }

    @inlinable
    mutating func addWord(_ word: UInt16) {
        sum += UInt64(nextIsHighByte ? word : word.byteSwapped)
    }

    @inlinable
    package var value: UInt16 {
        var folded = sum
        while folded > 0xFFFF {
            folded = (folded & 0xFFFF) + (folded >> 16)
        }
        return ~UInt16(truncatingIfNeeded: folded)
    }

    @inlinable
    package static func checksum(of bytes: ArraySlice<UInt8>) -> UInt16 {
        var checksum = InternetChecksum()
        checksum.add(bytes)
        return checksum.value
    }

    @inlinable
    package static func checksum(of bytes: [UInt8]) -> UInt16 {
        checksum(of: bytes[...])
    }
}
