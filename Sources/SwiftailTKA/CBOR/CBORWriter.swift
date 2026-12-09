package struct CBORWriter: Sendable {
    package private(set) var bytes: [UInt8] = []

    package init() {}

    package mutating func unsigned(_ value: UInt64) {
        appendHead(major: 0, argument: value)
    }

    package mutating func byteString(_ value: [UInt8]) {
        appendHead(major: 2, argument: UInt64(value.count))
        bytes += value
    }

    package mutating func textString(utf8 value: [UInt8]) {
        appendHead(major: 3, argument: UInt64(value.count))
        bytes += value
    }

    package mutating func null() {
        bytes.append(0xf6)
    }

    package mutating func arrayHeader(count: Int) {
        precondition(count >= 0, "The CBOR array element count must be nonnegative")
        appendHead(major: 4, argument: UInt64(count))
    }

    package mutating func optionalByteString(_ value: [UInt8]?) {
        if let value { byteString(value) } else { null() }
    }

    package mutating func mapHeader(count: Int) {
        precondition(count >= 0, "The CBOR map pair count must be nonnegative")
        appendHead(major: 5, argument: UInt64(count))
    }

    package mutating func map(_ body: (inout Map) -> Void) {
        var map = Map()
        body(&map)
        mapHeader(count: map.entries.count)
        for (key, value) in map.entries {
            unsigned(key)
            bytes += value
        }
    }

    package struct Map: Sendable {
        fileprivate var entries: [(UInt64, [UInt8])] = []

        package mutating func field(_ key: UInt64, _ encode: (inout CBORWriter) -> Void) {
            var writer = CBORWriter()
            encode(&writer)
            entries.append((key, writer.bytes))
        }

        package mutating func field<Field: RawRepresentable<UInt64>>(_ key: Field, _ encode: (inout CBORWriter) -> Void) {
            field(key.rawValue, encode)
        }

        package mutating func unsigned<Field: RawRepresentable<UInt64>>(_ key: Field, _ value: UInt64) {
            field(key) { $0.unsigned(value) }
        }

        package mutating func byteString<Field: RawRepresentable<UInt64>>(_ key: Field, _ value: [UInt8]) {
            field(key) { $0.byteString(value) }
        }
    }

    private mutating func appendHead(major: UInt8, argument: UInt64) {
        let byteCount: Int
        switch argument {
        case 0..<24:
            bytes.append(major << 5 | UInt8(argument))
            return
        case ...0xff: byteCount = 1
        case ...0xffff: byteCount = 2
        case ...0xffff_ffff: byteCount = 4
        default: byteCount = 8
        }
        bytes.append(major << 5 | (24 + UInt8(byteCount.trailingZeroBitCount)))
        for shift in stride(from: (byteCount - 1) * 8, through: 0, by: -8) {
            bytes.append(UInt8(truncatingIfNeeded: argument >> UInt64(shift)))
        }
    }
}
