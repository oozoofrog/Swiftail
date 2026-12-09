package enum CBORValue: Sendable, Equatable {
    case unsigned(UInt64)
    case negative(UInt64)
    case bytes([UInt8])
    case text([UInt8])
    case array([CBORValue])
    case map([CBORPair])
    case null
    case simple(UInt8)
    case simpleOrFloat
}

package struct CBORPair: Sendable, Equatable {
    package var key: CBORValue
    package var value: CBORValue
}

package enum CBORError: Error, Sendable, Equatable {
    case truncated
    case trailingBytes
    case indefiniteLength
    case tag
    case malformed
    case nestingTooDeep
    case arrayTooLong
    case mapTooLong
}

package enum CBOR {
    static let maximumNestingDepth = 16
    static let maximumArrayCount = 4_096
    static let maximumMapPairCount = 1_024

    package static func decode(_ bytes: [UInt8]) throws(CBORError) -> CBORValue {
        guard !bytes.isEmpty else { throw .truncated }
        var reader = Reader(bytes: bytes)
        let value = try reader.item(depth: 0)
        guard reader.offset == bytes.count else { throw .trailingBytes }
        return value
    }
}

private struct Reader {
    let bytes: [UInt8]
    var offset = 0

    private struct Head {
        var major: UInt8
        var info: UInt8
        var argument: UInt64
        var isIndefinite: Bool { info == 31 }
    }

    mutating func item(depth: Int) throws(CBORError) -> CBORValue {
        let head = try readHead()
        switch head.major {
        case 0:
            return .unsigned(head.argument)
        case 1:
            return .negative(head.argument)
        case 2, 3:
            guard !head.isIndefinite else { throw .indefiniteLength }
            let content = try readBytes(count: head.argument)
            return head.major == 2 ? .bytes(content) : .text(content)
        case 4, 5:
            guard depth < CBOR.maximumNestingDepth else { throw .nestingTooDeep }
            guard !head.isIndefinite else { throw .indefiniteLength }
            if head.major == 4 {
                guard head.argument <= UInt64(CBOR.maximumArrayCount) else { throw .arrayTooLong }
                var elements: [CBORValue] = []
                for _ in 0..<head.argument {
                    elements.append(try item(depth: depth + 1))
                }
                return .array(elements)
            } else {
                guard head.argument <= UInt64(CBOR.maximumMapPairCount) else { throw .mapTooLong }
                var pairs: [CBORPair] = []
                for _ in 0..<head.argument {
                    let key = try item(depth: depth + 1)
                    pairs.append(CBORPair(key: key, value: try item(depth: depth + 1)))
                }
                return .map(pairs)
            }
        case 6:
            throw .tag
        default:
            switch head.info {
            case 22, 23: return .null
            case 0...19, 24: return .simple(UInt8(truncatingIfNeeded: head.argument))
            default: return .simpleOrFloat
            }
        }
    }

    private mutating func readHead() throws(CBORError) -> Head {
        guard offset < bytes.count else { throw .truncated }
        let initial = bytes[offset]
        offset += 1
        let major = initial >> 5
        let info = initial & 0x1f
        switch info {
        case 0...23:
            return Head(major: major, info: info, argument: UInt64(info))
        case 24...27:
            let argument = try readUnsigned(byteCount: 1 << Int(info - 24))
            if major == 7, info == 24, argument < 32 { throw .malformed }
            return Head(major: major, info: info, argument: argument)
        case 31:
            guard (2...5).contains(major) else { throw .malformed }
            return Head(major: major, info: info, argument: 0)
        default:
            throw .malformed
        }
    }

    private mutating func readUnsigned(byteCount: Int) throws(CBORError) -> UInt64 {
        guard bytes.count - offset >= byteCount else { throw .truncated }
        var value: UInt64 = 0
        for byte in bytes[offset..<offset + byteCount] {
            value = value << 8 | UInt64(byte)
        }
        offset += byteCount
        return value
    }

    private mutating func readBytes(count: UInt64) throws(CBORError) -> [UInt8] {
        guard count <= UInt64(bytes.count - offset) else { throw .truncated }
        let end = offset + Int(count)
        let content = Array(bytes[offset..<end])
        offset = end
        return content
    }
}
