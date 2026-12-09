struct StructureFields<Field: RawRepresentable & Hashable> where Field.RawValue == UInt64 {
    private var values: [Field: CBORValue] = [:]

    init(_ value: CBORValue) throws(TKAError) {
        if value == .null { return }
        guard case .map(let pairs) = value else { throw .invalidStructure }
        var seen: Set<Key> = []
        for pair in pairs {
            let key = try Key(pair.key)
            guard seen.insert(key).inserted else { throw .invalidStructure }
            if case .integer(let number) = key, number >= 0, let field = Field(rawValue: UInt64(number)) {
                values[field] = pair.value
            }
        }
    }

    subscript(key: Field) -> CBORValue? { values[key] }

    private enum Key: Hashable {
        case integer(Int64)
        case text([UInt8])

        init(_ value: CBORValue) throws(TKAError) {
            switch value {
            case .unsigned(let number) where number <= UInt64(Int64.max):
                self = .integer(Int64(number))
            case .negative(let number) where number <= UInt64(Int64.max):
                self = .integer(~Int64(number))
            case .text(let content) where content.isValidUTF8:
                self = .text(content)
            default:
                throw .invalidStructure
            }
        }
    }
}

extension CBORValue {
    func unsignedField(maximum: UInt64 = .max) throws(TKAError) -> UInt64 {
        let number: UInt64
        switch self {
        case .unsigned(let value): number = value
        case .simple(let value): number = UInt64(value)
        case .null: number = 0
        default: throw .invalidStructure
        }
        guard number <= maximum else { throw .invalidStructure }
        return number
    }

    func byteField() throws(TKAError) -> [UInt8]? {
        switch self {
        case .null:
            return nil
        case .bytes(let content):
            return content
        case .array(let elements):
            var content: [UInt8] = []
            content.reserveCapacity(elements.count)
            for element in elements {
                content.append(UInt8(truncatingIfNeeded: try element.unsignedField(maximum: UInt64(UInt8.max))))
            }
            return content
        default:
            throw .invalidStructure
        }
    }

    func textField() throws(TKAError) -> [UInt8] {
        switch self {
        case .null:
            return []
        case .text(let content) where content.isValidUTF8:
            return content
        default:
            throw .invalidStructure
        }
    }

    func arrayField() throws(TKAError) -> [CBORValue] {
        switch self {
        case .null: return []
        case .array(let elements): return elements
        default: throw .invalidStructure
        }
    }
}

extension [UInt8] {
    var isValidUTF8: Bool { String(validating: self, as: UTF8.self) != nil }
}

func decodeItem(_ bytes: [UInt8], maximumByteCount: Int) throws(TKAError) -> CBORValue {
    guard bytes.count <= maximumByteCount else { throw .limitExceeded }
    do {
        return try CBOR.decode(bytes)
    } catch {
        throw .cbor(error)
    }
}
