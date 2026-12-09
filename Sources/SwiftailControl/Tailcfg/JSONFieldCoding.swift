import Foundation

struct JSONKey: CodingKey, ExpressibleByStringLiteral {
    var stringValue: String
    var intValue: Int? { nil }

    init?(stringValue: String) { self.stringValue = stringValue }
    init?(intValue: Int) { nil }
    init(stringLiteral value: String) { stringValue = value }
}

extension KeyedDecodingContainer {
    func decode<Value: Decodable>(_ key: Key, default fallback: @autoclosure () -> Value) throws -> Value {
        try decodeIfPresent(Value.self, forKey: key) ?? fallback()
    }

    func decodeTimeIfPresent(forKey key: Key) throws -> Date? {
        guard let text = try decodeIfPresent(String.self, forKey: key) else { return nil }
        guard let date = GoTime.parse(text) else {
            throw DecodingError.dataCorruptedError(forKey: key, in: self, debugDescription: "Expected an RFC 3339 timestamp")
        }
        return date
    }

    func decodeBytesIfPresent(forKey key: Key) throws -> [UInt8]? {
        guard let text = try decodeIfPresent(String.self, forKey: key) else { return nil }
        guard let data = Data(base64Encoded: text) else {
            throw DecodingError.dataCorruptedError(forKey: key, in: self, debugDescription: "Expected base64")
        }
        return [UInt8](data)
    }

    func decodeIntegerKeyedIfPresent<Value: Decodable>(_ type: Value.Type, forKey key: Key) throws -> [Int64: Value]? {
        guard let object = try decodeIfPresent([String: Value].self, forKey: key) else { return nil }
        var result: [Int64: Value] = [:]
        for (text, value) in object {
            guard let id = Int64(text) else {
                throw DecodingError.dataCorruptedError(forKey: key, in: self, debugDescription: "Expected an integer key: \(text)")
            }
            result[id] = value
        }
        return result
    }

    func decodeArrayMapIfPresent<Value: Decodable>(forKey key: Key) throws -> [String: [Value]]? {
        try decodeIfPresent([String: [Value]?].self, forKey: key)?.mapValues { $0 ?? [] }
    }
}

extension KeyedEncodingContainer {
    mutating func encodeTime(_ date: Date?, forKey key: Key) throws {
        guard let text = GoTime.format(date ?? GoTime.zero) else {
            throw EncodingError.invalidValue(date as Any, .init(codingPath: codingPath + [key], debugDescription: "Timestamp outside the year range 0~9999"))
        }
        try encode(text, forKey: key)
    }

    mutating func encodeBytesOrNull(_ bytes: [UInt8], forKey key: Key) throws {
        if bytes.isEmpty {
            try encodeNil(forKey: key)
        } else {
            try encode(Data(bytes).base64EncodedString(), forKey: key)
        }
    }

    mutating func encodeUnlessEmpty(_ value: Bool, forKey key: Key) throws {
        if value { try encode(value, forKey: key) }
    }

    mutating func encodeUnlessEmpty<Value: BinaryInteger & Encodable>(_ value: Value, forKey key: Key) throws {
        if value != 0 { try encode(value, forKey: key) }
    }

    mutating func encodeUnlessEmpty<Value: Collection & Encodable>(_ value: Value, forKey key: Key) throws {
        if !value.isEmpty { try encode(value, forKey: key) }
    }
}
