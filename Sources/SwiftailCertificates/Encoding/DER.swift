indirect enum DERValue: Sendable, Equatable {
    case sequence([DERValue])
    case setOf([DERValue])
    case integer(magnitude: [UInt8])
    case objectIdentifier(ASN1ObjectIdentifier)
    case printableString(PrintableString)
    case ia5String(IA5String)
    case bitString([UInt8])
    case octetString([UInt8])
    case implicitlyTagged(number: UInt8, DERValue)

    var encoded: [UInt8] {
        let content = contentOctets
        return identifierOctets + Self.lengthOctets(content.count) + content
    }

    private var identifierOctets: [UInt8] {
        switch self {
        case .sequence: return [0x30]
        case .setOf: return [0x31]
        case .integer: return [0x02]
        case .objectIdentifier: return [0x06]
        case .printableString: return [0x13]
        case .ia5String: return [0x16]
        case .bitString: return [0x03]
        case .octetString: return [0x04]
        case .implicitlyTagged(let number, let value):
            let leading: UInt8 = 0x80 | (value.isConstructed ? 0x20 : 0)
            return number < 31 ? [leading | number] : [leading | 0x1F] + base128(UInt64(number))
        }
    }

    private var isConstructed: Bool {
        switch self {
        case .sequence, .setOf: true
        case .implicitlyTagged(_, let value): value.isConstructed
        default: false
        }
    }

    private static func lengthOctets(_ length: Int) -> [UInt8] {
        guard length >= 0x80 else { return [UInt8(length)] }
        var bytes: [UInt8] = []
        var rest = length
        while rest > 0 {
            bytes.insert(UInt8(truncatingIfNeeded: rest), at: 0)
            rest >>= 8
        }
        return [0x80 | UInt8(bytes.count)] + bytes
    }

    private var contentOctets: [UInt8] {
        switch self {
        case .sequence(let elements):
            elements.flatMap(\.encoded)
        case .setOf(let elements):
            elements.map(\.encoded).sorted(by: Self.precedesInSetOf).flatMap { $0 }
        case .integer(let magnitude):
            Self.integerContent(magnitude)
        case .objectIdentifier(let identifier):
            identifier.contentOctets
        case .printableString(let string):
            Array(string.value.utf8)
        case .ia5String(let string):
            Array(string.value.utf8)
        case .bitString(let bytes):
            [0x00] + bytes
        case .octetString(let bytes):
            bytes
        case .implicitlyTagged(_, let value):
            value.contentOctets
        }
    }

    private static func integerContent(_ magnitude: [UInt8]) -> [UInt8] {
        let trimmed = magnitude.drop(while: { $0 == 0 })
        guard let first = trimmed.first else { return [0x00] }
        return first & 0x80 == 0 ? Array(trimmed) : [0x00] + trimmed
    }

    private static func precedesInSetOf(_ lhs: [UInt8], _ rhs: [UInt8]) -> Bool {
        for index in 0..<max(lhs.count, rhs.count) {
            let left = index < lhs.count ? lhs[index] : 0
            let right = index < rhs.count ? rhs[index] : 0
            if left != right { return left < right }
        }
        return false
    }
}

private func base128(_ value: UInt64) -> [UInt8] {
    var bytes = [UInt8(value & 0x7F)]
    var rest = value >> 7
    while rest > 0 {
        bytes.insert(UInt8(rest & 0x7F) | 0x80, at: 0)
        rest >>= 7
    }
    return bytes
}

struct ASN1ObjectIdentifier: Sendable, Equatable {
    let arcs: [UInt64]
    let contentOctets: [UInt8]

    private init(_ first: UInt64, _ second: UInt64, _ rest: UInt64...) {
        arcs = [first, second] + rest
        contentOctets = base128(first * 40 + second) + rest.flatMap(base128)
    }

    static let commonName = Self(2, 5, 4, 3)
    static let subjectAltName = Self(2, 5, 29, 17)
    static let ecPublicKey = Self(1, 2, 840, 10045, 2, 1)
    static let secp256r1 = Self(1, 2, 840, 10045, 3, 1, 7)
    static let ecdsaWithSHA256 = Self(1, 2, 840, 10045, 4, 3, 2)
    static let extensionRequest = Self(1, 2, 840, 113549, 1, 9, 14)
}

struct PrintableString: Sendable, Equatable {
    let value: String

    init?(_ value: String) {
        guard value.utf8.allSatisfy(Self.isPrintable) else { return nil }
        self.value = value
    }

    private static func isPrintable(_ byte: UInt8) -> Bool {
        switch byte {
        case UInt8(ascii: "A")...UInt8(ascii: "Z"), UInt8(ascii: "a")...UInt8(ascii: "z"),
             UInt8(ascii: "0")...UInt8(ascii: "9"):
            true
        default:
            punctuation.contains(byte)
        }
    }

    private static let punctuation = Array(" '()+,-./:=?".utf8)
}

struct IA5String: Sendable, Equatable {
    let value: String

    init?(_ value: String) {
        guard value.utf8.allSatisfy({ $0 < 0x80 }) else { return nil }
        self.value = value
    }
}
