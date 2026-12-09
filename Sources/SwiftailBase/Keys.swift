import CryptoKit

public struct PrefixedKey<Kind: KeyKind>: Hashable, Sendable {
    public static var byteCount: Int { 32 }

    public let rawValue: [UInt8]

    public init?(rawValue: some Collection<UInt8>) {
        guard rawValue.count == Self.byteCount else { return nil }
        self.rawValue = Array(rawValue)
    }

    public static var zero: Self { Self(repeating: 0) }

    public var isZero: Bool { rawValue.allSatisfy { $0 == 0 } }

    private init(repeating byte: UInt8) {
        rawValue = [UInt8](repeating: byte, count: Self.byteCount)
    }

    public init(_ key: Curve25519.KeyAgreement.PublicKey) {
        guard let value = Self(rawValue: key.rawRepresentation) else {
            preconditionFailure("Curve25519 public keys are 32 bytes")
        }
        self = value
    }
}

extension PrefixedKey: LosslessStringConvertible {
    public init?(_ description: String) {
        guard description.hasPrefix(Kind.prefix),
              let bytes = [UInt8](hex: String(description.dropFirst(Kind.prefix.count)))
        else { return nil }
        self.init(rawValue: bytes)
    }

    public var description: String { Kind.prefix + rawValue.hex }
}

extension PrefixedKey: Codable {
    public init(from decoder: any Decoder) throws {
        let container = try decoder.singleValueContainer()
        let text = try container.decode(String.self)
        guard let key = Self(text) else {
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "Expected a \(Kind.prefix) key")
        }
        self = key
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(description)
    }
}

public protocol KeyKind: Sendable {
    static var prefix: String { get }
}

public enum MachineKeyKind: KeyKind { public static let prefix = "mkey:" }
public enum NodeKeyKind: KeyKind { public static let prefix = "nodekey:" }
public enum DiscoKeyKind: KeyKind { public static let prefix = "discokey:" }
public enum ChallengeKeyKind: KeyKind { public static let prefix = "chalpub:" }

public typealias MachinePublicKey = PrefixedKey<MachineKeyKind>
public typealias NodePublicKey = PrefixedKey<NodeKeyKind>
public typealias DiscoPublicKey = PrefixedKey<DiscoKeyKind>
public typealias ChallengePublicKey = PrefixedKey<ChallengeKeyKind>
