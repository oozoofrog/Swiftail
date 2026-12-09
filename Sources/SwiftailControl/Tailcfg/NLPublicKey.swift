import CryptoKit
import SwiftailBase

public enum NLKeyKind: KeyKind { public static let prefix = "nlpub:" }

public typealias NLPublicKey = PrefixedKey<NLKeyKind>

extension PrefixedKey where Kind == NLKeyKind {
    public init(_ key: Curve25519.Signing.PublicKey) {
        guard let value = Self(rawValue: key.rawRepresentation) else {
            preconditionFailure("Ed25519 public keys are 32 bytes")
        }
        self = value
    }

    public var commandLineDescription: String { "tlpub:" + rawValue.hex }
}
