import SwiftailBase
import SwiftailCrypto

package struct RotationDetails: Sendable, Equatable {
    package var previousNodeKeys: [NodePublicKey]
    package var initialSignature: NodeKeySignature
}

extension AuthorityState {
    package func authorize(_ nodeKey: NodePublicKey, keySignature: [UInt8]) throws(TKAError) -> RotationDetails? {
        guard let signature = try? NodeKeySignature(decoding: keySignature),
            signature.kind != NodeKeySignature.Kind.credential,
            let keyID = signature.authorizingKeyID,
            let key = key(withID: keyID),
            signature.verifies(nodeKey: nodeKey.binaryForm, by: key)
        else { throw .unauthorized }
        guard signature.kind == NodeKeySignature.Kind.rotation else { return nil }
        guard let details = signature.rotationDetails else { throw .unauthorized }
        return details
    }
}

extension NodeKeySignature {
    var rotationKey: [UInt8]? {
        if !wrappingPublicKey.isEmpty { return wrappingPublicKey }
        guard kind == Kind.rotation else { return nil }
        return nested?.rotationKey
    }

    fileprivate var authorizingKeyID: [UInt8]? {
        switch kind {
        case Kind.direct, Kind.credential: keyID.isEmpty ? nil : keyID
        case Kind.rotation: nested?.authorizingKeyID
        default: nil
        }
    }

    fileprivate func verifies(nodeKey: [UInt8], by key: TrustedKey) -> Bool {
        if kind != Kind.credential, publicKey != nodeKey { return false }
        switch kind {
        case Kind.rotation:
            guard let nested, let rotationKey = nested.rotationKey, rotationKey.count == 32,
                Ed25519Verification.isValidStandard(signature: signature, message: signatureHash, publicKey: rotationKey)
            else { return false }
            if nested.kind != Kind.credential, NodePublicKey(binaryForm: nested.publicKey) == nil { return false }
            return nested.verifies(nodeKey: nested.publicKey, by: key)
        case Kind.direct, Kind.credential:
            guard nested == nil, key.kind == TrustedKey.ed25519Kind, let publicKey = key.publicKey, publicKey.count == 32
            else { return false }
            return Ed25519Verification.isValidZIP215(signature: signature, message: signatureHash, publicKey: publicKey)
        default:
            return false
        }
    }

    fileprivate var rotationDetails: RotationDetails? {
        var previousNodeKeys: [NodePublicKey] = []
        var current = nested
        while let signature = current {
            if !signature.publicKey.isEmpty {
                guard let key = NodePublicKey(binaryForm: signature.publicKey) else { return nil }
                previousNodeKeys.append(key)
            }
            if signature.kind != Kind.rotation {
                return RotationDetails(previousNodeKeys: previousNodeKeys, initialSignature: signature)
            }
            current = signature.nested
        }
        return nil
    }
}

extension PrefixedKey where Kind == NodeKeyKind {
    var binaryForm: [UInt8] { Self.binaryPrefix + rawValue }

    init?(binaryForm bytes: [UInt8]) {
        guard bytes.count == Self.binaryPrefix.count + Self.byteCount, bytes.starts(with: Self.binaryPrefix) else { return nil }
        self.init(rawValue: bytes.dropFirst(Self.binaryPrefix.count))
    }

    private static var binaryPrefix: [UInt8] { Array("np".utf8) }
}
