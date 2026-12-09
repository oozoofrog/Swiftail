import CryptoKit
import SwiftailBase
import SwiftailCrypto

extension NodeKeySignature {
    static let maximumPreviousKeyCount = 15

    package static func resigned(
        _ previous: [UInt8], for nodeKey: NodePublicKey, with lockKey: Curve25519.Signing.PrivateKey
    ) throws(TKAError) -> [UInt8] {
        let old = try NodeKeySignature(decoding: previous)
        let publicKey = nodeKey.binaryForm
        if old.publicKey == publicKey { return previous }
        try old.requireSigned(byLockKey: Array(lockKey.publicKey.rawRepresentation))
        var signature = NodeKeySignature(
            kind: Kind.rotation, publicKey: publicKey, nested: try old.trimmingRotationChain(signingWith: lockKey)
        )
        try signature.sign(with: lockKey)
        return signature.serialized()
    }

    private func requireSigned(byLockKey lockKey: [UInt8]) throws(TKAError) {
        var current = self
        while current.kind == Kind.rotation {
            guard Ed25519Verification.isValidStandard(
                signature: current.signature, message: current.signatureHash, publicKey: lockKey
            ) else { throw .invalidSignature }
            guard let nested = current.nested else { throw .untrustedSigner }
            current = nested
        }
        guard current.wrappingPublicKey == lockKey else { throw .untrustedSigner }
    }

    private func trimmingRotationChain(signingWith lockKey: Curve25519.Signing.PrivateKey) throws(TKAError) -> NodeKeySignature {
        guard kind == Kind.rotation else { return self }
        var previousKeys = [publicKey]
        var initial = nested
        while let signature = initial {
            if !signature.publicKey.isEmpty { previousKeys.append(signature.publicKey) }
            if signature.kind != Kind.rotation { break }
            initial = signature.nested
        }
        guard previousKeys.count > Self.maximumPreviousKeyCount else { return self }
        let kept = previousKeys.prefix(Self.maximumPreviousKeyCount - 1)
        var chain = initial
        for publicKey in kept.reversed() {
            var link = NodeKeySignature(kind: Kind.rotation, publicKey: publicKey, nested: chain)
            try link.sign(with: lockKey)
            chain = link
        }
        return chain ?? self
    }
}
