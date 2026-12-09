import SwiftailCrypto

extension AuthorityState {
    package func applying(_ update: AUM) throws(TKAError) -> AuthorityState {
        try applying(update, hash: update.hash)
    }

    func applying(_ update: AUM, hash: AUMHash) throws(TKAError) -> AuthorityState {
        if let lastAUMHash, lastAUMHash.bytes != update.prevAUMHash ?? [] { throw .rejectedUpdate }
        var next = self
        next.lastAUMHash = hash

        switch update.messageKind {
        case AUM.Kind.checkpoint:
            guard var checkpoint = update.state, checkpoint.stateID1 == stateID1, checkpoint.stateID2 == stateID2
            else { throw .rejectedUpdate }
            checkpoint.lastAUMHash = hash
            return checkpoint
        case AUM.Kind.addKey:
            guard let key = update.key, let keyID = key.keyID, self.key(withID: keyID) == nil else { throw .rejectedUpdate }
            next.keys.append(key)
        case AUM.Kind.updateKey:
            let keyID = update.keyID ?? []
            guard var key = self.key(withID: keyID) else { throw .rejectedUpdate }
            if let votes = update.votes { key.votes = votes }
            if let meta = update.meta { key.meta = meta }
            do { try key.validate() } catch { throw .rejectedUpdate }
            for index in next.keys.indices where next.keys[index].keyID == keyID {
                next.keys[index] = key
            }
        case AUM.Kind.removeKey:
            guard let index = keys.firstIndex(where: { $0.keyID == update.keyID ?? [] }) else { throw .rejectedUpdate }
            next.keys.remove(at: index)
        default:
            break
        }
        return next
    }

    func verify(_ update: AUM, isBootstrap: Bool) throws(TKAError) {
        try update.validate()
        try verifyParentAndSignatures(of: update, isBootstrap: isBootstrap)
    }

    @discardableResult
    func verifyParentAndSignatures(of update: AUM, isBootstrap: Bool) throws(TKAError) -> Int {
        if !isBootstrap {
            guard let parent = update.prevAUMHash, !parent.isEmpty else { throw .missingParent }
            guard let lastAUMHash, lastAUMHash.bytes == parent else { throw .rejectedUpdate }
        }

        guard !update.signatures.isEmpty else { throw .unsigned }
        let signatureHash = update.signatureHash
        var verified: Set<AUMSignature> = []
        for signature in update.signatures where verified.insert(signature).inserted {
            guard let key = key(withID: signature.keyID) else { throw .untrustedSigner }
            guard key.kind == TrustedKey.ed25519Kind, let publicKey = key.publicKey, publicKey.count == 32,
                Ed25519Verification.isValidZIP215(
                    signature: signature.signature, message: signatureHash, publicKey: publicKey
                )
            else { throw .invalidSignature }
        }

        if update.messageKind == AUM.Kind.removeKey, keys.count == 1, keys[0].keyID == update.keyID ?? [] {
            throw .rejectedUpdate
        }
        return verified.count
    }

    func weight(of update: AUM) -> UInt64 {
        var counted: Set<[UInt8]> = []
        var weight: UInt64 = 0
        for signature in update.signatures {
            guard let key = key(withID: signature.keyID), counted.insert(signature.keyID).inserted else { continue }
            weight &+= key.votes
        }
        return weight
    }

    func key(withID keyID: [UInt8]) -> TrustedKey? {
        keys.first { $0.keyID == nil || $0.keyID == keyID }.flatMap { $0.keyID == nil ? nil : $0 }
    }
}
