package enum TKAError: Error, Sendable, Equatable {
    case cbor(CBORError)
    case invalidStructure
    case invalidAUM
    case emptyUpdate
    case missingParent
    case unsigned
    case untrustedSigner
    case invalidSignature
    case rejectedUpdate
    case notACheckpoint
    case corruptStore
    case iterationLimit
    case noIntersection
    case unauthorized
    case invalidAuthKey
    case signingFailed
    case limitExceeded
}
