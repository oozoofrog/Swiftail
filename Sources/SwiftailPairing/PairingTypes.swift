import Foundation
import Swiftail

public struct PairedHost: Sendable, Equatable, Codable {
    public let host: String
    public let stableID: String
    public let name: String
    public let pairedAt: Date
}

public enum PairingError: Error, Sendable, Equatable {
    case invalidConfiguration(String)
    case invalidAuthKey
    case notRunning
    case storeUnreadable
    case storeInUse
    case storeWriteFailed
    case unreachable
    case notOnTailnet
    case rejected
    case hostNotVerified
    case denied
    case timedOut
    case protocolViolation
    case cancelled
}

public struct PairingRequest: Sendable {
    public let peer: PeerIdentity
    public let deviceName: String
    public let confirmationCode: String
}

extension PairingHost {
    public enum Event: Sendable, Equatable {
        case pairedPeerAdded(PairedPeer)
        case pairedPeerRemoved(stableID: String)
        case offerChanged(OfferState)
    }

    public enum OfferState: Sendable, Equatable {
        case opened
        case used
        case expired
        case closed
    }
}