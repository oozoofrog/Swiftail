import CryptoKit
import SwiftailBase

public struct PublicKey: Hashable, Sendable, CustomStringConvertible {
    public let rawValue: [UInt8]

    public init?(rawValue: some Collection<UInt8>) {
        let bytes = Array(rawValue)
        guard bytes.count == 32 else { return nil }
        self.rawValue = bytes
    }

    public var description: String { String(rawValue.hex.prefix(8)) + "…" }

    init(_ key: Curve25519.KeyAgreement.PublicKey) {
        rawValue = Array(key.rawRepresentation)
    }
}

public enum WireGuardError: Error, Sendable, Equatable {
    case malformed
    case unknownPeer
    case authenticationFailed
    case replayed
    case noSession
    case disallowedSource
    case packetTooLarge
    case rateLimited
}

enum Constants {
    static let rekeyAfterMessages: UInt64 = 1 << 60
    static let rejectAfterMessages: UInt64 = .max - (1 << 13)
    static let rekeyAfterTime: Duration = .seconds(120)
    static let rekeyTimeout: Duration = .seconds(5)
    static let rekeyTimeoutJitterMaxMilliseconds = 334
    static let maxTimerHandshakes = 18
    static let rejectAfterTime: Duration = .seconds(180)
    static let keepaliveTimeout: Duration = .seconds(10)
    static let cookieRefreshTime: Duration = .seconds(120)
    static let underLoadAfterTime: Duration = .seconds(1)
    static let handshakeInitiationRate: Duration = .milliseconds(20)
    static let paddingMultiple = 16
    static let maxSegmentSize = 65535
    static let maxContentSize = maxSegmentSize - 32 - 8
    static let defaultMTU = 1420
    static let maxStagedPackets = 64
    static let maxRetiredTimestamps = 1024
    static let maxPriorityMessageSize = 512
}
