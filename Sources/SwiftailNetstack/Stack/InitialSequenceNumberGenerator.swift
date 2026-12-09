import CryptoKit
import SwiftailBase

struct InitialSequenceNumberGenerator: Sendable, CustomStringConvertible, CustomReflectable {
    private let key: SymmetricKey
    private let origin: ContinuousClock.Instant

    init(secret: [UInt8], origin: ContinuousClock.Instant) {
        key = SymmetricKey(data: secret)
        self.origin = origin
    }

    func initialSequenceNumber(
        local: IPEndpoint, remote: IPEndpoint, at now: ContinuousClock.Instant
    ) -> SequenceNumber {
        let connectionID = local.address.bytes + local.port.bigEndianBytes + remote.address.bytes + remote.port.bigEndianBytes
        let code = HMAC<SHA256>.authenticationCode(for: connectionID, using: key)
        let function = code.prefix(4).reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        return SequenceNumber(function).advanced(by: clockComponent(at: now))
    }

    func clockComponent(at now: ContinuousClock.Instant) -> UInt32 {
        let (seconds, attoseconds) = (now - origin).components
        let ticks = UInt64(bitPattern: seconds) &* 250_000 &+ UInt64(bitPattern: attoseconds / 4_000_000_000_000)
        return UInt32(truncatingIfNeeded: ticks)
    }

    var description: String { "InitialSequenceNumberGenerator(secret redacted)" }
    var customMirror: Mirror { Mirror(self, children: [:]) }
}
