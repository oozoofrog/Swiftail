import SwiftailBase
import SwiftailCrypto

private struct TimedBytes {
    let value: [UInt8]
    let time: ContinuousClock.Instant

    func isFresh(at now: ContinuousClock.Instant) -> Bool {
        now - time <= Constants.cookieRefreshTime
    }
}

enum MAC {
    static let size = 16

    static func authenticate(_ data: [UInt8], key: [UInt8]) -> [UInt8] {
        BLAKE2s.hash(data, outputByteCount: size, key: key)
    }

    static func mac1Key(for receiver: PublicKey) -> [UInt8] {
        BLAKE2s.hash(Array("mac1----".utf8) + receiver.rawValue)
    }

    static func cookieKey(for receiver: PublicKey) -> [UInt8] {
        BLAKE2s.hash(Array("cookie--".utf8) + receiver.rawValue)
    }

    static func isValidMAC1(_ macs: MessageMACs, over bytesBeforeMACs: [UInt8], key mac1Key: [UInt8]) -> Bool {
        constantTimeEqual(macs.mac1, authenticate(bytesBeforeMACs, key: mac1Key))
    }
}

struct CookieGenerator {
    private let mac1Key: [UInt8]
    private let cookieKey: [UInt8]
    private var lastMAC1: [UInt8]?
    private var cookie: TimedBytes?

    init(peer: PublicKey) {
        mac1Key = MAC.mac1Key(for: peer)
        cookieKey = MAC.cookieKey(for: peer)
    }

    mutating func macs(for bytesBeforeMACs: [UInt8], at now: ContinuousClock.Instant) -> MessageMACs {
        let mac1 = MAC.authenticate(bytesBeforeMACs, key: mac1Key)
        lastMAC1 = mac1
        guard let cookie, cookie.isFresh(at: now) else {
            return MessageMACs(mac1: mac1, mac2: [UInt8](repeating: 0, count: MAC.size))
        }
        return MessageMACs(mac1: mac1, mac2: MAC.authenticate(bytesBeforeMACs + mac1, key: cookie.value))
    }

    mutating func sign(_ bytesBeforeMACs: [UInt8], at now: ContinuousClock.Instant) -> [UInt8] {
        bytesBeforeMACs + macs(for: bytesBeforeMACs, at: now).bytes
    }

    mutating func consume(_ reply: CookieReply, at now: ContinuousClock.Instant) -> Bool {
        guard let lastMAC1,
              let value = try? XChaCha20Poly1305.open(reply.encryptedCookie, key: cookieKey, nonce: reply.nonce, authenticating: lastMAC1)
        else { return false }
        cookie = TimedBytes(value: value, time: now)
        return true
    }
}

struct CookieChecker: OpaqueReflectable {
    private let cookieKey: [UInt8]
    private var secret: TimedBytes?

    init(publicKey: PublicKey) {
        cookieKey = MAC.cookieKey(for: publicKey)
    }

    func isValidMAC2(
        _ macs: MessageMACs,
        over bytesBeforeMACs: [UInt8],
        from source: WireGuardDevice.Source,
        at now: ContinuousClock.Instant
    ) -> Bool {
        guard let secret, secret.isFresh(at: now) else { return false }
        let cookie = MAC.authenticate(source.address, key: secret.value)
        return constantTimeEqual(macs.mac2, MAC.authenticate(bytesBeforeMACs + macs.mac1, key: cookie))
    }

    mutating func makeReply(
        to sender: UInt32,
        mac1: [UInt8],
        from source: WireGuardDevice.Source,
        at now: ContinuousClock.Instant,
        using generator: inout some RandomNumberGenerator
    ) -> CookieReply? {
        let secret: TimedBytes
        if let current = self.secret, current.isFresh(at: now) {
            secret = current
        } else {
            secret = TimedBytes(value: [UInt8].random(count: 32, using: &generator), time: now)
            self.secret = secret
        }
        let cookie = MAC.authenticate(source.address, key: secret.value)
        let nonce = [UInt8].random(count: XChaCha20Poly1305.nonceByteCount, using: &generator)
        guard let sealed = try? XChaCha20Poly1305.seal(cookie, key: cookieKey, nonce: nonce, authenticating: mac1) else { return nil }
        return CookieReply(receiver: sender, nonce: nonce, encryptedCookie: sealed)
    }
}

struct HandshakeLoad {
    static let threshold = 128
    static let window: Duration = .seconds(1)

    private var arrivals: [ContinuousClock.Instant] = []
    private var oldest = 0
    var underLoadUntil: ContinuousClock.Instant?

    mutating func record(at now: ContinuousClock.Instant) -> Bool {
        if arrivals.count < Self.threshold {
            arrivals.append(now)
        } else {
            arrivals[oldest] = now
            oldest = (oldest + 1) % Self.threshold
        }
        if arrivals.count == Self.threshold, now - arrivals[oldest] < Self.window {
            underLoadUntil = now + Constants.underLoadAfterTime
            return true
        }
        return underLoadUntil.map { now < $0 } ?? false
    }
}

struct RateLimiter {
    private struct Bucket {
        var tokens: Duration
        var lastTime: ContinuousClock.Instant
    }

    private static let packetCost: Duration = .seconds(1) / 20
    private static let maxTokens = packetCost * 5
    private static let idleTime: Duration = .seconds(1)
    static let maximumEntries = 4096

    private var buckets: [[UInt8]: Bucket] = [:]

    mutating func allow(_ host: [UInt8], at now: ContinuousClock.Instant) -> Bool {
        guard var bucket = buckets[host] else {
            if buckets.count >= Self.maximumEntries {
                buckets = buckets.filter { now - $0.value.lastTime <= Self.idleTime }
            }
            guard buckets.count < Self.maximumEntries else { return false }
            buckets[host] = Bucket(tokens: Self.maxTokens - Self.packetCost, lastTime: now)
            return true
        }
        bucket.tokens = min(bucket.tokens + (now - bucket.lastTime), Self.maxTokens)
        bucket.lastTime = now
        let allowed = bucket.tokens > Self.packetCost
        if allowed {
            bucket.tokens -= Self.packetCost
        }
        buckets[host] = bucket
        return allowed
    }
}

extension RateLimiter: CustomReflectable {
    var customMirror: Mirror {
        Mirror(self, children: ["count": buckets.count], displayStyle: .struct)
    }
}
