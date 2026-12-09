import CryptoKit
import Foundation
import SwiftailBase
import SwiftailCrypto

public struct WireGuardDevice: Sendable {
    public enum Output: Sendable, Equatable {
        case datagram([UInt8], to: PublicKey)
        case ipPacket([UInt8], from: PublicKey)
        case rejectedIPPacket(WireGuardError, from: PublicKey)
        case cookieReply([UInt8])
    }

    public struct Source: Hashable, Sendable {
        public var address: [UInt8]
        public var host: [UInt8]

        public init(address: [UInt8], host: [UInt8]) {
            self.address = address
            self.host = host
        }
    }

    public let publicKey: PublicKey
    let staticKey: Curve25519.KeyAgreement.PrivateKey
    let mac1Key: [UInt8]
    var cookieChecker: CookieChecker
    var handshakeLoad = HandshakeLoad()
    var rateLimiter = RateLimiter()
    private let monotonicOrigin: ContinuousClock.Instant
    private let wallClockOrigin: Duration

    var peers: [PublicKey: Peer] = [:]
    var retiredTimestamps: [(peer: PublicKey, timestamp: TAI64N)] = []
    var indexTable: [UInt32: PublicKey] = [:]

    public init(privateKey: Curve25519.KeyAgreement.PrivateKey, now: ContinuousClock.Instant, wallClock: Date) {
        staticKey = privateKey
        publicKey = PublicKey(privateKey.publicKey)
        mac1Key = MAC.mac1Key(for: publicKey)
        cookieChecker = CookieChecker(publicKey: publicKey)
        monotonicOrigin = now
        wallClockOrigin = .seconds(wallClock.timeIntervalSince1970)
    }

    public mutating func addPeer(_ peer: PublicKey, allowedIPs: [IPPrefix]) {
        if peers[peer] != nil {
            peers[peer]?.allowedIPs = allowedIPs
            return
        }
        var added = Peer(
            publicKey: peer,
            allowedIPs: allowedIPs,
            staticStaticSecret: X25519.sharedSecret(staticKey, peer.rawValue),
            cookieGenerator: CookieGenerator(peer: peer)
        )
        if let index = retiredTimestamps.firstIndex(where: { $0.peer == peer }) {
            added.lastAcceptedTimestamp = retiredTimestamps.remove(at: index).timestamp
        }
        peers[peer] = added
    }

    public mutating func setPriorityMessage(_ message: [UInt8]?, for peer: PublicKey) throws(WireGuardError) {
        if let message {
            guard !message.isEmpty else { throw .malformed }
            guard message.count <= Constants.maxPriorityMessageSize else { throw .packetTooLarge }
        }
        guard peers[peer] != nil else { throw .unknownPeer }
        peers[peer]?.priorityMessage = message
    }

    public mutating func removePeer(_ peer: PublicKey) {
        guard let removed = peers.removeValue(forKey: peer) else { return }
        for index in removed.localIndices {
            indexTable[index] = nil
        }
        guard let timestamp = removed.lastAcceptedTimestamp else { return }
        retiredTimestamps.append((peer, timestamp))
        if retiredTimestamps.count > Constants.maxRetiredTimestamps {
            retiredTimestamps.removeFirst()
        }
    }

    public var nextDeadline: ContinuousClock.Instant? {
        earliestTimer()?.deadline
    }

    public mutating func advance(to now: ContinuousClock.Instant) -> [Output] {
        var outputs: [Output] = []
        while let timer = earliestTimer(), timer.deadline <= now {
            guard let fired = edit(timer.owner, { device, peer in
                peer.timers[timer.kind] = nil
                return device.fire(timer.kind, for: &peer, at: now)
            }) else { break }
            outputs += fired
        }
        return outputs
    }

    private func fire(_ kind: PeerTimers.Kind, for peer: inout Peer, at now: ContinuousClock.Instant) -> [Output] {
        switch kind {
        case .retransmitHandshake:
            if peer.timers.handshakeAttempts > Constants.maxTimerHandshakes {
                peer.timers[.sendKeepalive] = nil
                peer.staged = []
                if peer.timers[.zeroKeyMaterial] == nil {
                    peer.timers[.zeroKeyMaterial] = now + Constants.rejectAfterTime * 3
                }
                return []
            }
            peer.timers.handshakeAttempts += 1
            return sendHandshakeInitiation(&peer, isRetry: true, at: now)
        case .sendKeepalive:
            let outputs = sendKeepalive(&peer, at: now)
            if peer.timers.needAnotherKeepalive {
                peer.timers.needAnotherKeepalive = false
                peer.timers[.sendKeepalive] = now + Constants.keepaliveTimeout
            }
            return outputs
        case .newHandshake:
            return sendHandshakeInitiation(&peer, isRetry: false, at: now)
        case .zeroKeyMaterial:
            peer.zeroKeyMaterial()
            return []
        }
    }

    func earliestTimer() -> (owner: PublicKey, kind: PeerTimers.Kind, deadline: ContinuousClock.Instant)? {
        var result: (owner: PublicKey, kind: PeerTimers.Kind, deadline: ContinuousClock.Instant)?
        for (key, peer) in peers {
            guard let timer = peer.timers.earliest else { continue }
            if let best = result, best.deadline <= timer.deadline { continue }
            result = (key, timer.kind, timer.deadline)
        }
        return result
    }

    mutating func edit<Result, Failure: Error>(
        _ key: PublicKey,
        _ body: (inout WireGuardDevice, inout Peer) throws(Failure) -> Result
    ) throws(Failure) -> Result? {
        var table: [PublicKey: Peer] = [:]
        swap(&table, &peers)
        guard let position = table.index(forKey: key) else {
            swap(&table, &peers)
            return nil
        }
        defer {
            let (before, after) = table.values[position].syncTabledIndexSlots()
            if before != after {
                for index in before.all where !after.all.contains(index) {
                    indexTable[index] = nil
                }
                for index in after.all {
                    indexTable[index] = key
                }
            }
            swap(&table, &peers)
        }
        return try body(&self, &table.values[position])
    }

    func freshIndex(avoiding peer: Peer) -> UInt32 {
        let taken = peer.localIndices
        while true {
            let index = UInt32.random(in: .min ... .max)
            if indexTable[index] == nil, !taken.contains(index) {
                return index
            }
        }
    }

    func timestamp(at now: ContinuousClock.Instant) -> TAI64N {
        TAI64N(sinceUnixEpoch: wallClockOrigin + (now - monotonicOrigin))
    }
}

extension WireGuardDevice: CustomReflectable {
    public var customMirror: Mirror {
        Mirror(self, children: ["publicKey": publicKey, "peers": Array(peers.values)], displayStyle: .struct)
    }
}
