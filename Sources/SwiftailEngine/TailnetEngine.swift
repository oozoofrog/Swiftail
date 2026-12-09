import CryptoKit
import Foundation
import SwiftailBase
import SwiftailControl
import SwiftailWireGuard

public struct TailnetEngine: Sendable {
    public enum Output: Sendable, Equatable {
        case datagram([UInt8], to: NodePublicKey)
        case ipPacket([UInt8])
        case dropped(Drop)
        case cookieReply([UInt8])
        case discoKeyAdvertised(DiscoPublicKey, from: NodePublicKey)
    }

    public typealias Source = WireGuardDevice.Source

    public enum Drop: Sendable, Equatable {
        case inbound(PacketFilter.DropReason)
        case malformedPacket, unsupportedPacket, consumedControlPacket, serviceIPPacket, noPeerForDestination
        case wireGuard(WireGuardError)
    }

    private static let maximumExpiryCheckInterval = Duration.seconds(24 * 60 * 60)

    var device: WireGuardDevice
    let discoKey: DiscoPublicKey
    var filter = PacketFilter.allowNone
    var peers: [NodePublicKey: EnginePeer] = [:]
    package private(set) var addressOwners: [IPAddress: Node] = [:]
    private var netmap: Netmap?
    private var keyExpiryDeadline: ContinuousClock.Instant?
    var resolver = MagicDNSResolver(netmap: nil, localZones: [])
    var localAddresses: Set<IPAddress> = []
    private var clockAnchor: ContinuousClock.Instant
    private var wallClockAnchor: Date

    public init(
        nodeKey: Curve25519.KeyAgreement.PrivateKey,
        discoKey: DiscoPublicKey,
        now: ContinuousClock.Instant,
        wallClock: Date
    ) {
        device = WireGuardDevice(privateKey: nodeKey, now: now, wallClock: wallClock)
        self.discoKey = discoKey
        clockAnchor = now
        wallClockAnchor = wallClock
    }

    public mutating func apply(_ netmap: Netmap, at now: ContinuousClock.Instant, wallClock: Date) -> [Output] {
        clockAnchor = now
        wallClockAnchor = wallClock
        self.netmap = netmap
        let localAddresses = netmap.selfNode.addresses.filter(\.isSingleAddress).map(\.address)
        self.localAddresses = Set(localAddresses)
        filter.replaceRules(netmap.packetFilter, localAddresses: localAddresses)
        applyKeyExpiry(at: now)
        return []
    }

    public mutating func advance(to now: ContinuousClock.Instant) -> [Output] {
        if recomputesPeers(at: now) { applyKeyExpiry(at: now) }
        return route(device.advance(to: now))
    }

    package func recomputesPeers(at now: ContinuousClock.Instant) -> Bool {
        keyExpiryDeadline.map { $0 <= now } ?? false
    }

    public var nextDeadline: ContinuousClock.Instant? {
        device.nextDeadline.earlier(keyExpiryDeadline)
    }

    private mutating func applyKeyExpiry(at now: ContinuousClock.Instant) {
        guard let netmap else { return }
        let wallNow = wallClock(at: now)
        configurePeers(in: netmap, wallNow: wallNow)
        resolver = netmap.selfNode.isExpired(at: wallNow)
            ? MagicDNSResolver(netmap: nil, localZones: [])
            : MagicDNSResolver(netmap: netmap, localZones: TunnelNetworkSettings.localZones(in: netmap, at: wallNow))
        keyExpiryDeadline = nextExpiry(in: netmap, after: wallNow).map { now + $0 }
    }

    private mutating func configurePeers(in netmap: Netmap, wallNow: Date) {
        let eligible = EnginePeer.eligibleNodes(in: netmap, at: wallNow)
        let current = Dictionary(uniqueKeysWithValues: eligible.map { ($0.peer.key, $0.peer) })
        for key in peers.keys where current[key] == nil {
            device.removePeer(PublicKey(key))
        }
        for (node, peer) in eligible {
            device.addPeer(PublicKey(peer.key), allowedIPs: peer.allowedIPs)
            let advertisement = node.addresses.first.flatMap {
                TSMPDiscoKeyAdvertisement(selfAddresses: netmap.selfNode.addresses, destination: $0.address, key: discoKey)
            }
            try? device.setPriorityMessage(advertisement?.bytes, for: PublicKey(peer.key))
        }
        peers = current
        addressOwners = EnginePeer.addressOwners(of: eligible)
    }

    private func nextExpiry(in netmap: Netmap, after wallNow: Date) -> Duration? {
        let upcoming = (netmap.peers + [netmap.selfNode]).compactMap(\.keyExpiry).filter { $0 > wallNow }.min()
        return upcoming.map { min(.seconds($0.timeIntervalSince(wallNow)), Self.maximumExpiryCheckInterval) }
    }

    func wallClock(at now: ContinuousClock.Instant) -> Date {
        let elapsed = (now - clockAnchor).components
        return wallClockAnchor.addingTimeInterval(Double(elapsed.seconds) + Double(elapsed.attoseconds) / 1e18)
    }
}

extension TailnetEngine: CustomReflectable {
    public var customMirror: Mirror {
        Mirror(self, children: ["publicKey": NodePublicKey(device.publicKey), "peerCount": peers.count], displayStyle: .struct)
    }
}

extension PublicKey {
    init(_ key: NodePublicKey) {
        guard let value = PublicKey(rawValue: key.rawValue) else { preconditionFailure("The node key must be 32 bytes") }
        self = value
    }
}

extension NodePublicKey {
    init(_ key: PublicKey) {
        guard let value = NodePublicKey(rawValue: key.rawValue) else { preconditionFailure("The WireGuard key must be 32 bytes") }
        self = value
    }
}
