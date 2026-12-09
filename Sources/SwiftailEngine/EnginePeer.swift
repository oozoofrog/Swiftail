import Foundation
import SwiftailBase
import SwiftailControl

public struct EnginePeer: Sendable, Equatable {
    public var key: NodePublicKey
    public var name: String
    public var allowedIPs: [IPPrefix]
    public var homeDERP: Int64
    public var discoKey: DiscoPublicKey
    public var endpoints: [IPEndpoint]

    public static func peers(in netmap: Netmap, at now: Date) -> [EnginePeer] {
        eligibleNodes(in: netmap, at: now).map(\.peer)
    }

    package static func addressOwners(in netmap: Netmap, at now: Date) -> [IPAddress: Node] {
        addressOwners(of: eligibleNodes(in: netmap, at: now))
    }

    static func addressOwners(of eligible: [(node: Node, peer: EnginePeer)]) -> [IPAddress: Node] {
        var owners: [IPAddress: Node] = [:]
        for (node, peer) in eligible {
            for prefix in peer.allowedIPs where prefix.isSingleAddress { owners[prefix.address] = node }
        }
        return owners
    }

    static func eligibleNodes(in netmap: Netmap, at now: Date) -> [(node: Node, peer: EnginePeer)] {
        var claimedKeys: Set<NodePublicKey> = []
        var claimedPrefixes = Set(netmap.selfNode.addresses)
        var result: [(node: Node, peer: EnginePeer)] = []
        for node in netmap.peers.sorted(by: { $0.id < $1.id }) {
            guard var peer = EnginePeer(node: node, at: now), !claimedKeys.contains(peer.key) else { continue }
            peer.allowedIPs.removeAll { claimedPrefixes.contains($0) }
            guard !peer.allowedIPs.isEmpty else { continue }
            claimedKeys.insert(peer.key)
            claimedPrefixes.formUnion(peer.allowedIPs)
            result.append((node, peer))
        }
        return result
    }

    private init?(node: Node, at now: Date) {
        guard node.id != 0, !node.key.isZero, !node.isExpired(at: now),
              !(node.discoKey.isZero && node.homeDERP == 0), Self.isSupported(node)
        else { return nil }

        var allowedIPs: [IPPrefix] = []
        for prefix in node.allowedIPs
        where prefix.isSingleAddress && !prefix.address.isIPv4Mapped && !allowedIPs.contains(prefix) {
            if prefix.address.isTailscaleAddress || node.addresses.contains(prefix) {
                allowedIPs.append(prefix)
            }
        }
        guard !allowedIPs.isEmpty else { return nil }

        key = node.key
        name = node.name
        self.allowedIPs = allowedIPs
        homeDERP = node.homeDERP
        discoKey = node.discoKey
        endpoints = node.endpoints
    }

    private static func isSupported(_ node: Node) -> Bool {
        !node.isWireGuardOnly && !node.isJailed && !node.unsignedPeerAPIOnly
            && node.selfNodeV4MasqAddrForThisPeer == nil && node.selfNodeV6MasqAddrForThisPeer == nil
    }
}

extension Node {
    func isExpired(at now: Date) -> Bool {
        expired || (keyExpiry.map { $0 <= now } ?? false)
    }
}
