import Foundation
import SwiftailTKA

public enum MapError: Error, Sendable, Equatable {
    case frameTooLarge
    case malformed
    case missingSelfNode
    case stateTooLarge
}

public struct Netmap: Sendable, Equatable {
    public var selfNode: Node
    public var peers: [Node]
    public var derpMap: DERPMap?
    public var dnsConfig: DNSConfig?
    public var packetFilter: [FilterRule]
    public var userProfiles: [Int64: UserProfile]
    public var domain: String
    public var controlTime: Date?
    public var tailnetLock = TailnetLockStatus()
}

extension Netmap {
    package static func magicDNSSuffix(ofNodeName name: String) -> String {
        let trimmed = String(name.drop { $0 == "." }.reversed().drop { $0 == "." }.reversed())
        guard let dot = trimmed.firstIndex(of: ".") else { return trimmed }
        return String(trimmed[trimmed.index(after: dot)...])
    }

    func filtered(by authority: Authority, lockKey: NLPublicKey) -> Netmap {
        let admitted = authority.state.admitted(peers.map {
            PeerCredential(nodeKey: $0.key, keySignature: $0.keySignature, unsignedPeerAPIOnly: $0.unsignedPeerAPIOnly)
        })
        var result = self
        result.peers = zip(peers, admitted).compactMap { peer, isAdmitted in isAdmitted ? peer : nil }
        result.tailnetLock = TailnetLockStatus(
            mode: .enforcing, head: authority.head.text, filteredPeerCount: peers.count - result.peers.count
        )
        do {
            _ = try authority.state.authorize(selfNode.key, keySignature: selfNode.keySignature)
        } catch {
            result.tailnetLock.signingRequest = TailnetLockStatus.SigningRequest(
                nodeKey: selfNode.key.description, lockKey: lockKey.commandLineDescription
            )
        }
        return result
    }

    func withholdingPeers() -> Netmap {
        var result = self
        result.peers = []
        result.tailnetLock = TailnetLockStatus(mode: .unverified, filteredPeerCount: peers.count)
        return result
    }
}
