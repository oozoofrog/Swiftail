import SwiftailBase

package struct PeerCredential: Sendable {
    package var nodeKey: NodePublicKey
    package var keySignature: [UInt8]
    package var unsignedPeerAPIOnly: Bool

    package init(nodeKey: NodePublicKey, keySignature: [UInt8], unsignedPeerAPIOnly: Bool) {
        self.nodeKey = nodeKey
        self.keySignature = keySignature
        self.unsignedPeerAPIOnly = unsignedPeerAPIOnly
    }
}

extension AuthorityState {
    package func admitted(_ peers: [PeerCredential]) -> [Bool] {
        var rejected = [Bool](repeating: false, count: peers.count)
        var obsolete: Set<NodePublicKey> = []
        var groups: [(rotationKey: [UInt8], members: [(nodeKey: NodePublicKey, previousKeyCount: Int)])] = []
        for (index, peer) in peers.enumerated() where !peer.unsignedPeerAPIOnly {
            let details: RotationDetails?
            do {
                details = try authorize(peer.nodeKey, keySignature: peer.keySignature)
            } catch {
                rejected[index] = true
                continue
            }
            guard let details else { continue }
            obsolete.formUnion(details.previousNodeKeys)
            guard details.initialSignature.kind == NodeKeySignature.Kind.direct else { continue }
            let member = (nodeKey: peer.nodeKey, previousKeyCount: details.previousNodeKeys.count)
            let rotationKey = details.initialSignature.wrappingPublicKey
            if let group = groups.firstIndex(where: { $0.rotationKey == rotationKey }) {
                groups[group].members.append(member)
            } else {
                groups.append((rotationKey, [member]))
            }
        }
        for group in groups {
            let members = group.members.filter { !obsolete.contains($0.nodeKey) }
            guard let longest = members.map(\.previousKeyCount).max() else { continue }
            let isUnique = members.count(where: { $0.previousKeyCount == longest }) == 1
            obsolete.formUnion(members.filter { !isUnique || $0.previousKeyCount != longest }.map(\.nodeKey))
        }
        return peers.indices.map { !rejected[$0] && !obsolete.contains(peers[$0].nodeKey) }
    }
}
