import SwiftailBase

extension Magicsock {
    public mutating func setPeers(_ newPeers: [Peer], at now: ContinuousClock.Instant) -> [Output] {
        var table: [DiscoPublicKey: DiscoKeyHolders] = [:]
        var entries: [NodePublicKey: PeerEntry] = [:]
        var order: [NodePublicKey] = []
        for peer in newPeers where entries[peer.key] == nil {
            let netmapKey = hold(peer.discoKey, for: peer.key, in: &table)
            _ = hold(peers[peer.key]?.discoKeys.tsmp, for: peer.key, in: &table)
            entries[peer.key] = updatedEntry(peers[peer.key], with: peer, netmapKey: netmapKey, at: now)
            order.append(peer.key)
        }

        var outputs: [Output] = []
        for key in peerOrder where entries[key] == nil && peers[key]?.reportedPath != nil {
            outputs.append(.pathChanged(key, nil))
        }
        peers = entries
        peerOrder = order
        discoPeers = table
        pendingCallMeMaybe.removeAll { entries[$0]?.discoKey == nil }
        for key in order {
            reportPathChange(of: key, at: now, into: &outputs)
        }
        return outputs
    }

    public mutating func receiveDiscoKeyAdvertisement(
        _ key: DiscoPublicKey,
        from peer: NodePublicKey,
        at now: ContinuousClock.Instant
    ) -> [Output] {
        guard !key.isZero, var entry = peers[peer], entry.discoKeys.tsmp != key,
              let sharedKey = sharedKey(for: key)
        else { return [] }
        let previous = entry.discoKeys.tsmp
        if entry.discoKeys.updateTSMP(key) {
            entry.path.resetForNewDiscoKey()
        }
        peers[peer] = entry
        Self.addHolder(peer, for: key, sharedKey: sharedKey, in: &discoPeers)
        if let previous, previous != entry.discoKeys.netmap {
            release(previous, from: peer)
        }
        var outputs: [Output] = []
        reportPathChange(of: peer, at: now, into: &outputs)
        return outputs
    }

    mutating func noteDiscoKeySeen(_ key: DiscoPublicKey, from peer: NodePublicKey) -> Bool {
        guard let seen = peers[peer]?.discoKeys.noteSeen(key) else { return false }
        if seen.changed {
            peers[peer]?.path.resetForNewDiscoKey()
        }
        return seen.known
    }

    private func hold(_ key: DiscoPublicKey?, for node: NodePublicKey, in table: inout [DiscoPublicKey: DiscoKeyHolders]) -> DiscoPublicKey? {
        guard let key, !key.isZero, let shared = sharedKey(for: key, in: table) else { return nil }
        Self.addHolder(node, for: key, sharedKey: shared, in: &table)
        return key
    }

    private static func addHolder(
        _ node: NodePublicKey,
        for key: DiscoPublicKey,
        sharedKey: DiscoSharedKey,
        in table: inout [DiscoPublicKey: DiscoKeyHolders]
    ) {
        var holders = table[key] ?? DiscoKeyHolders(sharedKey: sharedKey, nodes: [])
        if !holders.nodes.contains(node) { holders.nodes.append(node) }
        table[key] = holders
    }

    private mutating func release(_ key: DiscoPublicKey, from node: NodePublicKey) {
        discoPeers[key]?.nodes.removeAll { $0 == node }
        if discoPeers[key]?.nodes.isEmpty == true {
            discoPeers[key] = nil
        }
    }

    private func sharedKey(for key: DiscoPublicKey, in table: [DiscoPublicKey: DiscoKeyHolders]? = nil) -> DiscoSharedKey? {
        if let cached = table?[key]?.sharedKey ?? discoPeers[key]?.sharedKey { return cached }
        return try? DiscoSharedKey(privateKey: discoPrivateKey, peerPublicKey: key)
    }

    private func updatedEntry(
        _ existing: PeerEntry?,
        with peer: Peer,
        netmapKey: DiscoPublicKey?,
        at now: ContinuousClock.Instant
    ) -> PeerEntry {
        var keys = existing?.discoKeys ?? PeerDiscoKeys()
        let changed = keys.updateNetmap(netmapKey)
        let endpoints = keys.active == nil ? [] : peer.endpoints
        guard var entry = existing else {
            return PeerEntry(discoKeys: keys, path: PeerPathState(homeDERP: peer.homeDERP, endpoints: endpoints))
        }
        if changed {
            if keys.active == nil {
                entry.path = PeerPathState(homeDERP: peer.homeDERP, endpoints: [])
            } else {
                entry.path.resetForNewDiscoKey()
            }
        }
        entry.path.update(homeDERP: peer.homeDERP, endpoints: endpoints, at: now)
        entry.discoKeys = keys
        return entry
    }
}
