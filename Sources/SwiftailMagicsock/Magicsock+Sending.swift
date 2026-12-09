import SwiftailBase

extension Magicsock {
    static let endpointsFreshness: Duration = .seconds(27)

    public mutating func send(_ datagram: [UInt8], to peer: NodePublicKey, at now: ContinuousClock.Instant) -> [Output] {
        var random = SystemRandomNumberGenerator()
        return send(datagram, to: peer, at: now, using: &random)
    }

    mutating func send(
        _ datagram: [UInt8],
        to peer: NodePublicKey,
        at now: ContinuousClock.Instant,
        using generator: inout some RandomNumberGenerator
    ) -> [Output] {
        guard let plan = peers[peer]?.path.planSend(at: now, using: &generator) else { return [.dropped(.noRouteToPeer)] }

        var outputs: [Output] = []
        if let udp = plan.udp {
            outputs.append(.udp(datagram, to: udp))
        }
        if plan.derpRegion != 0 {
            outputs.append(.derp(datagram, to: peer, region: plan.derpRegion))
        }
        if outputs.isEmpty {
            outputs.append(.dropped(.noRouteToPeer))
        }
        outputs += handle(plan.actions, for: peer, at: now, using: &generator)
        if netcheck.nextDeadline == nil {
            outputs += handle(netcheck.reSTUN(at: now, using: &generator), at: now, using: &generator)
        }
        reportPathChange(of: peer, at: now, into: &outputs)
        return outputs
    }

    mutating func handle(
        _ actions: [PeerPathState.Action],
        for peer: NodePublicKey,
        at now: ContinuousClock.Instant,
        using generator: inout some RandomNumberGenerator
    ) -> [Output] {
        guard let discoKey = peers[peer]?.discoKey else { return [] }
        var outputs: [Output] = []
        for action in actions {
            switch action {
            case .ping(let txID, let destination):
                if let ping = seal(.ping(txID, nodeKey: nodeKey), to: discoKey, using: &generator) {
                    outputs.append(.udp(ping, to: destination))
                }
            case .callMeMaybe:
                outputs += callMeMaybe(to: peer, at: now, using: &generator)
            }
        }
        return outputs
    }

    mutating func callMeMaybe(
        to peer: NodePublicKey,
        at now: ContinuousClock.Instant,
        using generator: inout some RandomNumberGenerator
    ) -> [Output] {
        guard let entry = peers[peer], let discoKey = entry.discoKey, entry.path.homeDERP != 0 else { return [] }
        guard let refreshed = netcheck.endpointsRefreshedAt, now - refreshed < Self.endpointsFreshness else {
            if !pendingCallMeMaybe.contains(peer) {
                pendingCallMeMaybe.append(peer)
            }
            return handle(netcheck.reSTUN(at: now, using: &generator), at: now, using: &generator)
        }
        let message = DiscoMessage.callMeMaybe(netcheck.endpoints.map(\.address))
        guard let packet = seal(message, to: discoKey, using: &generator) else { return [] }
        return [.derp(packet, to: peer, region: entry.path.homeDERP)]
    }

    mutating func sendPendingCallMeMaybe(at now: ContinuousClock.Instant, using generator: inout some RandomNumberGenerator) -> [Output] {
        let waiting = pendingCallMeMaybe
        pendingCallMeMaybe = []
        var outputs: [Output] = []
        for peer in waiting {
            outputs += callMeMaybe(to: peer, at: now, using: &generator)
        }
        return outputs
    }
}
