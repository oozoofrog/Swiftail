import SwiftailBase

extension Magicsock {
    public mutating func setRegions(_ regions: [Region], at now: ContinuousClock.Instant) -> [Output] {
        var random = SystemRandomNumberGenerator()
        return setRegions(regions, at: now, using: &random)
    }

    public mutating func advance(to now: ContinuousClock.Instant) -> [Output] {
        var random = SystemRandomNumberGenerator()
        return advance(to: now, using: &random)
    }

    public var nextDeadline: ContinuousClock.Instant? {
        var earliest = netcheck.nextDeadline
        for entry in peers.values {
            earliest = earliest.earlier(entry.path.nextDeadline).earlier(Self.idleDeadline(of: entry))
        }
        return earliest
    }

    mutating func setRegions(
        _ regions: [Region],
        at now: ContinuousClock.Instant,
        using generator: inout some RandomNumberGenerator
    ) -> [Output] {
        handle(netcheck.setRegions(regions, at: now, using: &generator), at: now, using: &generator)
    }

    mutating func advance(to now: ContinuousClock.Instant, using generator: inout some RandomNumberGenerator) -> [Output] {
        var outputs: [Output] = []
        for key in peerOrder {
            guard let entry = peers[key] else { continue }
            let pathDue = entry.path.nextDeadline.map { $0 <= now } ?? false
            let idleDue = Self.idleDeadline(of: entry).map { $0 <= now } ?? false
            guard pathDue || idleDue else { continue }
            if pathDue, let actions = peers[key]?.path.advance(to: now, using: &generator) {
                outputs += handle(actions, for: key, at: now, using: &generator)
            }
            reportPathChange(of: key, at: now, into: &outputs)
        }
        if let deadline = netcheck.nextDeadline, deadline <= now {
            let actions = netcheck.advance(to: now, isActive: isActive(at: now), using: &generator)
            outputs += handle(actions, at: now, using: &generator)
        }
        return outputs
    }

    func isActive(at now: ContinuousClock.Instant) -> Bool {
        peers.values.contains { entry in
            entry.path.lastSend.map { now - $0 <= PeerPathState.sessionActiveTimeout } ?? false
        }
    }

    mutating func handle(
        _ actions: [Netcheck.Action],
        at now: ContinuousClock.Instant,
        using generator: inout some RandomNumberGenerator
    ) -> [Output] {
        var outputs: [Output] = []
        for action in actions {
            switch action {
            case .sendSTUN(let request, let server):
                outputs.append(.udp(request, to: server))
            case .endpointsChanged(let endpoints):
                outputs.append(.endpointsChanged(endpoints))
            case .homeRegionChanged(let region):
                outputs.append(.homeRegionChanged(region))
            case .endpointsRefreshed:
                outputs += sendPendingCallMeMaybe(at: now, using: &generator)
            }
        }
        return outputs
    }
}
