import SwiftailBase

extension Netcheck {
    struct PendingRequest: Sendable, Equatable {
        var due: ContinuousClock.Instant
        var region: Int64
        var server: IPEndpoint
    }

    struct SentRequest: Sendable, Equatable {
        var region: Int64
        var sentAt: ContinuousClock.Instant
    }

    struct Round: Sendable {
        let start: ContinuousClock.Instant
        var pending: [PendingRequest]
        var inFlight: [TransactionID: SentRequest] = [:]
        let expected: Set<Int64>
        var latency: [Int64: Int64] = [:]
        var observations: [(address: IPEndpoint, count: Int)] = []
    }

    mutating func startRound(at now: ContinuousClock.Instant, using generator: inout some RandomNumberGenerator) -> [Action] {
        periodicAt = nil
        periodicInterval = .milliseconds(Int.random(in: Self.periodicIntervalMilliseconds, using: &generator))
        var pending: [PendingRequest] = []
        for attempt in 0..<Self.requestsPerRegion {
            for region in regions where !region.stunServers.isEmpty {
                pending.append(PendingRequest(
                    due: now + Self.retransmitInterval * attempt,
                    region: region.id,
                    server: region.stunServers[attempt % region.stunServers.count]
                ))
            }
        }
        let expected = Set(regions.filter { !$0.stunServers.isEmpty }.map(\.id))
        round = Round(start: now, pending: pending, expected: expected)

        var actions = sendDueRequests(at: now, using: &generator)
        if expected.isEmpty { actions += finishRound(at: now) }
        return actions
    }

    mutating func sendDueRequests(at now: ContinuousClock.Instant, using generator: inout some RandomNumberGenerator) -> [Action] {
        guard var current = round else { return [] }
        let dueCount = current.pending.prefix(while: { $0.due <= now }).count
        var actions: [Action] = []
        for request in current.pending.prefix(dueCount) {
            let txID = TransactionID.random(using: &generator)
            current.inFlight[txID] = SentRequest(region: request.region, sentAt: now)
            actions.append(.sendSTUN(STUNMessage.bindingRequest(txID), to: request.server))
        }
        current.pending.removeFirst(dueCount)
        round = current
        return actions
    }

    mutating func receive(
        _ txID: TransactionID,
        mapped: IPEndpoint,
        at now: ContinuousClock.Instant
    ) -> [Action]? {
        guard var current = round, let sent = current.inFlight.removeValue(forKey: txID) else { return nil }
        let elapsed = Self.nanoseconds(sent.sentAt.duration(to: now))
        current.latency[sent.region] = min(current.latency[sent.region] ?? .max, elapsed)
        current.pending.removeAll { $0.region == sent.region }
        if mapped.address.isIPv4, mapped.port != 0 {
            if let index = current.observations.firstIndex(where: { $0.address == mapped }) {
                current.observations[index].count += 1
            } else {
                current.observations.append((mapped, 1))
            }
        }
        round = current
        guard current.expected.isSubset(of: Set(current.latency.keys)) else { return [] }
        return finishRound(at: now)
    }

    mutating func finishRound(at now: ContinuousClock.Instant) -> [Action] {
        guard let finished = round else { return [] }
        round = nil
        periodicAt = isActive ? now + periodicInterval : nil

        var actions: [Action] = []
        let newEndpoints = endpointList(from: finished)
        if !Self.sameSet(newEndpoints, endpoints) {
            actions.append(.endpointsChanged(newEndpoints))
        }
        endpoints = newEndpoints
        endpointsRefreshedAt = now

        let newHome = selectHome(after: finished, at: now)
        if newHome != homeRegion {
            homeRegion = newHome
            actions.append(.homeRegionChanged(newHome))
        }
        actions.append(.endpointsRefreshed)
        return actions
    }
}
