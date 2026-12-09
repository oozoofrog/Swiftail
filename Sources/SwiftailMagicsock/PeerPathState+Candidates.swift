import SwiftailBase

extension PeerPathState {
    struct Candidate: Sendable, Equatable {
        let address: IPEndpoint
        var inNetmap = false
        var lastPingReceived: ContinuousClock.Instant?
        var lastPingReceivedTxID: TransactionID?
        var fromCallMeMaybe = false
        var lastPingSent: ContinuousClock.Instant?
    }

    static let maxCandidates = 128
    static let candidatePruneThreshold = 100

    static let recentPingLimit = 32

    mutating func receivePing(_ txID: TransactionID, from source: IPEndpoint, at now: ContinuousClock.Instant) -> Bool {
        guard let address = Self.candidateAddress(source) else { return false }
        let isReplay = recentPingTxIDs.contains(txID)
        if !isReplay {
            if recentPingTxIDs.count >= Self.recentPingLimit {
                recentPingTxIDs.removeFirst()
            }
            recentPingTxIDs.append(txID)
        }
        if let index = candidates.firstIndex(where: { $0.address == address }) {
            let isDuplicate = candidates[index].lastPingReceivedTxID == txID
            candidates[index].lastPingReceivedTxID = txID
            if !isReplay, !isDuplicate, candidates[index].lastPingReceived != nil {
                candidates[index].lastPingReceived = now
            }
            return !isDuplicate
        }
        guard !isReplay else { return true }
        var candidate = Candidate(address: address)
        candidate.lastPingReceived = now
        candidate.lastPingReceivedTxID = txID
        insertCandidate(candidate, at: now)
        if candidates.count > Self.candidatePruneThreshold {
            removeStaleCandidates(at: now)
        }
        return true
    }

    mutating func receiveCallMeMaybe(
        _ endpoints: [IPEndpoint],
        at now: ContinuousClock.Instant,
        using generator: inout some RandomNumberGenerator
    ) -> [Action] {
        let wanted = Self.candidateAddresses(endpoints)
        let wantedSet = Set(wanted)
        candidates.removeAll { $0.fromCallMeMaybe && !wantedSet.contains($0.address) }
        dropBestAddrIfRemoved()
        for index in candidates.indices where wantedSet.contains(candidates[index].address) {
            candidates[index].fromCallMeMaybe = true
        }
        let known = Set(candidates.map(\.address))
        for address in wanted where !known.contains(address) {
            insertCandidate(Candidate(address: address, fromCallMeMaybe: true), at: now)
        }
        for index in candidates.indices {
            candidates[index].lastPingSent = nil
        }
        return pingAllCandidates(at: now, sendCallMeMaybe: false, using: &generator)
    }

    mutating func replaceNetmapCandidates(with endpoints: [IPEndpoint], at now: ContinuousClock.Instant) {
        let wanted = Self.candidateAddresses(endpoints)
        let wantedSet = Set(wanted)
        for index in candidates.indices {
            candidates[index].inNetmap = wantedSet.contains(candidates[index].address)
        }
        removeStaleCandidates(at: now)
        let known = Set(candidates.map(\.address))
        for address in wanted where !known.contains(address) {
            insertCandidate(Candidate(address: address, inNetmap: true), at: now)
        }
    }

    mutating func removeStaleCandidates(at now: ContinuousClock.Instant) {
        candidates.removeAll { candidate in
            if candidate.fromCallMeMaybe { return false }
            guard let received = candidate.lastPingReceived else { return !candidate.inNetmap }
            return now - received > Self.sessionActiveTimeout
        }
        dropBestAddrIfRemoved()
    }

    private mutating func insertCandidate(_ candidate: Candidate, at now: ContinuousClock.Instant) {
        if candidates.count >= Self.maxCandidates {
            removeStaleCandidates(at: now)
        }
        if candidates.count >= Self.maxCandidates {
            var oldest: (index: Int, received: ContinuousClock.Instant)?
            for (index, existing) in candidates.enumerated() {
                guard let received = existing.lastPingReceived, !existing.inNetmap, !existing.fromCallMeMaybe,
                      existing.address != bestAddr?.address
                else { continue }
                if oldest.map({ received < $0.received }) ?? true {
                    oldest = (index, received)
                }
            }
            guard let oldest else { return }
            candidates.remove(at: oldest.index)
        }
        candidates.append(candidate)
    }

    private mutating func dropBestAddrIfRemoved() {
        if let bestAddr, !candidates.contains(where: { $0.address == bestAddr.address }) {
            clearBestAddr(because: .candidateRemoved)
        }
    }

    static func candidateAddresses(_ endpoints: [IPEndpoint]) -> [IPEndpoint] {
        var seen: Set<IPEndpoint> = []
        return endpoints.compactMap(candidateAddress).filter { seen.insert($0).inserted }
    }

    static func candidateAddress(_ endpoint: IPEndpoint) -> IPEndpoint? {
        guard endpoint.port != 0 else { return nil }
        let unmapped = endpoint.address.unmapped
        return unmapped.isIPv4 ? IPEndpoint(address: unmapped, port: endpoint.port) : nil
    }
}
