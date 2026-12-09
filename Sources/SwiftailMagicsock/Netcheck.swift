import SwiftailBase

struct Netcheck: Sendable {
    enum Action: Sendable, Equatable {
        case sendSTUN([UInt8], to: IPEndpoint)
        case endpointsChanged([Magicsock.Endpoint])
        case homeRegionChanged(Int64)
        case endpointsRefreshed
    }

    static let requestsPerRegion = 3
    static let retransmitInterval = Duration.milliseconds(100)
    static let roundTimeout = Duration.seconds(3)
    static let periodicIntervalMilliseconds = 20_000...26_000
    static let historyRetention = Duration.seconds(5 * 60 + 5)
    static let homeAbsoluteDifference = Duration.milliseconds(10)
    static let homeFrameRecency = Duration.seconds(8)
    static let homeKeepAliveTimeout = Duration.seconds(120)

    private(set) var localPort: UInt16
    private(set) var localAddresses: [IPAddress]
    private(set) var loopbackAddresses: [IPAddress]

    var regions: [Magicsock.Region] = []
    var round: Round?
    var periodicAt: ContinuousClock.Instant?
    var periodicInterval = Duration.milliseconds(Self.periodicIntervalMilliseconds.lowerBound)
    var isActive = true
    var history: [LatencyRecord] = []
    var derpActivity: [Int64: ContinuousClock.Instant] = [:]

    var homeRegion: Int64 = 0
    var measuredHome: Int64 = 0
    var endpoints: [Magicsock.Endpoint] = []
    var endpointsRefreshedAt: ContinuousClock.Instant?

    init(localPort: UInt16, localAddresses: [IPAddress], loopbackAddresses: [IPAddress]) {
        self.localPort = localPort
        self.localAddresses = localAddresses
        self.loopbackAddresses = loopbackAddresses
    }

    mutating func setRegions(
        _ regions: [Magicsock.Region],
        at now: ContinuousClock.Instant,
        using generator: inout some RandomNumberGenerator
    ) -> [Action] {
        var unique: [Magicsock.Region] = []
        for region in regions where !unique.contains(where: { $0.id == region.id }) {
            unique.append(region)
        }
        guard unique != self.regions else { return [] }
        self.regions = unique
        derpActivity = derpActivity.filter { id, _ in unique.contains { $0.id == id } }
        round = nil
        periodicAt = nil
        guard let fallback = unique.map(\.id).min() else { return [] }

        var actions: [Action] = []
        if !unique.contains(where: { $0.id == measuredHome }) {
            measuredHome = 0
        }
        if homeRegion == 0 || !unique.contains(where: { $0.id == homeRegion }) {
            homeRegion = fallback
            actions.append(.homeRegionChanged(fallback))
        }
        isActive = true
        actions += startRound(at: now, using: &generator)
        return actions
    }

    mutating func reSTUN(at now: ContinuousClock.Instant, using generator: inout some RandomNumberGenerator) -> [Action] {
        guard round == nil, !regions.isEmpty else { return [] }
        isActive = true
        return startRound(at: now, using: &generator)
    }

    mutating func rebind(
        localPort: UInt16,
        localAddresses: [IPAddress],
        loopbackAddresses: [IPAddress],
        at now: ContinuousClock.Instant,
        using generator: inout some RandomNumberGenerator
    ) -> [Action] {
        self.localPort = localPort
        self.localAddresses = localAddresses
        self.loopbackAddresses = loopbackAddresses
        round = nil
        periodicAt = nil
        endpointsRefreshedAt = nil
        return reSTUN(at: now, using: &generator)
    }

    mutating func noteDERPActivity(region: Int64, at now: ContinuousClock.Instant) {
        guard regions.contains(where: { $0.id == region }) else { return }
        derpActivity[region] = now
    }

    mutating func advance(
        to now: ContinuousClock.Instant,
        isActive: Bool,
        using generator: inout some RandomNumberGenerator
    ) -> [Action] {
        self.isActive = isActive
        if !isActive { periodicAt = nil }
        if let round {
            if now >= round.start + Self.roundTimeout {
                return finishRound(at: now)
            }
            return sendDueRequests(at: now, using: &generator)
        }
        if let periodicAt, now >= periodicAt {
            return startRound(at: now, using: &generator)
        }
        return []
    }

    var nextDeadline: ContinuousClock.Instant? {
        guard let round else { return periodicAt }
        return periodicAt.earlier(round.start + Self.roundTimeout).earlier(round.pending.first?.due)
    }

    static func nanoseconds(_ duration: Duration) -> Int64 {
        duration.clampedNanoseconds
    }

    struct LatencyRecord: Sendable, Equatable {
        var at: ContinuousClock.Instant
        var latency: [Int64: Int64]
    }

    func endpointList(from round: Round) -> [Magicsock.Endpoint] {
        let global = round.observations.enumerated()
            .filter { $0.offset == 0 || $0.element.count > 1 }
            .map(\.element.address)
        let local = localAddresses.map { IPEndpoint(address: $0, port: localPort) }
        let fallback = global.isEmpty && local.isEmpty ? loopbackAddresses.map { IPEndpoint(address: $0, port: localPort) } : []

        var list: [Magicsock.Endpoint] = []
        let candidates = global.map { ($0, Magicsock.Endpoint.Source.stun) } + (local + fallback).map { ($0, .local) }
        for (address, source) in candidates where !list.contains(where: { $0.address == address }) {
            list.append(Magicsock.Endpoint(address: address, source: source))
        }
        return list
    }

    static func sameSet(_ first: [Magicsock.Endpoint], _ second: [Magicsock.Endpoint]) -> Bool {
        first.count == second.count && first.allSatisfy { second.contains($0) }
    }

    mutating func selectHome(after round: Round, at now: ContinuousClock.Instant) -> Int64 {
        history.append(LatencyRecord(at: now, latency: round.latency))
        history.removeAll { $0.at.duration(to: now) > Self.historyRetention }

        let scores = Dictionary(regions.map { ($0.id, $0.score) }, uniquingKeysWith: { first, _ in first })
        func scaled(_ latency: Int64, region: Int64) -> Int64 {
            Self.scaled(latency, by: scores[region] ?? 0)
        }

        let previous = measuredHome
        var candidate: Int64 = 0
        var bestRecent: Int64 = 0
        var currentLatencyOfPrevious: Int64?
        for region in round.latency.keys.sorted() {
            let recent = history.compactMap { $0.latency[region] }.min() ?? 0
            let best = scaled(recent, region: region)
            if candidate == 0 || best < bestRecent {
                candidate = region
                bestRecent = best
            }
            if region == previous, let latency = round.latency[region] {
                currentLatencyOfPrevious = scaled(latency, region: region)
            }
        }

        let lastHeard = derpActivity[previous]
        guard candidate != 0 else {
            let keepsAlive = lastHeard.map { $0 > now - Self.homeKeepAliveTimeout } ?? false
            measuredHome = keepsAlive ? previous : 0
            return homeRegion != 0 ? homeRegion : regions.map(\.id).min() ?? 0
        }
        measuredHome = keptHome(
            previous: previous, candidate: candidate, bestRecent: bestRecent,
            currentLatencyOfPrevious: currentLatencyOfPrevious,
            heardRecently: lastHeard.map { $0 > round.start || $0 > now - Self.homeFrameRecency } ?? false
        )
        return measuredHome
    }

    private func keptHome(
        previous: Int64, candidate: Int64, bestRecent: Int64, currentLatencyOfPrevious: Int64?, heardRecently: Bool
    ) -> Int64 {
        guard previous != 0, candidate != previous else { return candidate }
        guard currentLatencyOfPrevious != nil || heardRecently else { return candidate }
        let current = currentLatencyOfPrevious ?? 0
        if current - bestRecent < Self.nanoseconds(Self.homeAbsoluteDifference) || bestRecent > current / 3 * 2 {
            return previous
        }
        return candidate
    }

    static func scaled(_ nanoseconds: Int64, by score: Double) -> Int64 {
        guard score > 0 else { return nanoseconds }
        let value = Double(nanoseconds) * score
        guard value < Double(Int64.max) else { return .max }
        return Int64(value)
    }
}
