import SwiftailBase

public enum PeerPath: Sendable, Equatable {
    case direct(IPEndpoint)
    case relayed(derpRegion: Int64)
}

package enum PathDowngrade: Sendable, Equatable {
    case trustExpired
    case candidateRemoved
    case rebind
    case discoKeyChanged
    case idle
    case peerRemoved
}

struct PeerPathState: Sendable {
    enum Action: Sendable, Equatable {
        case ping(TransactionID, to: IPEndpoint)
        case callMeMaybe
    }

    struct SendPlan: Sendable, Equatable {
        var udp: IPEndpoint?
        var derpRegion: Int64
        var actions: [Action]
    }

    struct SentPing: Sendable, Equatable {
        let destination: IPEndpoint
        let sentAt: ContinuousClock.Instant
    }

    struct AddressQuality: Sendable, Equatable {
        var address: IPEndpoint
        var latency: Duration
    }

    static let pingTimeout: Duration = .seconds(5)
    static let pingInterval: Duration = .seconds(5)
    static let heartbeatInterval: Duration = .seconds(3)
    static let trustDuration: Duration = .milliseconds(6500)
    static let sessionActiveTimeout: Duration = .seconds(45)
    static let goodEnoughLatency: Duration = .milliseconds(5)
    static let upgradeInterval: Duration = .seconds(60)
    static let maxSentPings = 128

    private(set) var homeDERP: Int64
    var candidates: [Candidate] = []
    var recentPingTxIDs: [TransactionID] = []
    var sentPings: [TransactionID: SentPing] = [:]
    var bestAddr: AddressQuality?
    var trustedUntil: ContinuousClock.Instant?
    var lastFullPing: ContinuousClock.Instant?
    var heartbeatDeadline: ContinuousClock.Instant?
    private(set) var lastSend: ContinuousClock.Instant?
    private(set) var bestAddrLoss: PathDowngrade?

    init(homeDERP: Int64, endpoints: [IPEndpoint]) {
        self.homeDERP = homeDERP
        candidates = Self.candidateAddresses(endpoints).prefix(Self.maxCandidates).map {
            Candidate(address: $0, inNetmap: true)
        }
    }

    mutating func update(homeDERP: Int64, endpoints: [IPEndpoint], at now: ContinuousClock.Instant) {
        self.homeDERP = homeDERP
        replaceNetmapCandidates(with: endpoints, at: now)
    }

    mutating func resetForNewDiscoKey() {
        recentPingTxIDs = []
        trustedUntil = nil
        lastSend = nil
        lastFullPing = nil
        sentPings = [:]
        for index in candidates.indices {
            candidates[index].lastPingSent = nil
        }
    }

    mutating func noteConnectivityChange() {
        clearBestAddr(because: .rebind)
        sentPings = [:]
        for index in candidates.indices {
            candidates[index].lastPingSent = nil
            candidates[index].lastPingReceivedTxID = nil
        }
    }

    mutating func planSend(at now: ContinuousClock.Instant, using generator: inout some RandomNumberGenerator) -> SendPlan {
        let trusted = isTrusted(at: now)
        let udp = bestAddr?.address
        let derpRegion = trusted ? 0 : homeDERP
        let actions = trusted ? [] : pingAllCandidates(at: now, sendCallMeMaybe: true, using: &generator)
        lastSend = now
        if heartbeatDeadline == nil {
            heartbeatDeadline = now + Self.heartbeatInterval
        }
        return SendPlan(udp: udp, derpRegion: derpRegion, actions: actions)
    }

    mutating func advance(to now: ContinuousClock.Instant, using generator: inout some RandomNumberGenerator) -> [Action] {
        expirePings(at: now)
        var actions: [Action] = []
        if let deadline = heartbeatDeadline, deadline <= now {
            actions = heartbeat(at: now, using: &generator)
        }
        if let until = trustedUntil, now > until {
            trustedUntil = nil
        }
        return actions
    }

    var nextDeadline: ContinuousClock.Instant? {
        var earliest = heartbeatDeadline.earlier(trustedUntil.map { $0 + .nanoseconds(1) })
        for ping in sentPings.values {
            earliest = earliest.earlier(ping.sentAt + Self.pingTimeout)
        }
        return earliest
    }

    func path(at now: ContinuousClock.Instant) -> PeerPath {
        if let bestAddr, isTrusted(at: now) {
            return .direct(bestAddr.address)
        }
        return .relayed(derpRegion: homeDERP)
    }

    func isTrusted(at now: ContinuousClock.Instant) -> Bool {
        guard bestAddr != nil, let trustedUntil else { return false }
        return now <= trustedUntil
    }

    mutating func clearBestAddr(because loss: PathDowngrade) {
        bestAddr = nil
        trustedUntil = nil
        bestAddrLoss = loss
    }

    mutating func receivePong(_ txID: TransactionID, from source: IPEndpoint?, at now: ContinuousClock.Instant) -> Bool {
        guard let ping = sentPings[txID], now < ping.sentAt + Self.pingTimeout else { return false }
        sentPings[txID] = nil
        guard source != nil else { return true }
        guard candidates.contains(where: { $0.address == ping.destination }) else { return true }

        let pong = AddressQuality(address: ping.destination, latency: max(.zero, now - ping.sentAt))
        if Self.isBetter(pong, than: bestAddr) || !isTrusted(at: now) {
            bestAddr = pong
        }
        if bestAddr?.address == pong.address {
            bestAddr?.latency = pong.latency
            trustedUntil = now + Self.trustDuration
        }
        return true
    }

    mutating func pingAllCandidates(
        at now: ContinuousClock.Instant,
        sendCallMeMaybe: Bool,
        using generator: inout some RandomNumberGenerator
    ) -> [Action] {
        lastFullPing = now
        removeStaleCandidates(at: now)
        var actions: [Action] = []
        for candidate in candidates {
            if let lastPingSent = candidate.lastPingSent, now - lastPingSent < Self.pingInterval { continue }
            if let ping = startPing(to: candidate.address, at: now, using: &generator) {
                actions.append(ping)
            }
        }
        if !actions.isEmpty, sendCallMeMaybe, homeDERP != 0 {
            actions.append(.callMeMaybe)
        }
        return actions
    }

    private mutating func startPing(
        to address: IPEndpoint,
        at now: ContinuousClock.Instant,
        using generator: inout some RandomNumberGenerator
    ) -> Action? {
        guard sentPings.count < Self.maxSentPings,
              let index = candidates.firstIndex(where: { $0.address == address })
        else { return nil }
        candidates[index].lastPingSent = now
        let txID = TransactionID.random(using: &generator)
        sentPings[txID] = SentPing(destination: address, sentAt: now)
        return .ping(txID, to: address)
    }

    mutating func expirePings(at now: ContinuousClock.Instant) {
        let expired = sentPings.filter { $0.value.sentAt + Self.pingTimeout <= now }
        for (txID, ping) in expired {
            sentPings[txID] = nil
            if ping.destination == bestAddr?.address, !isTrusted(at: now) {
                clearBestAddr(because: .trustExpired)
            }
        }
    }

    mutating func heartbeat(at now: ContinuousClock.Instant, using generator: inout some RandomNumberGenerator) -> [Action] {
        heartbeatDeadline = nil
        guard let lastSend, now - lastSend <= Self.sessionActiveTimeout else { return [] }
        var actions: [Action] = []
        if let bestAddr, let ping = startPing(to: bestAddr.address, at: now, using: &generator) {
            actions.append(ping)
        }
        if wantsFullPing(at: now) {
            actions += pingAllCandidates(at: now, sendCallMeMaybe: true, using: &generator)
        }
        heartbeatDeadline = now + Self.heartbeatInterval
        return actions
    }

    private func wantsFullPing(at now: ContinuousClock.Instant) -> Bool {
        guard let bestAddr, let lastFullPing, isTrusted(at: now) else { return true }
        if bestAddr.latency <= Self.goodEnoughLatency { return false }
        return now - lastFullPing >= Self.upgradeInterval
    }

    static func isBetter(_ a: AddressQuality, than b: AddressQuality?) -> Bool {
        guard let b else { return true }
        if a.address == b.address { return false }

        let aLatency = min(max(a.latency, .zero), pingTimeout).clampedNanoseconds
        let bLatency = min(max(b.latency, .zero), pingTimeout).clampedNanoseconds
        var aPoints: Int64 = 0
        var bPoints: Int64 = 0
        if aLatency > bLatency, aLatency > 0 {
            bPoints = 100 - (bLatency * 100) / aLatency
        } else if bLatency > 0 {
            aPoints = 100 - (aLatency * 100) / bLatency
        }
        aPoints += preferencePoints(a.address.address)
        bPoints += preferencePoints(b.address.address)

        if aPoints <= 1, bPoints == 0 { return false }
        return aPoints > bPoints
    }

    private static func preferencePoints(_ address: IPAddress) -> Int64 {
        let bytes = address.bytes
        guard bytes.count == 4 else { return 0 }
        switch (bytes[0], bytes[1]) {
        case (127, _): return 50
        case (169, 254): return 30
        case (10, _), (192, 168): return 20
        case (172, let second) where second & 0xF0 == 16: return 20
        default: return 0
        }
    }
}
