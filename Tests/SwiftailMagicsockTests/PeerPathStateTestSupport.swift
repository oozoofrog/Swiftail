import Testing

import SwiftailBase
@testable import SwiftailMagicsock

let pathT0 = ContinuousClock.now

func pathTime(_ milliseconds: Int64) -> ContinuousClock.Instant {
    pathT0 + .milliseconds(milliseconds)
}

func pathEndpoint(_ text: String) throws -> IPEndpoint {
    try #require(IPEndpoint(text))
}

struct PathTestRandom: RandomNumberGenerator {
    var state: UInt64

    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}

extension [PeerPathState.Action] {
    var pingDestinations: [IPEndpoint] {
        compactMap { if case let .ping(_, to) = $0 { to } else { nil } }
    }

    func txID(to destination: IPEndpoint) throws -> TransactionID {
        let found = compactMap { action -> TransactionID? in
            if case let .ping(txID, to) = action, to == destination { txID } else { nil }
        }.first
        return try #require(found)
    }

    var callMeMaybeCount: Int { filter { $0 == .callMeMaybe }.count }
}

struct PathHarness {
    var state: PeerPathState
    var random = PathTestRandom(state: 1)
    private(set) var now = pathT0
    var responders: [IPEndpoint: Duration] = [:]
    private(set) var actions: [(time: ContinuousClock.Instant, action: PeerPathState.Action)] = []
    private(set) var plans: [(time: ContinuousClock.Instant, plan: PeerPathState.SendPlan)] = []
    private var pendingPongs: [(time: ContinuousClock.Instant, txID: TransactionID, from: IPEndpoint)] = []
    private var sendInterval: Duration?
    private var nextSend: ContinuousClock.Instant?

    init(_ state: PeerPathState) {
        self.state = state
    }

    @discardableResult
    mutating func send() -> PeerPathState.SendPlan {
        let plan = state.planSend(at: now, using: &random)
        plans.append((now, plan))
        record(plan.actions)
        return plan
    }

    mutating func sendRepeatedly(every interval: Duration?) {
        sendInterval = interval
        nextSend = interval.map { now + $0 }
    }

    mutating func run(until end: ContinuousClock.Instant) {
        while let next = [pendingPongs.map(\.time).min(), state.nextDeadline, nextSend].compactMap({ $0 }).min(),
              next <= end {
            now = next
            let due = pendingPongs.filter { $0.time <= next }
            pendingPongs.removeAll { $0.time <= next }
            for pong in due {
                _ = state.receivePong(pong.txID, from: pong.from, at: now)
            }
            if let deadline = state.nextDeadline, deadline <= now {
                record(state.advance(to: now, using: &random))
            }
            if let scheduled = nextSend, let sendInterval, scheduled <= now {
                send()
                nextSend = scheduled + sendInterval
            }
        }
        now = end
    }

    func pingTimes(to destination: IPEndpoint) -> [ContinuousClock.Instant] {
        actions.compactMap { entry in
            if case let .ping(_, to) = entry.action, to == destination { entry.time } else { nil }
        }
    }

    func plan(at time: ContinuousClock.Instant) throws -> PeerPathState.SendPlan {
        try #require(plans.last { $0.time == time }?.plan)
    }

    private mutating func record(_ newActions: [PeerPathState.Action]) {
        for action in newActions {
            actions.append((now, action))
            if case let .ping(txID, to) = action, let latency = responders[to] {
                pendingPongs.append((now + latency, txID, to))
            }
        }
    }
}
