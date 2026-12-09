struct PeerTimers {
    enum Kind: CaseIterable {
        case retransmitHandshake, sendKeepalive, newHandshake, zeroKeyMaterial
    }

    private var retransmitHandshake: ContinuousClock.Instant?
    private var sendKeepalive: ContinuousClock.Instant?
    private var newHandshake: ContinuousClock.Instant?
    private var zeroKeyMaterial: ContinuousClock.Instant?
    var handshakeAttempts = 0
    var needAnotherKeepalive = false
    var sentLastMinuteHandshake = false

    subscript(kind: Kind) -> ContinuousClock.Instant? {
        get {
            switch kind {
            case .retransmitHandshake: retransmitHandshake
            case .sendKeepalive: sendKeepalive
            case .newHandshake: newHandshake
            case .zeroKeyMaterial: zeroKeyMaterial
            }
        }
        set {
            switch kind {
            case .retransmitHandshake: retransmitHandshake = newValue
            case .sendKeepalive: sendKeepalive = newValue
            case .newHandshake: newHandshake = newValue
            case .zeroKeyMaterial: zeroKeyMaterial = newValue
            }
        }
    }

    var earliest: (kind: Kind, deadline: ContinuousClock.Instant)? {
        var result: (kind: Kind, deadline: ContinuousClock.Instant)?
        func consider(_ kind: Kind, _ deadline: ContinuousClock.Instant?) {
            guard let deadline else { return }
            if let best = result, best.deadline <= deadline { return }
            result = (kind, deadline)
        }
        consider(.retransmitHandshake, retransmitHandshake)
        consider(.sendKeepalive, sendKeepalive)
        consider(.newHandshake, newHandshake)
        consider(.zeroKeyMaterial, zeroKeyMaterial)
        return result
    }

    mutating func dataSent(at now: ContinuousClock.Instant) {
        if self[.newHandshake] == nil {
            self[.newHandshake] = now + Constants.keepaliveTimeout + Constants.rekeyTimeout + Self.jitter()
        }
    }

    mutating func dataReceived(at now: ContinuousClock.Instant) {
        if self[.sendKeepalive] == nil {
            self[.sendKeepalive] = now + Constants.keepaliveTimeout
        } else {
            needAnotherKeepalive = true
        }
    }

    mutating func anyAuthenticatedPacketSent() {
        self[.sendKeepalive] = nil
    }

    mutating func anyAuthenticatedPacketReceived() {
        self[.newHandshake] = nil
    }

    mutating func handshakeInitiated(at now: ContinuousClock.Instant) {
        self[.retransmitHandshake] = now + Constants.rekeyTimeout + Self.jitter()
    }

    mutating func handshakeComplete() {
        self[.retransmitHandshake] = nil
        handshakeAttempts = 0
        sentLastMinuteHandshake = false
    }

    mutating func sessionDerived(at now: ContinuousClock.Instant) {
        self[.zeroKeyMaterial] = now + Constants.rejectAfterTime * 3
    }

    private static func jitter() -> Duration {
        .milliseconds(Int.random(in: 0..<Constants.rekeyTimeoutJitterMaxMilliseconds))
    }
}
