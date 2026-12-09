struct ConnectionTimers: Sendable, Equatable {
    enum Kind: CaseIterable, Sendable {
        case timeWait, finWait2Linger, retransmission, zeroWindowProbe, sillyWindowOverride, keepalive, acknowledgment
    }

    private var deadlines: [Kind: ContinuousClock.Instant] = [:]

    subscript(kind: Kind) -> ContinuousClock.Instant? {
        get { deadlines[kind] }
        set { deadlines[kind] = newValue }
    }

    var earliest: (kind: Kind, deadline: ContinuousClock.Instant)? {
        var result: (kind: Kind, deadline: ContinuousClock.Instant)?
        for kind in Kind.allCases {
            guard let deadline = deadlines[kind] else { continue }
            if let current = result, current.deadline <= deadline { continue }
            result = (kind, deadline)
        }
        return result
    }

    mutating func removeAll() {
        deadlines.removeAll()
    }
}

extension TCPConnection {
    package var nextDeadline: ContinuousClock.Instant? {
        state == .closed ? nil : timers.earliest?.deadline
    }

    package mutating func advance(to now: ContinuousClock.Instant) -> [Output] {
        var outputs: [Output] = []
        while state != .closed, let (kind, deadline) = timers.earliest, deadline <= now {
            timers[kind] = nil
            fire(kind, at: now, into: &outputs)
        }
        return outputs
    }

    private mutating func fire(_ kind: ConnectionTimers.Kind, at now: ContinuousClock.Instant, into outputs: inout [Output]) {
        switch kind {
        case .timeWait: terminate(.finished, into: &outputs)
        case .finWait2Linger: terminate(.timedOut, into: &outputs)
        case .retransmission: retransmissionTimerExpired(at: now, into: &outputs)
        case .zeroWindowProbe: sendZeroWindowProbe(at: now, into: &outputs)
        case .sillyWindowOverride: transmit(at: now, overridingSillyWindowAvoidance: true, into: &outputs)
        case .keepalive: sendKeepalive(at: now, into: &outputs)
        case .acknowledgment: sendAcknowledgment(into: &outputs)
        }
    }

    private mutating func retransmissionTimerExpired(at now: ContinuousClock.Instant, into outputs: inout [Output]) {
        switch state {
        case .synSent, .synReceived:
            guard retransmissionCount < Self.synchronizeRetransmissionLimit else {
                terminate(.timedOut, into: &outputs)
                return
            }
            retransmissionCount += 1
            retransmissionEstimator.retransmissionTimerExpired(forSYN: true)
            timers[.retransmission] = now + retransmissionTimeout
            outputs.append(.segment(synchronizeSegment()))
        default:
            guard hasOutstandingData else { return }
            let isRepeated = retransmissionCount > 0
            let peerIsAnswering = sendWindow == 0 && acknowledgedSinceRetransmissionTimeout
            acknowledgedSinceRetransmissionTimeout = false
            if !peerIsAnswering || readClosed {
                guard retransmissionCount < Self.dataRetransmissionLimit else {
                    if peerIsAnswering { outputs.append(.segment(resetSegment(sequence: sendNext))) }
                    terminate(.timedOut, into: &outputs)
                    return
                }
                retransmissionCount += 1
            }
            retransmissionEstimator.retransmissionTimerExpired()
            recordRetransmissionTimeoutCause(isRepeated: isRepeated)
            let threshold = congestionControl.slowStartThreshold
            congestionControl.retransmissionTimerExpired(sendUnacknowledged: sendUnacknowledged, sendNext: sendNext)
            if congestionControl.slowStartThreshold < threshold { statistics.slowStartThresholdReductions += 1 }
            sackScoreboard.clear()
            roundTripSample = nil
            transmitNext = sendUnacknowledged
            timers[.retransmission] = now + retransmissionTimeout
            transmit(at: now, into: &outputs)
        }
    }

    private mutating func recordRetransmissionTimeoutCause(isRepeated: Bool) {
        statistics.retransmissionTimeouts += 1
        let flight = Int(transmitNext.distance(from: sendUnacknowledged))
        if congestionControl.isInFastRecovery {
            statistics.retransmissionTimeoutsDuringRecovery += 1
        } else if isRepeated {
            statistics.retransmissionTimeoutsRepeated += 1
        } else if flight <= NewRenoCongestionControl.duplicateACKThreshold * sendMaximumSegmentSize {
            statistics.retransmissionTimeoutsAtTail += 1
        } else if hasDuplicateAcknowledgmentSignal {
            statistics.retransmissionTimeoutsWithDuplicateAcks += 1
        }
    }

    private mutating func sendZeroWindowProbe(at now: ContinuousClock.Instant, into outputs: inout [Output]) {
        guard zeroWindowProbeCount < Self.zeroWindowProbeLimit else {
            if readClosed { outputs.append(.segment(resetSegment(sequence: sendNext))) }
            terminate(.timedOut, into: &outputs)
            return
        }
        zeroWindowProbeCount += 1
        outputs.append(
            .segment(acknowledgingSegment(sequence: sendUnacknowledged.advanced(by: .max), flags: [.ack], payload: [0])))
        zeroWindowProbeInterval = min(zeroWindowProbeInterval * 2, Self.maximumZeroWindowProbeInterval)
        timers[.zeroWindowProbe] = now + zeroWindowProbeInterval
    }

    private mutating func sendKeepalive(at now: ContinuousClock.Instant, into outputs: inout [Output]) {
        guard state.supportsKeepalive else { return }
        if hasOutstandingData || unsentDataCount > 0 || (finRequested && !finSent) {
            timers[.keepalive] = now + Self.keepaliveIdle
            return
        }
        guard keepaliveProbeCount < Self.keepaliveProbeLimit else {
            terminate(.timedOut, into: &outputs)
            return
        }
        keepaliveProbeCount += 1
        outputs.append(.segment(acknowledgingSegment(sequence: sendNext.advanced(by: .max), flags: [.ack])))
        timers[.keepalive] = now + Self.keepaliveInterval
    }
}
