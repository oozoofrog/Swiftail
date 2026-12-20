extension TCPConnection {
    package mutating func receive(_ segment: TCPSegment, at now: ContinuousClock.Instant) -> [Output] {
        var outputs: [Output] = []
        switch state {
        case .closed: return []
        case .synSent: receiveInSynSent(segment, at: now, into: &outputs)
        default:
            receiveSynchronized(segment, at: now, into: &outputs)
            if isFastRetransmitPending {
                isFastRetransmitPending = false
                if state != .closed {
                    if isInSACKRecovery {
                        retransmitFirstLostSegmentForSACK(at: now, into: &outputs)
                    } else {
                        retransmitFirstUnacknowledgedSegment(at: now, into: &outputs)
                    }
                }
            }
            refreshKeepalive(at: now)
        }
        transmit(at: now, into: &outputs)
        updateLossProbeTimer(at: now)
        flushAcknowledgment(at: now, into: &outputs)
        return outputs
    }

    struct InboundText {
        var sequence: SequenceNumber
        var payload: ArraySlice<UInt8>
        var fin: Bool
        var droppedForZeroWindow: Bool
    }

    mutating func receiveSynchronized(_ segment: TCPSegment, at now: ContinuousClock.Instant, into outputs: inout [Output]) {
        let flags = segment.flags

        if state == .timeWait, segment.isRetransmittedFin(before: receiveNext) {
            let lifetimeEnd = (timeWaitEnteredAt ?? now) + Self.maximumTimeWaitLifetime
            timers[.timeWait] = min(now + Self.timeWaitDuration, lifetimeEnd)
            scheduleAcknowledgment(immediately: true, at: now)
            return
        }

        guard let text = acceptedText(of: segment) else {
            if !flags.contains(.rst) {
                if !segment.payload.isEmpty { scheduleAcknowledgment(immediately: true, at: now) } else { sendChallengeAcknowledgment(at: now) }
            }
            return
        }

        if flags.contains(.rst) {
            if segment.sequenceNumber == receiveNext { terminate(.reset, into: &outputs) } else { sendChallengeAcknowledgment(at: now) }
            return
        }

        if flags.contains(.syn) {
            if state == .synReceived { terminate(.reset, into: &outputs) } else { sendChallengeAcknowledgment(at: now) }
            return
        }

        guard flags.contains(.ack) else { return }
        if state == .synReceived {
            guard completeHandshake(segment, at: now, into: &outputs) else { return }
        } else {
            guard processAcknowledgment(segment, at: now, into: &outputs) else { return }
        }

        if text.droppedForZeroWindow { scheduleAcknowledgment(immediately: true, at: now) }
        processText(text, at: now, into: &outputs)
    }

    func acceptedText(of segment: TCPSegment) -> InboundText? {
        let receiveNext = self.receiveNext
        let window = max(0, Int(advertisedWindowEnd.distance(from: receiveNext)))
        let start = Int(segment.sequenceNumber.distance(from: receiveNext))
        let length = Int(segment.sequenceLength)
        if length == 0 {
            guard window == 0 ? start == 0 : (0 <= start && start < window) else { return nil }
        } else if window == 0 {
            guard start == 0 else { return nil }
            let isBareFin = segment.payload.isEmpty && segment.flags.contains(.fin) && !segment.flags.contains(.syn)
            return InboundText(sequence: receiveNext, payload: [], fin: isBareFin, droppedForZeroWindow: !isBareFin)
        } else {
            let last = start + length - 1
            guard (0 <= start && start < window) || (0 <= last && last < window) else { return nil }
        }

        var sequence = segment.sequenceNumber.advanced(by: segment.flags.contains(.syn) ? 1 : 0)
        var payload = segment.payload[...]
        let behind = Int(receiveNext.distance(from: sequence))
        if behind > 0 {
            let dropped = min(behind, payload.count)
            payload = payload.dropFirst(dropped)
            sequence = sequence.advanced(by: UInt32(dropped))
        }
        let room = max(0, Int(advertisedWindowEnd.distance(from: sequence)))
        let fin = segment.flags.contains(.fin) && behind <= segment.payload.count && payload.count < room
        if payload.count > room { payload = payload.prefix(room) }
        return InboundText(sequence: sequence, payload: payload, fin: fin, droppedForZeroWindow: false)
    }

    mutating func completeHandshake(
        _ segment: TCPSegment, at now: ContinuousClock.Instant, into outputs: inout [Output]
    ) -> Bool {
        let ack = segment.acknowledgmentNumber
        guard sendUnacknowledged.precedes(ack), ack.precedesOrEquals(sendNext) else {
            outputs.append(.segment(resetSegment(sequence: ack)))
            return false
        }
        sendUnacknowledged = ack
        let peerWindow = Int(segment.window) << sendWindowShift
        updateSendWindow(to: peerWindow, from: segment)
        lastPeerWindow = peerWindow
        establish(at: now, into: &outputs)
        return true
    }

    mutating func processAcknowledgment(
        _ segment: TCPSegment, at now: ContinuousClock.Instant, into outputs: inout [Output]
    ) -> Bool {
        let ack = segment.acknowledgmentNumber
        guard Int(ack.distance(from: sendUnacknowledged)) >= -maximumSendWindow, ack.precedesOrEquals(sendNext) else {
            sendChallengeAcknowledgment(at: now)
            return false
        }
        acknowledgedSinceRetransmissionTimeout = true
        let peerWindow = Int(segment.window) << sendWindowShift
        if !readClosed || sendUnacknowledged.precedes(ack) || peerWindow > 0 { zeroWindowProbeCount = 0 }

        if !segment.sackBlocks.isEmpty { statistics.acknowledgmentsWithSACK += 1 }
        let isAtSendUnacknowledged = ack == sendUnacknowledged
        let meetsDuplicateDefinition = isDuplicateAcknowledgment(segment, peerWindow: peerWindow)
        if sendUnacknowledged.precedes(ack) { acknowledge(upTo: ack, at: now, into: &outputs) }
        let hasNewSACKInformation = peerPermitsSACK && !segment.sackBlocks.isEmpty
            && sackScoreboard.update(
                with: segment.sackBlocks, sendUnacknowledged: sendUnacknowledged, sendNext: sendNext,
                dataEnd: dataSendNext)
        if isInSACKRecovery, hasOutstandingData, sackScoreboard.ranges.isEmpty {
            isInSACKRecovery = false
            isFastRetransmitPending = true
        }
        if hasOutstandingData, hasNewSACKInformation || meetsDuplicateDefinition {
            if hasNewSACKInformation { updateRACKFromSACK(at: now) }
            receiveDuplicateAcknowledgment(
                ack, carriesNewSACKInformation: hasNewSACKInformation, at: now)
        } else if isAtSendUnacknowledged, hasOutstandingData, !segment.sackBlocks.isEmpty {
            statistics.sackExcludedDuplicateAcknowledgments += 1
            hasDuplicateAcknowledgmentSignal = true
        }
        lastPeerWindow = peerWindow

        if sendUnacknowledged.precedesOrEquals(ack),
            sendWindowUpdateSequence.precedes(segment.sequenceNumber)
                || (sendWindowUpdateSequence == segment.sequenceNumber
                    && sendWindowUpdateAcknowledgment.precedesOrEquals(ack))
        {
            updateSendWindow(to: peerWindow, from: segment)
        }

        guard finAcknowledged else { return true }
        switch state {
        case .finWait1: enterFinWait2(at: now)
        case .closing: enterTimeWait(at: now); return false
        case .lastAck: terminate(.finished, into: &outputs); return false
        default: break
        }
        return true
    }

    private mutating func receiveDuplicateAcknowledgment(
        _ ack: SequenceNumber, carriesNewSACKInformation: Bool, at now: ContinuousClock.Instant
    ) {
        statistics.duplicateAcknowledgments += 1
        hasDuplicateAcknowledgmentSignal = true
        let forceRACK = !congestionControl.isInFastRecovery && peerPermitsSACK && carriesNewSACKInformation
            && isFirstUnacknowledgedRACKLost(at: now)
        let wasInRecovery = congestionControl.isInFastRecovery
        let threshold = congestionControl.slowStartThreshold
        let instruction = congestionControl.receiveDuplicateACK(
            ackNumber: ack, sendNext: sendNext, sackScoreboard: peerPermitsSACK ? sackScoreboard : nil,
            forceLoss: forceRACK)
        if instruction == .retransmitFirstUnacknowledgedSegment {
            isFastRetransmitPending = true
            statistics.fastRetransmits += 1
            if congestionControl.slowStartThreshold < threshold { statistics.slowStartThresholdReductions += 1 }
            if !wasInRecovery {
                tlpInFlight = false
                tlpHighSequence = nil
                timers[.lossProbe] = nil
                if peerPermitsSACK, !sackScoreboard.ranges.isEmpty {
                    isInSACKRecovery = true
                    retransmittedEnd = sendUnacknowledged
                    transmitNext = sendNext
                }
            }
        } else if congestionControl.permitsLimitedTransmit, !peerPermitsSACK || carriesNewSACKInformation {
            isLimitedTransmitPending = true
        }
    }

    mutating func acknowledge(upTo ack: SequenceNumber, at now: ContinuousClock.Instant, into outputs: inout [Output]) {
        let acknowledgedCount = Int(ack.distance(from: sendUnacknowledged))
        advanceRACKForCumulativeAck(upTo: ack)
        sackScoreboard.advance(by: acknowledgedCount)
        let finAcked = finRequested && ack == finSequence.advanced(by: 1)
        let released = sendBuffer.acknowledge(upTo: finAcked ? finSequence : ack)
        sendUnacknowledged = ack
        if transmitNext.precedes(ack) { transmitNext = ack }
        if retransmittedEnd.precedes(ack) { retransmittedEnd = ack }
        if let tlpHigh = tlpHighSequence, tlpHigh.precedesOrEquals(ack) {
            tlpInFlight = false
            tlpHighSequence = nil
        }
        retransmissionCount = 0
        hasDuplicateAcknowledgmentSignal = false
        if let sample = roundTripSample, sample.end.precedesOrEquals(ack) {
            retransmissionEstimator.recordSample(now - sample.sentAt)
            roundTripSample = nil
        }
        let wasInSACKRecovery = isInSACKRecovery
        let instruction = congestionControl.acknowledgeNewData(
            bytes: acknowledgedCount, ackNumber: ack, sendNext: sendNext,
            at: now, minRTT: retransmissionEstimator.minimumRoundTripTime, sackRecovery: wasInSACKRecovery)
        timers[.retransmission] = hasOutstandingData ? now + retransmissionTimeout : nil
        if !hasOutstandingData {
            timers[.lossProbe] = nil
            tlpInFlight = false
            tlpHighSequence = nil
        }
        if instruction == .retransmitFirstUnacknowledgedSegment {
            if wasInSACKRecovery {
                statistics.partialAcknowledgmentRetransmits += 1
            } else {
                isFastRetransmitPending = true
                statistics.partialAcknowledgmentRetransmits += 1
            }
        } else if !congestionControl.isInFastRecovery {
            if wasInSACKRecovery {
                isInSACKRecovery = false
            }
            statistics.maximumCongestionWindow = max(
                statistics.maximumCongestionWindow, congestionControl.congestionWindow)
        }
        if released > 0, isWriteBlocked {
            isWriteBlocked = false
            outputs.append(.event(.writable))
        }
    }

    private mutating func updateSendWindow(to peerWindow: Int, from segment: TCPSegment) {
        sendWindow = peerWindow
        maximumSendWindow = max(maximumSendWindow, peerWindow)
        sendWindowUpdateSequence = segment.sequenceNumber
        sendWindowUpdateAcknowledgment = segment.acknowledgmentNumber
    }

    func isDuplicateAcknowledgment(_ segment: TCPSegment, peerWindow: Int) -> Bool {
        hasOutstandingData && segment.payload.isEmpty && !segment.flags.contains(.syn)
            && !segment.flags.contains(.fin) && segment.acknowledgmentNumber == sendUnacknowledged
            && peerWindow == (lastPeerWindow ?? peerWindow)
    }

    mutating func processText(_ text: InboundText, at now: ContinuousClock.Instant, into outputs: inout [Output]) {
        guard state.canReceiveData else { return }
        if !text.payload.isEmpty {
            if readClosed {
                outputs.append(.segment(resetSegment(sequence: sendNext)))
                terminate(.aborted, into: &outputs)
                return
            }
            let wasReadable = receiveBuffer.readableCount > 0
            let inOrder = text.sequence == receiveBuffer.nextSequence
            let insertion = receiveBuffer.insert(text.payload, at: text.sequence)
            if !inOrder || insertion.filledGap || insertion.advancedCount == 0 {
                scheduleAcknowledgment(immediately: true, at: now)
            } else {
                unacknowledgedByteCount += insertion.advancedCount
                scheduleAcknowledgment(
                    immediately: unacknowledgedByteCount >= 2 * receiveMaximumSegmentSize, at: now)
            }
            if !wasReadable, receiveBuffer.readableCount > 0 { outputs.append(.event(.readable)) }
        }
        if text.fin {
            scheduleAcknowledgment(immediately: true, at: now)
            pendingFinSequence = text.sequence.advanced(by: UInt32(text.payload.count))
        }
        guard let finSequence = pendingFinSequence, finSequence.precedesOrEquals(receiveBuffer.nextSequence) else { return }
        pendingFinSequence = nil
        scheduleAcknowledgment(immediately: true, at: now)
        finReceived = true
        outputs.append(.event(.endOfStream))
        switch state {
        case .established: state = .closeWait
        case .finWait1:
            if finAcknowledged { enterTimeWait(at: now) } else { state = .closing }
        case .finWait2: enterTimeWait(at: now)
        default: break
        }
    }

    mutating func enterFinWait2(at now: ContinuousClock.Instant) {
        state = .finWait2
        if readClosed { timers[.finWait2Linger] = now + Self.finWait2Linger }
    }

    mutating func enterTimeWait(at now: ContinuousClock.Instant) {
        state = .timeWait
        let acknowledgment = timers[.acknowledgment]
        timers.removeAll()
        timers[.acknowledgment] = acknowledgment
        timers[.timeWait] = now + Self.timeWaitDuration
        timeWaitEnteredAt = now
        roundTripSample = nil
        sackScoreboard.clear()
        isInSACKRecovery = false
        sentSegments.removeAll()
        tlpInFlight = false
        tlpHighSequence = nil
        timers[.lossProbe] = nil
    }

    mutating func refreshKeepalive(at now: ContinuousClock.Instant) {
        keepaliveProbeCount = 0
        timers[.keepalive] = state.supportsKeepalive ? now + Self.keepaliveIdle : nil
    }

    mutating func sendChallengeAcknowledgment(at now: ContinuousClock.Instant) {
        if challengeLimiter.permit(at: now) { scheduleAcknowledgment(immediately: true, at: now) }
    }
}
