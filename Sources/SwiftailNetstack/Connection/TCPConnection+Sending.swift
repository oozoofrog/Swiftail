extension TCPConnection {
    mutating func transmit(
        at now: ContinuousClock.Instant, overridingSillyWindowAvoidance: Bool = false, into outputs: inout [Output]
    ) {
        var permitsLimitedTransmit = isLimitedTransmitPending
        isLimitedTransmitPending = false
        switch state {
        case .established, .closeWait, .finWait1, .closing, .lastAck: break
        default: return
        }
        if !hasOutstandingData, let lastDataSentAt, unsentDataCount > 0 {
            congestionControl.restartAfterIdle(
                idleDuration: now - lastDataSentAt, retransmissionTimeout: retransmissionTimeout)
        }
        var override = overridingSillyWindowAvoidance
        var blockedBySillyWindow = false
        let payloadLimit = segmentPayloadLimit
        while true {
            let isRetransmission = transmitNext.precedes(sendNext)
            var length = min(payloadLimit, unsentDataCount)
            if isRetransmission { length = min(length, Int(sendNext.distance(from: transmitNext))) }
            let windowRoom = max(0, Int(sendWindowEnd.distance(from: transmitNext)))
            if !isRetransmission, length > 0 {
                let pending = unsentDataCount
                let usable = min(pending, windowRoom)
                guard usable > 0 else { break }
                guard usable >= payloadLimit || pending <= windowRoom || usable * 2 >= maximumSendWindow || override else {
                    blockedBySillyWindow = true
                    break
                }
                length = min(length, windowRoom)
            }
            let flight = Int(transmitNext.distance(from: sendUnacknowledged))
            if length > 0, congestionControl.congestionWindow - flight < length {
                let limitedTransmitWindow = congestionControl.congestionWindow + 2 * sendMaximumSegmentSize
                guard permitsLimitedTransmit, !isRetransmission, flight + length <= limitedTransmitWindow else { break }
                permitsLimitedTransmit = false
                congestionControl.recordLimitedTransmit(bytes: length)
            }

            let segmentEnd = transmitNext.advanced(by: UInt32(length))
            let fin = finRequested && segmentEnd == finSequence && (finSequence.precedes(sendNext) || windowRoom > length)
            guard length > 0 || fin else { break }

            let start = transmitNext
            let end = segmentEnd.advanced(by: fin ? 1 : 0)
            outputs.append(.segment(dataSegment(from: start, length: length, fin: fin)))
            if isRetransmission {
                statistics.retransmittedBytes += length
                discardRoundTripSample(overlapping: start, end)
            } else {
                statistics.sentBytes += length
                if roundTripSample == nil { roundTripSample = RoundTripSample(start: start, end: end, sentAt: now) }
            }
            if sendNext.precedes(end) { sendNext = end }
            transmitNext = end
            if length > 0 { lastDataSentAt = now }
            if timers[.retransmission] == nil { timers[.retransmission] = now + retransmissionTimeout }
            if fin {
                if state == .established { state = .finWait1 }
                if state == .closeWait { state = .lastAck }
            }
            override = false
        }
        updateTransmissionTimers(at: now, blockedBySillyWindow: blockedBySillyWindow)
    }

    var unsentDataCount: Int {
        max(0, Int(sendBuffer.endSequence.distance(from: transmitNext)))
    }

    mutating func updateTransmissionTimers(at now: ContinuousClock.Instant, blockedBySillyWindow: Bool) {
        if !hasOutstandingData { timers[.retransmission] = nil }
        let hasPending = unsentDataCount > 0 || (finRequested && !finSent)
        let windowClosed = Int(sendWindowEnd.distance(from: transmitNext)) <= 0
        if hasPending, !hasOutstandingData, windowClosed {
            if timers[.zeroWindowProbe] == nil {
                zeroWindowProbeInterval = retransmissionTimeout
                timers[.zeroWindowProbe] = now + zeroWindowProbeInterval
            }
        } else {
            timers[.zeroWindowProbe] = nil
        }
        timers[.sillyWindowOverride] = blockedBySillyWindow ? (timers[.sillyWindowOverride] ?? now + Self.sillyWindowOverrideTimeout) : nil
    }

    mutating func retransmitFirstUnacknowledgedSegment(at now: ContinuousClock.Instant, into outputs: inout [Output]) {
        let start = sendUnacknowledged
        let available = max(0, Int(sendBuffer.endSequence.distance(from: start)))
        let length = min(segmentPayloadLimit, available, Int(sendNext.distance(from: start)))
        let fin = finSent && start.advanced(by: UInt32(length)) == finSequence
        guard length > 0 || fin else { return }
        let end = start.advanced(by: UInt32(length + (fin ? 1 : 0)))
        outputs.append(.segment(dataSegment(from: start, length: length, fin: fin)))
        statistics.retransmittedBytes += length
        discardRoundTripSample(overlapping: start, end)
        if transmitNext.precedes(end) { transmitNext = end }
    }

    mutating func discardRoundTripSample(overlapping start: SequenceNumber, _ end: SequenceNumber) {
        if let sample = roundTripSample, sample.start.precedes(end), start.precedes(sample.end) {
            roundTripSample = nil
        }
    }

    mutating func dataSegment(from start: SequenceNumber, length: Int, fin: Bool) -> TCPSegment {
        let offset = Int(start.distance(from: sendBuffer.startSequence))
        var flags: TCPSegment.Flags = [.ack]
        if fin { flags.insert(.fin) }
        if length > 0, start.advanced(by: UInt32(length)) == sendBuffer.endSequence { flags.insert(.psh) }
        return acknowledgingSegment(sequence: start, flags: flags, payload: sendBuffer.bytes(from: offset, upTo: length))
    }

    mutating func acknowledgingSegment(
        sequence: SequenceNumber, flags: TCPSegment.Flags, payload: [UInt8] = []
    ) -> TCPSegment {
        let window = advertisedWindowField()
        timers[.acknowledgment] = nil
        unacknowledgedByteCount = 0
        return TCPSegment(
            source: localEndpoint, destination: remoteEndpoint, sequenceNumber: sequence,
            acknowledgmentNumber: receiveNext, flags: flags, window: window, sackBlocks: sackBlocksToSend,
            payload: payload)
    }

    var sackBlocksToSend: [TCPSegment.SACKBlock] {
        peerPermitsSACK ? receiveBuffer.sackBlocks(limit: TCPSegment.maximumSACKBlockCount) : []
    }

    var segmentPayloadLimit: Int {
        guard peerPermitsSACK else { return sendMaximumSegmentSize }
        let blockCount = min(receiveBuffer.outOfOrderRangeCount, TCPSegment.maximumSACKBlockCount)
        return sendMaximumSegmentSize - TCPSegment.sackOptionLength(blockCount: blockCount)
    }

    func resetSegment(sequence: SequenceNumber) -> TCPSegment {
        TCPSegment(source: localEndpoint, destination: remoteEndpoint, sequenceNumber: sequence, flags: [.rst])
    }

    mutating func scheduleAcknowledgment(immediately: Bool, at now: ContinuousClock.Instant) {
        let deadline = immediately ? now : now + Self.delayedAcknowledgmentTimeout
        if let existing = timers[.acknowledgment], existing <= deadline { return }
        timers[.acknowledgment] = deadline
    }

    mutating func flushAcknowledgment(at now: ContinuousClock.Instant, into outputs: inout [Output]) {
        guard let deadline = timers[.acknowledgment], deadline <= now else { return }
        sendAcknowledgment(into: &outputs)
    }

    mutating func sendAcknowledgment(into outputs: inout [Output]) {
        switch state {
        case .synSent, .closed: timers[.acknowledgment] = nil
        default: outputs.append(.segment(acknowledgingSegment(sequence: sendNext, flags: [.ack])))
        }
    }

    mutating func advertisedWindowField() -> UInt16 {
        let receiveNext = self.receiveNext
        let candidateEnd = receiveWindowEnd
        let threshold = min(receiveBuffer.capacity / 2, sendMaximumSegmentSize)
        if Int(candidateEnd.distance(from: advertisedWindowEnd)) >= threshold {
            let field = quantizeWindow(max(0, Int(candidateEnd.distance(from: receiveNext))))
            let quantizedEnd = receiveNext.advanced(by: UInt32(Int(field) << receiveWindowShift))
            if advertisedWindowEnd.precedes(quantizedEnd) { advertisedWindowEnd = quantizedEnd }
        }
        return quantizeWindow(max(0, Int(advertisedWindowEnd.distance(from: receiveNext))))
    }

    private func quantizeWindow(_ span: Int) -> UInt16 {
        UInt16(min(Int(UInt16.max), span >> receiveWindowShift))
    }

    var windowUpdateIsDue: Bool {
        guard Int(advertisedWindowEnd.distance(from: receiveNext)) <= receiveBuffer.capacity / 2 else { return false }
        let threshold = min(receiveBuffer.capacity / 2, sendMaximumSegmentSize)
        return Int(receiveWindowEnd.distance(from: advertisedWindowEnd)) >= threshold
    }

    private var receiveWindowEnd: SequenceNumber {
        let limit = min(receiveBuffer.capacity, receiveWindowLimit)
        return receiveBuffer.nextSequence.advanced(by: UInt32(max(0, limit - receiveBuffer.readableCount)))
    }
}
