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
        if isInSACKRecovery {
            transmitSACKRecovery(at: now, into: &outputs)
            return
        }
        if !hasOutstandingData, let lastDataSentAt, unsentDataCount > 0 {
            congestionControl.restartAfterIdle(
                idleDuration: now - lastDataSentAt, retransmissionTimeout: retransmissionTimeout)
        }
        var override = overridingSillyWindowAvoidance
        var blockedBySillyWindow = false
        let payloadLimit = segmentPayloadLimit
        while true {
            var isRetransmission = transmitNext.precedes(sendNext)
            if isRetransmission, peerPermitsSACK, !sackScoreboard.ranges.isEmpty {
                let sendLimit = Int(dataSendNext.distance(from: sendUnacknowledged))
                let offset = max(0, Int(transmitNext.distance(from: sendUnacknowledged)))
                let nextUnsacked = sackScoreboard.firstUnsackedOffset(atOrAfter: offset, limit: sendLimit)
                if nextUnsacked > offset {
                    transmitNext = sendUnacknowledged.advanced(by: UInt32(nextUnsacked))
                    isRetransmission = transmitNext.precedes(sendNext)
                }
            }
            var length = min(payloadLimit, unsentDataCount)
            if isRetransmission { length = min(length, Int(dataSendNext.distance(from: transmitNext))) }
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
            if length > 0 {
                recordSentSegment(start: start, end: segmentEnd, at: now, isRetransmit: isRetransmission)
            }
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
        updateLossProbeTimer(at: now)
    }

    private mutating func transmitSACKRecovery(at now: ContinuousClock.Instant, into outputs: inout [Output]) {
        transmitNext = sendNext
        let payloadLimit = segmentPayloadLimit
        var sentAny = false
        var blockedBySillyWindow = false
        while true {
            let sendLimit = max(0, Int(dataSendNext.distance(from: sendUnacknowledged)))
            let highRxtOffset = max(0, Int(retransmittedEnd.distance(from: sendUnacknowledged)))
            let pipe = sackScoreboard.pipe(
                sendLimit: sendLimit, retransmittedEnd: highRxtOffset, smss: sendMaximumSegmentSize)
            let room = congestionControl.congestionWindow - pipe
            let allowPartial = !sentAny && room > 0
            guard room >= payloadLimit || allowPartial else { break }
            let segmentCap = min(payloadLimit, room)

            if let span = sackScoreboard.nextRetransmitSegment(
                sendLimit: sendLimit, retransmittedEnd: highRxtOffset, smss: sendMaximumSegmentSize,
                payloadLimit: segmentCap, allowNonLost: false)
            {
                sendRecoverySegment(span, advanceHighRxt: true, at: now, into: &outputs)
                sentAny = true
                continue
            }

            if unsentDataCount > 0 {
                let windowRoom = max(0, Int(sendWindowEnd.distance(from: transmitNext)))
                let usable = min(unsentDataCount, windowRoom)
                if usable > 0 {
                    if usable >= payloadLimit || unsentDataCount <= windowRoom || usable * 2 >= maximumSendWindow {
                        let length = min(segmentCap, usable)
                        if length > 0 {
                            let start = transmitNext
                            let segmentEnd = start.advanced(by: UInt32(length))
                            let fin = finRequested && segmentEnd == finSequence && windowRoom > length
                            let end = segmentEnd.advanced(by: fin ? 1 : 0)
                            outputs.append(.segment(dataSegment(from: start, length: length, fin: fin)))
                            recordSentSegment(start: start, end: segmentEnd, at: now, isRetransmit: false)
                            statistics.sentBytes += length
                            if sendNext.precedes(end) { sendNext = end }
                            transmitNext = end
                            lastDataSentAt = now
                            if timers[.retransmission] == nil { timers[.retransmission] = now + retransmissionTimeout }
                            if fin {
                                if state == .established { state = .finWait1 }
                                if state == .closeWait { state = .lastAck }
                            }
                            sentAny = true
                            continue
                        }
                    } else {
                        blockedBySillyWindow = true
                    }
                }
            }

            if let span = sackScoreboard.nextRetransmitSegment(
                sendLimit: sendLimit, retransmittedEnd: highRxtOffset, smss: sendMaximumSegmentSize,
                payloadLimit: segmentCap, allowNonLost: true)
            {
                sendRecoverySegment(span, advanceHighRxt: true, at: now, into: &outputs)
                sentAny = true
                continue
            }

            break
        }
        updateTransmissionTimers(at: now, blockedBySillyWindow: blockedBySillyWindow)
    }

    /// RFC 6675 §5 step (4.3): unconditionally retransmit the first unsacked segment from `SND.UNA` on SACK recovery entry.
    mutating func retransmitFirstLostSegmentForSACK(at now: ContinuousClock.Instant, into outputs: inout [Output]) {
        let sendLimit = max(0, Int(dataSendNext.distance(from: sendUnacknowledged)))
        let firstSACK = sackScoreboard.ranges.first?.lowerBound ?? sendLimit
        let length = min(segmentPayloadLimit, firstSACK, sendLimit)
        guard length > 0 else { return }
        sendRecoverySegment(0..<length, advanceHighRxt: true, at: now, into: &outputs)
    }

    private mutating func sendRecoverySegment(
        _ span: Range<Int>, advanceHighRxt: Bool, at now: ContinuousClock.Instant, into outputs: inout [Output]
    ) {
        let start = sendUnacknowledged.advanced(by: UInt32(span.lowerBound))
        let length = span.count
        let segmentEnd = start.advanced(by: UInt32(length))
        let fin = finSent && segmentEnd == finSequence
        let end = segmentEnd.advanced(by: fin ? 1 : 0)
        outputs.append(.segment(dataSegment(from: start, length: length, fin: fin)))
        recordSentSegment(start: start, end: segmentEnd, at: now, isRetransmit: true)
        statistics.retransmittedBytes += length
        discardRoundTripSample(overlapping: start, end)
        if advanceHighRxt, retransmittedEnd.precedes(segmentEnd) { retransmittedEnd = segmentEnd }
        lastDataSentAt = now
        if timers[.retransmission] == nil { timers[.retransmission] = now + retransmissionTimeout }
    }

    mutating func recordSentSegment(
        start: SequenceNumber, end: SequenceNumber, at now: ContinuousClock.Instant, isRetransmit: Bool
    ) {
        if let index = sentSegments.lastIndex(where: { $0.start == start && $0.end == end }) {
            sentSegments[index].sentAt = now
            sentSegments[index].isRetransmit = isRetransmit
            return
        }
        if sentSegments.count >= 1_024 {
            sentSegments.removeFirst(sentSegments.count - 1_023)
        }
        sentSegments.append(SentSegment(start: start, end: end, sentAt: now, isRetransmit: isRetransmit))
    }

    mutating func advanceRACKForCumulativeAck(upTo ack: SequenceNumber) {
        var keepStart = 0
        for index in sentSegments.indices {
            let segment = sentSegments[index]
            if segment.end.precedesOrEquals(ack) {
                updateRACKTimestamp(from: segment)
                if index == keepStart { keepStart += 1 }
            }
        }
        sentSegments.removeAll { $0.end.precedesOrEquals(ack) }
    }

    mutating func updateRACKFromSACK(at now: ContinuousClock.Instant) {
        let una = sendUnacknowledged
        for segment in sentSegments {
            let start = Int(segment.start.distance(from: una))
            let end = Int(segment.end.distance(from: una))
            if start >= 0, end > start, sackScoreboard.covers(start..<end) {
                updateRACKTimestamp(from: segment)
            }
        }
    }

    private mutating func updateRACKTimestamp(from segment: SentSegment) {
        guard !segment.isRetransmit else { return }
        if let current = rackXmitTimestamp {
            if segment.sentAt > current
                || (segment.sentAt == current && (rackEndSequence.map { $0.precedes(segment.end) } ?? true))
            {
                rackXmitTimestamp = segment.sentAt
                rackEndSequence = segment.end
            }
        } else {
            rackXmitTimestamp = segment.sentAt
            rackEndSequence = segment.end
        }
    }

    func isFirstUnacknowledgedRACKLost(at now: ContinuousClock.Instant) -> Bool {
        guard let rackXmit = rackXmitTimestamp,
            let srtt = retransmissionEstimator.smoothedRoundTripTime,
            srtt > .zero,
            let first = sentSegments.first(where: { $0.start.precedesOrEquals(sendUnacknowledged) && sendUnacknowledged.precedes($0.end) })
        else { return false }
        let deliveredAfter = first.sentAt < rackXmit
            || (first.sentAt == rackXmit && (rackEndSequence.map { first.end.precedes($0) } ?? false))
        guard deliveredAfter else { return false }
        let minRTT = retransmissionEstimator.minimumRoundTripTime ?? srtt
        let reoWnd: Duration
        if congestionControl.isInFastRecovery, !rackReorderingSeen {
            reoWnd = .zero
        } else {
            reoWnd = min(max(minRTT / 4, .milliseconds(1)), srtt)
        }
        return now - first.sentAt >= srtt + reoWnd
    }

    mutating func updateLossProbeTimer(at now: ContinuousClock.Instant) {
        guard state == .established || state == .closeWait || state == .finWait1 || state == .closing else {
            timers[.lossProbe] = nil
            return
        }
        let flight = max(0, Int(dataSendNext.distance(from: sendUnacknowledged)))
        guard flight > 0, sendWindow >= flight, !congestionControl.isInFastRecovery, !transmitNext.precedes(sendNext), retransmissionCount == 0, !tlpInFlight,
            let srtt = retransmissionEstimator.smoothedRoundTripTime,
            srtt > .zero,
            let rtoDeadline = timers[.retransmission]
        else {
            timers[.lossProbe] = nil
            return
        }
        let base = max(srtt * 2, .milliseconds(10))
        let pto = flight <= sendMaximumSegmentSize ? base + .milliseconds(45) : base
        let probeAt = now + pto
        timers[.lossProbe] = probeAt < rtoDeadline ? probeAt : nil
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
        let segmentEnd = start.advanced(by: UInt32(length))
        let end = segmentEnd.advanced(by: fin ? 1 : 0)
        outputs.append(.segment(dataSegment(from: start, length: length, fin: fin)))
        if length > 0 {
            recordSentSegment(start: start, end: segmentEnd, at: now, isRetransmit: true)
        }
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
        let gain = Int(receiveWindowEnd.distance(from: advertisedWindowEnd))
        let threshold = min(receiveBuffer.capacity / 2, sendMaximumSegmentSize)
        let earlyThreshold = min(receiveBuffer.capacity / 4, 128 * 1024)
        if gain >= earlyThreshold { return true }
        guard Int(advertisedWindowEnd.distance(from: receiveNext)) <= receiveBuffer.capacity / 2 else { return false }
        return gain >= threshold
    }

    private var receiveWindowEnd: SequenceNumber {
        let limit = min(receiveBuffer.capacity, receiveWindowLimit)
        return receiveBuffer.nextSequence.advanced(by: UInt32(max(0, limit - receiveBuffer.readableCount)))
    }
}
