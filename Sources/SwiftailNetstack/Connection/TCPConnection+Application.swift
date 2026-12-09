extension TCPConnection {
    package mutating func write(
        _ bytes: ArraySlice<UInt8>, at now: ContinuousClock.Instant
    ) -> (accepted: Int, outputs: [Output]) {
        guard canWrite else { return (0, []) }
        let accepted = sendBuffer.append(bytes)
        if accepted < bytes.count { isWriteBlocked = true }
        return (accepted, completeCall(at: now))
    }

    package mutating func read(
        upTo maximumLength: Int, at now: ContinuousClock.Instant
    ) -> (bytes: [UInt8], outputs: [Output]) {
        let bytes = receiveBuffer.read(upTo: maximumLength)
        guard state != .closed else { return (bytes, []) }
        if !bytes.isEmpty, !finReceived, state.canReceiveData, windowUpdateIsDue {
            scheduleAcknowledgment(immediately: true, at: now)
        }
        return (bytes, completeCall(at: now))
    }

    package mutating func openReceiveWindow(at now: ContinuousClock.Instant) -> [Output] {
        receiveWindowLimit = receiveBuffer.capacity
        guard state != .closed else { return [] }
        if state == .established, windowUpdateIsDue {
            scheduleAcknowledgment(immediately: true, at: now)
        }
        return completeCall(at: now)
    }

    package mutating func finishWriting(at now: ContinuousClock.Instant) -> [Output] {
        guard canWrite else { return [] }
        finRequested = true
        return completeCall(at: now)
    }

    package mutating func close(at now: ContinuousClock.Instant) -> [Output] {
        switch state {
        case .closed: return []
        case .synSent:
            var outputs: [Output] = []
            terminate(.aborted, into: &outputs)
            return outputs
        case .timeWait:
            readClosed = true
            receiveBuffer = ReceiveBuffer(initialSequence: receiveBuffer.nextSequence)
            return []
        default: break
        }
        readClosed = true
        if receiveBuffer.readableCount > 0 {
            var outputs: [Output] = [.segment(resetSegment(sequence: sendNext))]
            terminate(.aborted, into: &outputs)
            return outputs
        }
        if canWrite { finRequested = true }
        if state == .finWait2, timers[.finWait2Linger] == nil {
            timers[.finWait2Linger] = now + Self.finWait2Linger
        }
        return completeCall(at: now)
    }

    package mutating func abort() -> [Output] {
        var outputs: [Output] = []
        switch state {
        case .closed: return []
        case .synSent, .closing, .lastAck, .timeWait: break
        case .synReceived, .established, .finWait1, .finWait2, .closeWait:
            outputs.append(.segment(resetSegment(sequence: sendNext)))
        }
        terminate(.aborted, into: &outputs)
        return outputs
    }

    var canWrite: Bool {
        !finRequested && (state == .synSent || state == .synReceived || state == .established || state == .closeWait)
    }

    private mutating func completeCall(at now: ContinuousClock.Instant) -> [Output] {
        guard state != .closed else { return [] }
        var outputs: [Output] = []
        transmit(at: now, into: &outputs)
        flushAcknowledgment(at: now, into: &outputs)
        return outputs
    }
}
