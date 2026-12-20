import SwiftailBase

extension TCPConnection {
    package static func connect(
        from local: IPEndpoint,
        to remote: IPEndpoint,
        initialSequenceNumber: SequenceNumber,
        at now: ContinuousClock.Instant
    ) -> (connection: TCPConnection, outputs: [Output]) {
        var connection = TCPConnection(
            state: .synSent, local: local, remote: remote,
            initialSendSequence: initialSequenceNumber, initialReceiveSequence: SequenceNumber(0),
            offersWindowScale: true, at: now)
        connection.timers[.retransmission] = now + connection.retransmissionTimeout
        return (connection, [.segment(connection.synchronizeSegment())])
    }

    package static func accept(
        _ syn: TCPSegment,
        initialSequenceNumber: SequenceNumber,
        receiveWindowLimit: Int = ReceiveBuffer.defaultCapacity,
        at now: ContinuousClock.Instant
    ) throws(AcceptError) -> (connection: TCPConnection, outputs: [Output]) {
        guard syn.flags.contains(.syn), !syn.flags.contains(.ack), !syn.flags.contains(.rst) else {
            throw .notInitialSYN
        }
        guard let peerSize = acceptablePeerSegmentSize(syn) else {
            throw .unacceptableMaximumSegmentSize(reset: TCPSegment.reset(answering: syn)!)
        }
        var connection = TCPConnection(
            state: .synReceived, local: syn.destination, remote: syn.source,
            initialSendSequence: initialSequenceNumber, initialReceiveSequence: syn.sequenceNumber,
            offersWindowScale: syn.windowScale != nil, receiveWindowLimit: receiveWindowLimit, at: now)
        connection.adoptPeerSynchronize(syn, peerSegmentSize: peerSize)
        connection.timers[.retransmission] = now + connection.retransmissionTimeout
        return (connection, [.segment(connection.synchronizeSegment())])
    }

    func synchronizeSegment() -> TCPSegment {
        let acknowledges = state == .synReceived
        return TCPSegment(
            source: localEndpoint, destination: remoteEndpoint, sequenceNumber: initialSendSequence,
            acknowledgmentNumber: acknowledges ? receiveNext : SequenceNumber(0),
            flags: acknowledges ? [.syn, .ack] : [.syn],
            window: UInt16(min(Self.synchronizeWindow, receiveWindowLimit)),
            maximumSegmentSize: UInt16(receiveMaximumSegmentSize),
            windowScale: offersWindowScale ? UInt8(Self.ownWindowShift) : nil,
            sackPermitted: !acknowledges || peerPermitsSACK)
    }

    mutating func receiveInSynSent(_ segment: TCPSegment, at now: ContinuousClock.Instant, into outputs: inout [Output]) {
        let flags = segment.flags
        let ack = segment.acknowledgmentNumber
        var acknowledgesSynchronize = false
        if flags.contains(.ack) {
            if ack.precedesOrEquals(initialSendSequence) || sendNext.precedes(ack) {
                if !flags.contains(.rst) { outputs.append(.segment(resetSegment(sequence: ack))) }
                return
            }
            acknowledgesSynchronize = sendUnacknowledged.precedes(ack)
        }
        if flags.contains(.rst) {
            if acknowledgesSynchronize { terminate(.refused, into: &outputs) }
            return
        }
        guard flags.contains(.syn), acknowledgesSynchronize else { return }
        guard let peerSize = Self.acceptablePeerSegmentSize(segment) else {
            outputs.append(.segment(resetSegment(sequence: ack)))
            terminate(.refused, into: &outputs)
            return
        }
        receiveBuffer = ReceiveBuffer(initialSequence: segment.sequenceNumber.advanced(by: 1))
        advertisedWindowEnd = receiveNext.advanced(by: UInt32(Self.synchronizeWindow))
        adoptPeerSynchronize(segment, peerSegmentSize: peerSize)
        sendUnacknowledged = ack
        sendWindowUpdateAcknowledgment = ack
        establish(at: now, into: &outputs)
        scheduleAcknowledgment(immediately: true, at: now)
    }

    static func acceptablePeerSegmentSize(_ syn: TCPSegment) -> Int? {
        let size = syn.maximumSegmentSize.map(Int.init) ?? defaultPeerMaximumSegmentSize(for: syn.source.address)
        return size >= minimumPeerSegmentSize ? size : nil
    }

    mutating func adoptPeerSynchronize(_ syn: TCPSegment, peerSegmentSize: Int) {
        sendMaximumSegmentSize = min(peerSegmentSize, receiveMaximumSegmentSize)
        peerPermitsSACK = syn.sackPermitted
        statistics.sackPermitted = syn.sackPermitted
        if offersWindowScale, let shift = syn.windowScale {
            sendWindowShift = min(Int(shift), Self.maximumWindowShift)
            receiveWindowShift = Self.ownWindowShift
        }
        sendWindow = Int(syn.window)
        maximumSendWindow = sendWindow
        lastPeerWindow = sendWindowShift == 0 ? sendWindow : nil
        sendWindowUpdateSequence = syn.sequenceNumber
    }

    mutating func establish(at now: ContinuousClock.Instant, into outputs: inout [Output]) {
        state = .established
        if retransmissionCount == 0 {
            retransmissionEstimator.recordSample(now - synchronizeSentAt)
        }
        retransmissionEstimator.handshakeCompleted()
        retransmissionCount = 0
        retransmittedEnd = sendUnacknowledged
        isInSACKRecovery = false
        sentSegments.removeAll()
        rackXmitTimestamp = nil
        rackEndSequence = nil
        rackReorderingSeen = false
        tlpInFlight = false
        tlpHighSequence = nil
        congestionControl = NewRenoCongestionControl(
            maximumSegmentSize: sendMaximumSegmentSize, initialSequenceNumber: initialSendSequence, usesCUBIC: true)
        statistics.maximumCongestionWindow = congestionControl.congestionWindow
        timers[.retransmission] = nil
        timers[.keepalive] = now + Self.keepaliveIdle
        outputs.append(.event(.established))
    }
}
