import SwiftailBase

package struct TCPConnection: Sendable {
    package enum State: Sendable, Equatable {
        case synSent, synReceived, established, finWait1, finWait2, closeWait, closing, lastAck, timeWait, closed

        var canReceiveData: Bool {
            self == .established || self == .finWait1 || self == .finWait2
        }

        var supportsKeepalive: Bool {
            self == .established || self == .closeWait || self == .finWait2
        }
    }

    package enum Output: Sendable, Equatable {
        case segment(TCPSegment)
        case event(Event)
    }

    package enum Event: Sendable, Equatable {
        case established, readable, writable, endOfStream
        case closed(CloseReason)
    }

    package enum CloseReason: Sendable, Equatable {
        case finished, reset, refused, timedOut, aborted
    }

    package enum AcceptError: Error, Sendable, Equatable {
        case notInitialSYN
        case unacceptableMaximumSegmentSize(reset: TCPSegment)
    }

    package struct Statistics: Sendable, Equatable {
        package let openedAt: ContinuousClock.Instant
        package var sackPermitted = false
        package var sentBytes = 0
        package var retransmittedBytes = 0
        package var retransmissionTimeouts = 0
        package var fastRetransmits = 0
        package var partialAcknowledgmentRetransmits = 0
        package var duplicateAcknowledgments = 0
        package var acknowledgmentsWithSACK = 0
        package var sackExcludedDuplicateAcknowledgments = 0
        package var retransmissionTimeoutsDuringRecovery = 0
        package var retransmissionTimeoutsRepeated = 0
        package var retransmissionTimeoutsAtTail = 0
        package var retransmissionTimeoutsWithDuplicateAcks = 0
        package var maximumCongestionWindow = 0
        package var slowStartThresholdReductions = 0

        package init(openedAt: ContinuousClock.Instant) {
            self.openedAt = openedAt
        }
    }

    package static let defaultReceiveBufferCapacity = ReceiveBuffer.defaultCapacity
    package static let defaultSendBufferCapacity = SendBuffer.defaultCapacity

    static let maximumTransmissionUnit = 1280
    static let ownWindowShift = 5
    static let maximumWindowShift = 14
    static let synchronizeWindow = min(Int(UInt16.max), ReceiveBuffer.defaultCapacity)
    static let unacceptedReceiveWindow = 16 * 1024
    static let minimumPeerSegmentSize = 64
    static let synchronizeRetransmissionLimit = 7
    static let dataRetransmissionLimit = 15
    static let zeroWindowProbeLimit = 15
    static let maximumZeroWindowProbeInterval = Duration.seconds(60)
    static let delayedAcknowledgmentTimeout = Duration.milliseconds(40)
    static let sillyWindowOverrideTimeout = Duration.milliseconds(200)
    static let keepaliveIdle = Duration.seconds(2 * 60 * 60)
    static let keepaliveInterval = Duration.seconds(75)
    static let keepaliveProbeLimit = 9
    static let timeWaitDuration = Duration.seconds(60)
    static let maximumTimeWaitLifetime = Duration.seconds(240)
    static let finWait2Linger = Duration.seconds(60)

    package internal(set) var state: State
    package let localEndpoint: IPEndpoint
    package let remoteEndpoint: IPEndpoint

    let initialSendSequence: SequenceNumber
    package internal(set) var sendUnacknowledged: SequenceNumber
    package internal(set) var sendNext: SequenceNumber
    var transmitNext: SequenceNumber
    package internal(set) var sendWindow = 0
    var maximumSendWindow = 0
    var sendWindowUpdateSequence: SequenceNumber
    var sendWindowUpdateAcknowledgment: SequenceNumber
    var lastPeerWindow: Int?
    var sendWindowShift = 0
    package internal(set) var sendMaximumSegmentSize: Int
    var sendBuffer: SendBuffer
    var finRequested = false
    var isWriteBlocked = false

    let receiveMaximumSegmentSize: Int
    var receiveWindowShift = 0
    let offersWindowScale: Bool
    var peerPermitsSACK = false
    var receiveBuffer: ReceiveBuffer
    var receiveWindowLimit: Int
    var advertisedWindowEnd: SequenceNumber
    var finReceived = false
    var pendingFinSequence: SequenceNumber?
    var readClosed = false
    var unacknowledgedByteCount = 0

    var retransmissionEstimator = RTOEstimator()
    var congestionControl: NewRenoCongestionControl
    var sackScoreboard = SACKScoreboard()
    var isInSACKRecovery = false
    var retransmittedEnd: SequenceNumber
    var sentSegments: [SentSegment] = []
    var rackXmitTimestamp: ContinuousClock.Instant?
    var rackEndSequence: SequenceNumber?
    var rackReorderingSeen = false
    var tlpInFlight = false
    var tlpHighSequence: SequenceNumber?
    var retransmissionCount = 0
    var isFastRetransmitPending = false
    var isLimitedTransmitPending = false
    var hasDuplicateAcknowledgmentSignal = false
    var acknowledgedSinceRetransmissionTimeout = false
    var roundTripSample: RoundTripSample?
    let synchronizeSentAt: ContinuousClock.Instant
    var lastDataSentAt: ContinuousClock.Instant?
    package internal(set) var statistics: Statistics

    var timers = ConnectionTimers()
    var timeWaitEnteredAt: ContinuousClock.Instant?
    var zeroWindowProbeCount = 0
    var zeroWindowProbeInterval = Duration.zero
    var keepaliveProbeCount = 0
    var challengeLimiter = ChallengeACKLimiter()

    struct SentSegment: Sendable {
        var start: SequenceNumber
        var end: SequenceNumber
        var sentAt: ContinuousClock.Instant
        var isRetransmit: Bool
    }

    struct RoundTripSample: Sendable {
        var start: SequenceNumber
        var end: SequenceNumber
        var sentAt: ContinuousClock.Instant
    }

    init(
        state: State,
        local: IPEndpoint,
        remote: IPEndpoint,
        initialSendSequence: SequenceNumber,
        initialReceiveSequence: SequenceNumber,
        offersWindowScale: Bool,
        receiveWindowLimit: Int = ReceiveBuffer.defaultCapacity,
        at now: ContinuousClock.Instant
    ) {
        self.state = state
        localEndpoint = local
        remoteEndpoint = remote
        self.initialSendSequence = initialSendSequence
        sendUnacknowledged = initialSendSequence
        sendNext = initialSendSequence.advanced(by: 1)
        transmitNext = sendNext
        sendWindowUpdateSequence = initialReceiveSequence
        sendWindowUpdateAcknowledgment = initialSendSequence
        let ownSize = Self.ownMaximumSegmentSize(for: local.address)
        receiveMaximumSegmentSize = ownSize
        sendMaximumSegmentSize = ownSize
        sendBuffer = SendBuffer(firstSequence: sendNext)
        self.offersWindowScale = offersWindowScale
        let receiveNext = initialReceiveSequence.advanced(by: 1)
        receiveBuffer = ReceiveBuffer(initialSequence: receiveNext)
        self.receiveWindowLimit = receiveWindowLimit
        advertisedWindowEnd = receiveNext.advanced(by: UInt32(min(Self.synchronizeWindow, receiveWindowLimit)))
        retransmittedEnd = sendUnacknowledged
        congestionControl = NewRenoCongestionControl(
            maximumSegmentSize: ownSize, initialSequenceNumber: initialSendSequence, usesCUBIC: true)
        synchronizeSentAt = now
        statistics = Statistics(openedAt: now)
    }

    package var receiveNext: SequenceNumber { receiveBuffer.nextSequence.advanced(by: finReceived ? 1 : 0) }
    package var readableByteCount: Int { receiveBuffer.readableCount }
    package var writableByteCount: Int { sendBuffer.freeSpace }
    package var unacknowledgedSendByteCount: Int { sendBuffer.count }
    package var hasReceivedEndOfStream: Bool { finReceived }
    package var retransmissionTimeout: Duration { retransmissionEstimator.retransmissionTimeout }
    package var congestionWindow: Int { congestionControl.congestionWindow }

    static func ownMaximumSegmentSize(for address: IPAddress) -> Int {
        maximumTransmissionUnit - (address.isIPv4 ? 20 : 40) - 20
    }

    static func defaultPeerMaximumSegmentSize(for address: IPAddress) -> Int {
        address.isIPv4 ? 536 : 1220
    }

    var finSequence: SequenceNumber { sendBuffer.endSequence }
    var finSent: Bool { finRequested && sendNext == finSequence.advanced(by: 1) }
    var finAcknowledged: Bool { finRequested && sendUnacknowledged == finSequence.advanced(by: 1) }
    var hasOutstandingData: Bool { sendUnacknowledged != sendNext }
    var dataSendNext: SequenceNumber { finSequence.precedes(sendNext) ? finSequence : sendNext }
    var sendWindowEnd: SequenceNumber { sendUnacknowledged.advanced(by: UInt32(clamping: sendWindow)) }

    mutating func terminate(_ reason: CloseReason, into outputs: inout [Output]) {
        state = .closed
        timers.removeAll()
        roundTripSample = nil
        sackScoreboard.clear()
        isInSACKRecovery = false
        sentSegments.removeAll()
        rackXmitTimestamp = nil
        rackEndSequence = nil
        tlpInFlight = false
        tlpHighSequence = nil
        if reason != .finished {
            receiveBuffer = ReceiveBuffer(initialSequence: receiveBuffer.nextSequence)
        }
        sendBuffer = SendBuffer(firstSequence: sendBuffer.endSequence)
        outputs.append(.event(.closed(reason)))
    }
}

struct ChallengeACKLimiter: Sendable, Equatable {
    static let interval = Duration.seconds(5)
    static let limit = 10

    private var windowStart: ContinuousClock.Instant?
    private var sentInWindow = 0

    mutating func permit(at now: ContinuousClock.Instant) -> Bool {
        if let start = windowStart, now - start < Self.interval {
            guard sentInWindow < Self.limit else { return false }
        } else {
            windowStart = now
            sentInWindow = 0
        }
        sentInWindow += 1
        return true
    }
}
