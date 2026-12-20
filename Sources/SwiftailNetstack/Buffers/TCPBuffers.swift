import Foundation
import SwiftailBase

struct ByteRing: Sendable {
    private static let minimumAllocation = 4096

    let capacity: Int
    private var storage: [UInt8] = []
    private var head = 0

    var allocatedByteCount: Int { storage.count }

    init(capacity: Int) {
        precondition(capacity > 0, "Storage capacity must be positive")
        precondition(capacity <= 1 << 30, "Capacity exceeds the sequence number comparison range")
        self.capacity = capacity
    }

    mutating func write(_ bytes: ArraySlice<UInt8>, at offset: Int) {
        precondition(offset >= 0 && bytes.count <= capacity - offset, "Write exceeds capacity")
        guard !bytes.isEmpty else { return }
        let start = (head + offset) % capacity
        let firstCount = min(bytes.count, capacity - start)
        grow(toCover: start + firstCount)
        storage.replaceSubrange(start..<start + firstCount, with: bytes.prefix(firstCount))
        let restCount = bytes.count - firstCount
        if restCount > 0 {
            storage.replaceSubrange(0..<restCount, with: bytes.suffix(restCount))
        }
    }

    func copy(from offset: Int, count: Int) -> [UInt8] {
        precondition(offset >= 0 && count >= 0 && count <= capacity - offset, "Read exceeds capacity")
        guard count > 0 else { return [] }
        let start = (head + offset) % capacity
        let firstCount = min(count, capacity - start)
        var bytes = Array(storage[start..<start + firstCount])
        if firstCount < count {
            bytes.append(contentsOf: storage[0..<count - firstCount])
        }
        return bytes
    }

    mutating func discard(_ count: Int) {
        precondition(count >= 0 && count <= capacity, "Discard count exceeds capacity")
        head = (head + count) % capacity
    }

    mutating func rewind() {
        head = 0
    }

    private mutating func grow(toCover end: Int) {
        guard end > storage.count else { return }
        let target = min(capacity, max(end, storage.count * 2, Self.minimumAllocation))
        storage.append(contentsOf: repeatElement(0, count: target - storage.count))
    }
}

struct ReceiveBuffer: Sendable {
    static let defaultCapacity = 1024 * 1024
    static let maximumOutOfOrderRanges = 32

    private struct Extent: Sendable {
        var start: Int
        var end: Int
        var lastInsertion: UInt64
    }

    struct Insertion: Sendable, Equatable {
        var advancedCount = 0
        var storedCount = 0
        var filledGap = false
        var rejectedForRangeLimit = false
    }

    private var ring: ByteRing
    private var extents: [Extent] = []
    private var insertionCount: UInt64 = 0

    private(set) var nextSequence: SequenceNumber
    private(set) var readableCount = 0

    init(initialSequence: SequenceNumber, capacity: Int = ReceiveBuffer.defaultCapacity) {
        ring = ByteRing(capacity: capacity)
        nextSequence = initialSequence
        extents.reserveCapacity(Self.maximumOutOfOrderRanges)
    }

    var capacity: Int { ring.capacity }
    var windowSize: Int { capacity - readableCount }
    var windowEnd: SequenceNumber { nextSequence.advanced(by: UInt32(windowSize)) }
    var outOfOrderRangeCount: Int { extents.count }
    var outOfOrderByteCount: Int { extents.reduce(0) { $0 + ($1.end - $1.start) } }
    var allocatedByteCount: Int { ring.allocatedByteCount }

    mutating func insert(_ bytes: ArraySlice<UInt8>, at sequence: SequenceNumber) -> Insertion {
        let start = Int(sequence.distance(from: nextSequence))
        let skipped = max(0, -start)
        let lower = max(0, start)
        guard skipped < bytes.count, lower < windowSize else { return Insertion() }
        let upper = lower + min(bytes.count - skipped, windowSize - lower)
        let payload = bytes[bytes.startIndex + skipped..<bytes.startIndex + skipped + (upper - lower)]

        let first = extents.firstIndex { $0.end >= lower } ?? extents.count
        let last = extents[first...].firstIndex { $0.start > upper } ?? extents.count
        if first == last, lower > 0, extents.count >= Self.maximumOutOfOrderRanges {
            return Insertion(rejectedForRangeLimit: true)
        }

        var storedCount = 0
        var cursor = lower
        for extent in extents[first..<last] {
            if extent.start > cursor {
                storedCount += write(payload, from: cursor, to: extent.start, payloadBase: lower)
            }
            cursor = max(cursor, extent.end)
        }
        if cursor < upper {
            storedCount += write(payload, from: cursor, to: upper, payloadBase: lower)
        }

        insertionCount &+= 1
        let merged = Extent(
            start: first < last ? min(lower, extents[first].start) : lower,
            end: first < last ? max(upper, extents[last - 1].end) : upper,
            lastInsertion: insertionCount
        )
        let hadOutOfOrderData = !extents.isEmpty
        extents.replaceSubrange(first..<last, with: [merged])

        var advancedCount = 0
        if merged.start == 0 {
            advancedCount = merged.end
            extents.removeFirst()
            for index in extents.indices {
                extents[index].start -= advancedCount
                extents[index].end -= advancedCount
            }
            readableCount += advancedCount
            nextSequence = nextSequence.advanced(by: UInt32(advancedCount))
        }
        return Insertion(
            advancedCount: advancedCount, storedCount: storedCount, filledGap: advancedCount > 0 && hadOutOfOrderData)
    }

    func sackBlocks(limit: Int) -> [TCPSegment.SACKBlock] {
        extents.sorted { $0.lastInsertion > $1.lastInsertion }.prefix(max(0, limit)).map { extent in
            TCPSegment.SACKBlock(
                leftEdge: nextSequence.advanced(by: UInt32(extent.start)),
                rightEdge: nextSequence.advanced(by: UInt32(extent.end)))
        }
    }

    mutating func read(upTo maximumLength: Int) -> [UInt8] {
        let count = min(max(maximumLength, 0), readableCount)
        guard count > 0 else { return [] }
        let bytes = ring.copy(from: 0, count: count)
        ring.discard(count)
        readableCount -= count
        if readableCount == 0, extents.isEmpty { ring.rewind() }
        return bytes
    }

    private mutating func write(_ payload: ArraySlice<UInt8>, from: Int, to: Int, payloadBase: Int) -> Int {
        let begin = payload.startIndex + (from - payloadBase)
        ring.write(payload[begin..<begin + (to - from)], at: readableCount + from)
        return to - from
    }
}

struct SendBuffer: Sendable {
    static let defaultCapacity = 1024 * 1024

    private var ring: ByteRing

    private(set) var startSequence: SequenceNumber
    private(set) var count = 0

    init(firstSequence: SequenceNumber, capacity: Int = SendBuffer.defaultCapacity) {
        ring = ByteRing(capacity: capacity)
        startSequence = firstSequence
    }

    var capacity: Int { ring.capacity }
    var freeSpace: Int { capacity - count }
    var endSequence: SequenceNumber { startSequence.advanced(by: UInt32(count)) }
    var allocatedByteCount: Int { ring.allocatedByteCount }

    mutating func append(_ bytes: ArraySlice<UInt8>) -> Int {
        let accepted = min(bytes.count, freeSpace)
        guard accepted > 0 else { return 0 }
        ring.write(bytes.prefix(accepted), at: count)
        count += accepted
        return accepted
    }

    func bytes(from offset: Int, upTo maximumLength: Int) -> [UInt8] {
        guard offset >= 0, offset < count, maximumLength > 0 else { return [] }
        return ring.copy(from: offset, count: min(maximumLength, count - offset))
    }

    mutating func acknowledge(upTo ack: SequenceNumber) -> Int {
        let released = Int(ack.distance(from: startSequence))
        guard released > 0, released <= count else { return 0 }
        ring.discard(released)
        count -= released
        startSequence = ack
        if count == 0 { ring.rewind() }
        return released
    }
}

struct RTOEstimator: Sendable, Equatable {
    static let initialTimeout = Duration.seconds(1)
    static let minimumTimeout = Duration.milliseconds(200)
    static let maximumTimeout = Duration.seconds(120)
    static let timeoutAfterSYNRetransmission = Duration.seconds(3)

    private(set) var smoothedRoundTripTime: Duration?
    private(set) var roundTripTimeVariation = Duration.zero
    private(set) var minimumRoundTripTime: Duration?
    private(set) var retransmissionTimeout = RTOEstimator.initialTimeout

    private var synTimerHasExpired = false

    mutating func recordSample(_ sample: Duration) {
        let measured = min(max(sample, .zero), Self.maximumTimeout)
        if measured > .zero {
            minimumRoundTripTime = minimumRoundTripTime.map { min($0, measured) } ?? measured
        }
        if let smoothed = smoothedRoundTripTime {
            let deviation = smoothed > measured ? smoothed - measured : measured - smoothed
            roundTripTimeVariation = (roundTripTimeVariation * 3 + deviation) / 4
            smoothedRoundTripTime = (smoothed * 7 + measured) / 8
        } else {
            smoothedRoundTripTime = measured
            roundTripTimeVariation = measured / 2
        }
        retransmissionTimeout = Self.bounded((smoothedRoundTripTime ?? measured) + roundTripTimeVariation * 4)
    }

    mutating func retransmissionTimerExpired(forSYN: Bool = false) {
        retransmissionTimeout = Self.bounded(retransmissionTimeout * 2)
        if forSYN { synTimerHasExpired = true }
    }

    mutating func handshakeCompleted() {
        if synTimerHasExpired {
            retransmissionTimeout = max(retransmissionTimeout, Self.timeoutAfterSYNRetransmission)
            synTimerHasExpired = false
        }
    }

    private static func bounded(_ timeout: Duration) -> Duration {
        min(max(timeout, minimumTimeout), maximumTimeout)
    }
}

struct NewRenoCongestionControl: Sendable, Equatable {
    enum Instruction: Sendable, Equatable {
        case none
        case retransmitFirstUnacknowledgedSegment
    }

    static let maximumWindow = 1 << 30
    static let duplicateACKThreshold = 3
    private static let maximumSegmentSizeRange = 1...65_535
    private static let cubicBeta = 0.7
    private static let cubicC = 0.4
    private static let cubicAlpha = 3.0 * (1.0 - 0.7) / (1.0 + 0.7)

    let maximumSegmentSize: Int
    let usesCUBIC: Bool
    private(set) var congestionWindow: Int
    private(set) var slowStartThreshold = NewRenoCongestionControl.maximumWindow
    private(set) var duplicateACKCount = 0
    private(set) var isInFastRecovery = false
    private(set) var recover: SequenceNumber

    private var lastTimeoutSegment: SequenceNumber?
    private var limitedTransmitByteCount = 0
    private var bytesAcknowledged = 0
    private var cubicEpochStart: ContinuousClock.Instant?
    private var cubicWMax = 0.0
    private var cubicWLastMax = 0.0
    private var cubicOriginPoint = 0.0
    private var cubicK = 0.0
    private var cubicWEst = 0.0
    private let initialWindow: Int

    init(maximumSegmentSize: Int, initialSequenceNumber: SequenceNumber, usesCUBIC: Bool = false) {
        let size = Self.clamped(maximumSegmentSize)
        self.maximumSegmentSize = size
        self.usesCUBIC = usesCUBIC
        initialWindow = Self.initialWindow(maximumSegmentSize: size)
        congestionWindow = initialWindow
        recover = initialSequenceNumber
    }

    static func initialWindow(maximumSegmentSize: Int) -> Int {
        let size = clamped(maximumSegmentSize)
        return min(10 * size, max(2 * size, 14_600))
    }

    var permitsLimitedTransmit: Bool {
        !isInFastRecovery && duplicateACKCount > 0 && duplicateACKCount < Self.duplicateACKThreshold
    }

    func sendableBytes(peerWindow: Int, flightSize: Int) -> Int {
        max(0, min(congestionWindow, max(0, peerWindow)) - max(0, flightSize))
    }

    mutating func acknowledgeNewData(
        bytes: Int, ackNumber: SequenceNumber, sendNext: SequenceNumber,
        at now: ContinuousClock.Instant? = nil, minRTT: Duration? = nil, sackRecovery: Bool = false
    ) -> Instruction {
        guard bytes > 0 else { return .none }
        duplicateACKCount = 0
        limitedTransmitByteCount = 0
        lastTimeoutSegment = nil
        var instruction = Instruction.none
        if isInFastRecovery {
            if ackNumber.precedes(recover) {
                if !sackRecovery {
                    congestionWindow = max(maximumSegmentSize, congestionWindow - bytes)
                    if bytes >= maximumSegmentSize { grow(by: maximumSegmentSize) }
                }
                instruction = .retransmitFirstUnacknowledgedSegment
            } else {
                let flightSize = Self.flightSize(from: ackNumber, to: sendNext)
                if sackRecovery {
                    congestionWindow = min(slowStartThreshold, max(congestionWindow, max(flightSize, maximumSegmentSize)))
                } else {
                    congestionWindow = min(slowStartThreshold, max(flightSize, maximumSegmentSize) + maximumSegmentSize)
                }
                isInFastRecovery = false
                if usesCUBIC {
                    cubicEpochStart = nil
                    bytesAcknowledged = 0
                }
            }
        } else if congestionWindow < slowStartThreshold {
            let cap = usesCUBIC ? 2 * maximumSegmentSize : maximumSegmentSize
            grow(by: min(bytes, cap))
        } else if usesCUBIC, let now {
            growCUBIC(bytes: bytes, at: now, minRTT: minRTT)
        } else {
            grow(by: max(1, maximumSegmentSize * maximumSegmentSize / congestionWindow))
        }
        if !isInFastRecovery, recover.precedes(ackNumber) {
            recover = ackNumber.advanced(by: .max)
        }
        return instruction
    }

    mutating func receiveDuplicateACK(
        ackNumber: SequenceNumber, sendNext: SequenceNumber, sackScoreboard: SACKScoreboard? = nil,
        forceLoss: Bool = false
    ) -> Instruction {
        if duplicateACKCount < Int.max { duplicateACKCount += 1 }
        if isInFastRecovery {
            if !(sackScoreboard.map { !$0.ranges.isEmpty } ?? false) {
                grow(by: maximumSegmentSize)
            }
            return .none
        }
        let detectsLoss: Bool
        if forceLoss {
            detectsLoss = recover.precedesOrEquals(ackNumber)
        } else if let sackScoreboard {
            detectsLoss = recover.precedesOrEquals(ackNumber)
                && (duplicateACKCount >= Self.duplicateACKThreshold
                    || sackScoreboard.isFirstUnacknowledgedLost(smss: maximumSegmentSize))
        } else {
            detectsLoss = duplicateACKCount == Self.duplicateACKThreshold && recover.precedes(ackNumber)
        }
        guard detectsLoss else { return .none }
        let flightSize = Self.flightSize(from: ackNumber, to: sendNext) - limitedTransmitByteCount
        slowStartThreshold = lossThreshold(flightSize: flightSize)
        if usesCUBIC { recordCUBICLoss(flightSize: flightSize) }
        limitedTransmitByteCount = 0
        recover = sendNext
        let hasSACK = sackScoreboard.map { !$0.ranges.isEmpty } ?? false
        if hasSACK {
            congestionWindow = max(slowStartThreshold, maximumSegmentSize)
        } else {
            congestionWindow = min(slowStartThreshold + 3 * maximumSegmentSize, Self.maximumWindow)
        }
        isInFastRecovery = true
        return .retransmitFirstUnacknowledgedSegment
    }

    mutating func retransmissionTimerExpired(sendUnacknowledged: SequenceNumber, sendNext: SequenceNumber) {
        if lastTimeoutSegment != sendUnacknowledged {
            let flight = Self.flightSize(from: sendUnacknowledged, to: sendNext)
            slowStartThreshold = lossThreshold(flightSize: flight)
            if usesCUBIC {
                cubicWMax = 0
                cubicWLastMax = 0
                cubicEpochStart = nil
                cubicWEst = 0
                bytesAcknowledged = 0
            }
        }
        lastTimeoutSegment = sendUnacknowledged
        congestionWindow = maximumSegmentSize
        duplicateACKCount = 0
        limitedTransmitByteCount = 0
        isInFastRecovery = false
        recover = sendNext
    }

    mutating func recordLimitedTransmit(bytes: Int) {
        limitedTransmitByteCount += bytes
    }

    mutating func restartAfterIdle(idleDuration: Duration, retransmissionTimeout: Duration) {
        if idleDuration > retransmissionTimeout {
            congestionWindow = min(initialWindow, congestionWindow)
            if usesCUBIC {
                cubicEpochStart = nil
                bytesAcknowledged = 0
            }
        }
    }

    private mutating func recordCUBICLoss(flightSize: Int) {
        let current = max(Double(flightSize), Double(congestionWindow)) / Double(maximumSegmentSize)
        cubicWMax = current
        if cubicWMax < cubicWLastMax {
            cubicWLastMax = cubicWMax
            cubicWMax *= 0.85
        } else {
            cubicWLastMax = cubicWMax
        }
        cubicEpochStart = nil
        bytesAcknowledged = 0
    }

    private mutating func growCUBIC(bytes: Int, at now: ContinuousClock.Instant, minRTT: Duration?) {
        let mss = Double(maximumSegmentSize)
        let cwndSegs = Double(congestionWindow) / mss
        let epoch: ContinuousClock.Instant
        if let existing = cubicEpochStart {
            epoch = existing
        } else {
            epoch = now
            cubicEpochStart = now
            cubicWEst = cwndSegs
            if cwndSegs < cubicWMax {
                cubicOriginPoint = cubicWMax
                cubicK = cbrt((cubicWMax - cwndSegs) / Self.cubicC)
            } else {
                cubicOriginPoint = cwndSegs
                cubicK = 0
            }
        }
        let rttSeconds = max(0.001, minRTT?.timeIntervalSeconds ?? 0.025)
        let t = max(0.0, epoch.duration(to: now).timeIntervalSeconds) + rttSeconds
        let delta = t - cubicK
        let wCubic = Self.cubicC * delta * delta * delta + cubicOriginPoint
        cubicWEst += Self.cubicAlpha * (Double(bytes) / Double(max(congestionWindow, maximumSegmentSize)))
        bytesAcknowledged += bytes
        if wCubic < cubicWEst {
            let targetBytes = Int((cubicWEst * mss).rounded(.down))
            if targetBytes > congestionWindow {
                grow(by: targetBytes - congestionWindow)
            } else {
                let renoIncrement = Int((Double(bytes) * mss / Double(max(congestionWindow, maximumSegmentSize))).rounded(.down))
                if renoIncrement > 0 { grow(by: renoIncrement) }
                else if bytesAcknowledged >= congestionWindow {
                    bytesAcknowledged -= congestionWindow
                    grow(by: maximumSegmentSize)
                }
            }
        } else {
            let target = min(wCubic, cwndSegs * 1.5)
            let increment = Int(((target - cwndSegs) / max(cwndSegs, 1.0) * Double(bytes)).rounded(.down))
            grow(by: max(1, increment))
        }
    }

    private func lossThreshold(flightSize: Int) -> Int {
        let factor = usesCUBIC ? Double(flightSize) * Self.cubicBeta : Double(flightSize / 2)
        return max(Int(factor), 2 * maximumSegmentSize)
    }

    private mutating func grow(by increment: Int) {
        congestionWindow = min(congestionWindow + increment, Self.maximumWindow)
    }

    private static func flightSize(from: SequenceNumber, to: SequenceNumber) -> Int {
        Int(max(0, to.distance(from: from)))
    }

    private static func clamped(_ size: Int) -> Int {
        min(max(size, maximumSegmentSizeRange.lowerBound), maximumSegmentSizeRange.upperBound)
    }
}
