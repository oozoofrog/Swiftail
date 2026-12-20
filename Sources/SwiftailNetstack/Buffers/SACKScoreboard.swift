struct SACKScoreboard: Sendable, Equatable {
    static let maximumRanges = 32

    private(set) var ranges: [Range<Int>] = []

    var sackedByteCount: Int { ranges.reduce(0) { $0 + $1.count } }
    var highestSACKedOffset: Int { ranges.last?.upperBound ?? 0 }

    mutating func advance(by delta: Int) {
        guard delta > 0, !ranges.isEmpty else { return }
        if ranges.contains(where: { $0.lowerBound <= delta && delta < $0.upperBound }) {
            clear()
            return
        }
        ranges = ranges.compactMap { range in
            range.upperBound <= delta ? nil : (range.lowerBound - delta)..<(range.upperBound - delta)
        }
    }

    @discardableResult
    mutating func update(
        with blocks: [TCPSegment.SACKBlock], sendUnacknowledged: SequenceNumber, sendNext: SequenceNumber,
        dataEnd: SequenceNumber
    ) -> Bool {
        let sendLimit = Int(sendNext.distance(from: sendUnacknowledged))
        let dataLimit = min(sendLimit, Int(dataEnd.distance(from: sendUnacknowledged)))
        var hasNewInformation = false
        for block in blocks.prefix(TCPSegment.maximumSACKBlockCount) {
            let start = Int(block.leftEdge.distance(from: sendUnacknowledged))
            let end = Int(block.rightEdge.distance(from: sendUnacknowledged))
            guard start > 0, end > start, end <= sendLimit else { continue }
            let trimmedEnd = min(end, dataLimit)
            guard trimmedEnd > start else { continue }
            if insert(start..<trimmedEnd) { hasNewInformation = true }
        }
        return hasNewInformation
    }

    func isFirstUnacknowledgedLost(smss: Int) -> Bool {
        isLost(offset: 0, smss: smss)
    }

    /// RFC 6675 §4 `IsLost(SeqNum)` on offsets relative to `SND.UNA`.
    func isLost(offset: Int, smss: Int) -> Bool {
        guard smss > 0, !ranges.isEmpty else { return false }
        var higherRanges = 0
        var higherBytes = 0
        for range in ranges where range.lowerBound > offset {
            higherRanges += 1
            higherBytes += range.count
            if higherRanges >= NewRenoCongestionControl.duplicateACKThreshold
                || higherBytes > (NewRenoCongestionControl.duplicateACKThreshold - 1) * smss
            {
                return true
            }
        }
        return false
    }

    func isSACKed(offset: Int) -> Bool {
        ranges.contains { $0.lowerBound <= offset && offset < $0.upperBound }
    }

    /// Returns whether `[start, end)` is completely covered by a single SACK range.
    func covers(_ span: Range<Int>) -> Bool {
        guard !span.isEmpty else { return false }
        return ranges.contains { $0.lowerBound <= span.lowerBound && span.upperBound <= $0.upperBound }
    }

    /// RFC 6675 §4 `SetPipe()` on half-open offsets `[0, sendLimit)`.
    func pipe(sendLimit: Int, retransmittedEnd: Int, smss: Int) -> Int {
        guard sendLimit > 0 else { return 0 }
        var total = 0
        var cursor = 0
        var rangeIndex = 0
        let highRxt = max(0, retransmittedEnd)
        while cursor < sendLimit {
            while rangeIndex < ranges.count, ranges[rangeIndex].upperBound <= cursor {
                rangeIndex += 1
            }
            let holeEnd: Int
            if rangeIndex < ranges.count, ranges[rangeIndex].lowerBound <= cursor {
                cursor = min(sendLimit, ranges[rangeIndex].upperBound)
                continue
            } else if rangeIndex < ranges.count {
                holeEnd = min(sendLimit, ranges[rangeIndex].lowerBound)
            } else {
                holeEnd = sendLimit
            }
            let length = holeEnd - cursor
            if !isLost(offset: cursor, smss: smss) {
                total += length
            }
            if cursor < highRxt {
                total += min(holeEnd, highRxt) - cursor
            }
            cursor = holeEnd
        }
        return total
    }

    /// RFC 6675 §5 `NextSeg()` rules (1) and (3) over unsacked holes `[retransmittedEnd, min(sendLimit, highestSACKedOffset))`.
    func nextRetransmitSegment(
        sendLimit: Int, retransmittedEnd: Int, smss: Int, payloadLimit: Int, allowNonLost: Bool
    ) -> Range<Int>? {
        let ceiling = min(sendLimit, highestSACKedOffset)
        guard ceiling > 0, payloadLimit > 0 else { return nil }
        var cursor = max(0, retransmittedEnd)
        var rangeIndex = 0
        while cursor < ceiling {
            while rangeIndex < ranges.count, ranges[rangeIndex].upperBound <= cursor {
                rangeIndex += 1
            }
            if rangeIndex < ranges.count, ranges[rangeIndex].lowerBound <= cursor {
                cursor = min(ceiling, ranges[rangeIndex].upperBound)
                continue
            }
            let holeEnd = rangeIndex < ranges.count ? min(ceiling, ranges[rangeIndex].lowerBound) : ceiling
            if allowNonLost || isLost(offset: cursor, smss: smss) {
                return cursor..<min(holeEnd, cursor + payloadLimit)
            }
            cursor = holeEnd
        }
        return nil
    }

    /// SR9: returns the first unsacked offset at or after `offset`, clamped to `limit`.
    func firstUnsackedOffset(atOrAfter offset: Int, limit: Int) -> Int {
        var cursor = max(0, offset)
        guard cursor < limit else { return limit }
        for range in ranges {
            if range.upperBound <= cursor { continue }
            if range.lowerBound > cursor { break }
            cursor = range.upperBound
            if cursor >= limit { return limit }
        }
        return min(cursor, limit)
    }

    mutating func clear() {
        ranges.removeAll()
    }

    private mutating func insert(_ block: Range<Int>) -> Bool {
        let first = ranges.firstIndex { $0.upperBound >= block.lowerBound } ?? ranges.count
        let last = ranges[first...].firstIndex { $0.lowerBound > block.upperBound } ?? ranges.count
        if first == last {
            guard ranges.count < Self.maximumRanges else { return false }
            ranges.insert(block, at: first)
            return true
        }
        let merged = min(block.lowerBound, ranges[first].lowerBound)..<max(block.upperBound, ranges[last - 1].upperBound)
        let previouslySACKed = ranges[first..<last].reduce(0) { $0 + $1.count }
        ranges.replaceSubrange(first..<last, with: [merged])
        return merged.count > previouslySACKed
    }
}
