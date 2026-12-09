struct SACKScoreboard: Sendable, Equatable {
    static let maximumRanges = 32

    private(set) var ranges: [Range<Int>] = []

    var sackedByteCount: Int { ranges.reduce(0) { $0 + $1.count } }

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
        ranges.count >= NewRenoCongestionControl.duplicateACKThreshold
            || sackedByteCount > (NewRenoCongestionControl.duplicateACKThreshold - 1) * smss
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
