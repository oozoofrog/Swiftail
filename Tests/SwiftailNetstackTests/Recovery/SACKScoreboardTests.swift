import Testing

@testable import SwiftailNetstack

@Suite("SACK scoreboard")
struct SACKScoreboardTests {
    private let una = SequenceNumber(100_000)
    private let mss = 1_000

    private var sendNext: SequenceNumber { una.advanced(by: 100_000) }

    private func block(_ start: Int, _ end: Int, from base: SequenceNumber? = nil) -> TCPSegment.SACKBlock {
        let origin = base ?? una
        return TCPSegment.SACKBlock(
            leftEdge: origin.advanced(by: UInt32(bitPattern: Int32(start))),
            rightEdge: origin.advanced(by: UInt32(bitPattern: Int32(end))))
    }

    private func update(
        _ scoreboard: inout SACKScoreboard, _ blocks: [TCPSegment.SACKBlock],
        sendUnacknowledged: SequenceNumber? = nil, sendNext: SequenceNumber? = nil, dataEnd: SequenceNumber? = nil
    ) -> Bool {
        let next = sendNext ?? self.sendNext
        return scoreboard.update(
            with: blocks, sendUnacknowledged: sendUnacknowledged ?? una, sendNext: next, dataEnd: dataEnd ?? next)
    }

    private func scoreboard(_ ranges: [(Int, Int)]) -> SACKScoreboard {
        var scoreboard = SACKScoreboard()
        for range in ranges { _ = update(&scoreboard, [block(range.0, range.1)]) }
        return scoreboard
    }

    @Test("Merges overlapping and touching blocks into disjoint, non-adjacent ranges ordered by start")
    func merging() {
        var scoreboard = SACKScoreboard()
        #expect(update(&scoreboard, [block(5_000, 6_000), block(1_000, 2_000)]))
        #expect(scoreboard.ranges == [1_000..<2_000, 5_000..<6_000])
        #expect(update(&scoreboard, [block(1_500, 2_500)]))
        #expect(scoreboard.ranges == [1_000..<2_500, 5_000..<6_000])
        #expect(update(&scoreboard, [block(4_500, 5_000)]))
        #expect(scoreboard.ranges == [1_000..<2_500, 4_500..<6_000])
        #expect(update(&scoreboard, [block(2_500, 4_500)]))
        #expect(scoreboard.ranges == [1_000..<6_000])
        #expect(update(&scoreboard, [block(500, 7_000)]))
        #expect(scoreboard.ranges == [500..<7_000])
        #expect(scoreboard.sackedByteCount == 6_500)
    }

    @Test("Accepts up to four unordered blocks in one ACK")
    func fourUnorderedBlocks() {
        var scoreboard = SACKScoreboard()
        let blocks = [block(7_000, 8_000), block(1_000, 2_000), block(5_000, 6_000), block(3_000, 4_000)]
        #expect(update(&scoreboard, blocks))
        #expect(scoreboard.ranges == [1_000..<2_000, 3_000..<4_000, 5_000..<6_000, 7_000..<8_000])
    }

    @Test("A repeated block, or one inside an existing range, carries no new SACK information")
    func noNewInformation() {
        var scoreboard = scoreboard([(1_000, 3_000)])
        #expect(!update(&scoreboard, [block(1_000, 3_000)]))
        #expect(!update(&scoreboard, [block(1_500, 2_500)]))
        #expect(!update(&scoreboard, []))
        #expect(scoreboard.ranges == [1_000..<3_000])
        #expect(update(&scoreboard, [block(1_000, 3_000), block(2_000, 3_001)]))
        #expect(scoreboard.ranges == [1_000..<3_001])
    }

    @Test("Discards blocks starting at or below SND.UNA, empty or reversed blocks, and blocks beyond SND.NXT")
    func discardsInvalidBlocks() {
        var scoreboard = SACKScoreboard()
        let invalid = [
            block(0, 1_000), block(-500, 1_000), block(-2_000, -1_000), block(2_000, 2_000), block(3_000, 2_000),
            block(99_000, 100_001),
        ]
        for candidate in invalid {
            #expect(!update(&scoreboard, [candidate]), "\(candidate)")
        }
        #expect(scoreboard.ranges.isEmpty)
        #expect(update(&scoreboard, [block(0, 1_000), block(99_000, 100_000)]))
        #expect(scoreboard.ranges == [99_000..<100_000])
    }

    @Test("A block that wraps almost 2³² is reversed and discarded")
    func discardsWrappedBlock() {
        var scoreboard = SACKScoreboard()
        let reversed = TCPSegment.SACKBlock(leftEdge: una.advanced(by: 5_000), rightEdge: una.advanced(by: 4_000))
        #expect(!update(&scoreboard, [reversed]))
        #expect(scoreboard.ranges.isEmpty)
    }

    @Test("Trims a block that covers the FIN sequence number to the end of data and discards a block covering only FIN")
    func trimsFin() {
        let dataEnd = una.advanced(by: 10_000)
        let finNext = dataEnd.advanced(by: 1)
        var scoreboard = SACKScoreboard()
        #expect(!update(&scoreboard, [block(10_000, 10_001)], sendNext: finNext, dataEnd: dataEnd))
        #expect(scoreboard.ranges.isEmpty)
        #expect(update(&scoreboard, [block(8_000, 10_001)], sendNext: finNext, dataEnd: dataEnd))
        #expect(scoreboard.ranges == [8_000..<10_000])
        #expect(!update(&scoreboard, [block(9_000, 10_002)], sendNext: finNext, dataEnd: dataEnd))
        #expect(scoreboard.ranges == [8_000..<10_000])
    }

    @Test("Accepts a valid block across the 2³² boundary (ISS 0xFFFF_F000)")
    func wraparound() {
        let base = SequenceNumber(0xFFFF_F000)
        let next = base.advanced(by: 20_000)
        var scoreboard = SACKScoreboard()
        let crossing = block(2_000, 6_000, from: base)
        #expect(crossing.leftEdge.rawValue > crossing.rightEdge.rawValue)
        #expect(update(&scoreboard, [crossing], sendUnacknowledged: base, sendNext: next))
        #expect(scoreboard.ranges == [2_000..<6_000])
        scoreboard.advance(by: 1_000)
        #expect(scoreboard.ranges == [1_000..<5_000])
    }

    @Test("At 32 ranges, drops a block that needs a 33rd range and still accepts extensions and joins")
    func rangeLimit() {
        var scoreboard = scoreboard((0..<32).map { (1_000 + $0 * 2_000, 2_000 + $0 * 2_000) })
        #expect(scoreboard.ranges.count == SACKScoreboard.maximumRanges)
        let before = scoreboard
        #expect(!update(&scoreboard, [block(80_000, 81_000)]))
        #expect(scoreboard == before)
        #expect(update(&scoreboard, [block(2_000, 2_500)]))
        #expect(scoreboard.ranges.count == 32)
        #expect(scoreboard.ranges[0] == 1_000..<2_500)
        #expect(update(&scoreboard, [block(4_000, 5_000)]))
        #expect(scoreboard.ranges.count == 31)
        #expect(scoreboard.ranges[1] == 3_000..<6_000)
        #expect(update(&scoreboard, [block(80_000, 81_000)]))
        #expect(scoreboard.ranges.count == 32)
        #expect(scoreboard.ranges.allSatisfy { $0.lowerBound >= 1 })
    }

    @Test("A cumulative ACK shifts ranges and removes those that end at or below the new SND.UNA")
    func advance() {
        var scoreboard = scoreboard([(1_000, 2_000), (3_000, 4_000), (6_000, 7_000)])
        scoreboard.advance(by: 500)
        #expect(scoreboard.ranges == [500..<1_500, 2_500..<3_500, 5_500..<6_500])
        scoreboard.advance(by: 1_500)
        #expect(scoreboard.ranges == [1_000..<2_000, 4_000..<5_000])
        scoreboard.advance(by: 0)
        #expect(scoreboard.ranges == [1_000..<2_000, 4_000..<5_000])
        scoreboard.advance(by: 5_500)
        #expect(scoreboard.ranges.isEmpty)
    }

    @Test("A cumulative ACK at the end of a SACKed range is not reneging", arguments: [2_000, 4_000])
    func acknowledgmentAtRangeEnd(_ delta: Int) {
        var scoreboard = scoreboard([(1_000, 2_000), (3_000, 4_000), (6_000, 7_000)])
        scoreboard.advance(by: delta)
        #expect(!scoreboard.ranges.isEmpty)
        #expect(scoreboard.ranges.last == (6_000 - delta)..<(7_000 - delta))
    }

    @Test("A cumulative ACK at the start of or inside a SACKed range clears the scoreboard (reneging)", arguments: [1_000, 1_500, 1_999, 3_000, 6_500])
    func reneging(_ delta: Int) {
        var scoreboard = scoreboard([(1_000, 2_000), (3_000, 4_000), (6_000, 7_000)])
        scoreboard.advance(by: delta)
        #expect(scoreboard.ranges.isEmpty)
    }

    @Test("IsLost(SND.UNA): true with three ranges and false with two")
    func lostByRangeCount() {
        #expect(!scoreboard([(1_000, 1_100), (2_000, 2_100)]).isFirstUnacknowledgedLost(smss: mss))
        #expect(scoreboard([(1_000, 1_100), (2_000, 2_100), (3_000, 3_100)]).isFirstUnacknowledgedLost(smss: mss))
    }

    @Test("IsLost(SND.UNA): false for exactly 2·SMSS SACKed bytes and true for one more")
    func lostByByteCount() {
        #expect(!scoreboard([(1_000, 3_000)]).isFirstUnacknowledgedLost(smss: mss))
        #expect(scoreboard([(1_000, 3_001)]).isFirstUnacknowledgedLost(smss: mss))
        #expect(!scoreboard([(1_000, 2_000), (2_500, 3_500)]).isFirstUnacknowledgedLost(smss: mss))
        #expect(scoreboard([(1_000, 2_000), (2_500, 3_501)]).isFirstUnacknowledgedLost(smss: mss))
        #expect(!SACKScoreboard().isFirstUnacknowledgedLost(smss: mss))
    }

    @Test("IsLost(SND.UNA) counts merged ranges: segments smaller than SMSS that join count as one range")
    func lostBySmallSegments() {
        var scoreboard = SACKScoreboard()
        for index in 0..<4 {
            _ = update(&scoreboard, [block(1_000 + index * 400, 1_400 + index * 400)])
        }
        #expect(scoreboard.ranges == [1_000..<2_600])
        #expect(!scoreboard.isFirstUnacknowledgedLost(smss: mss))
        _ = update(&scoreboard, [block(2_600, 3_001)])
        #expect(scoreboard.isFirstUnacknowledgedLost(smss: mss))
    }

    @Test("clear() empties the scoreboard")
    func clear() {
        var scoreboard = scoreboard([(1_000, 2_000), (3_000, 4_000)])
        scoreboard.clear()
        #expect(scoreboard.ranges.isEmpty)
        #expect(scoreboard.sackedByteCount == 0)
    }

    @Test("Random blocks keep ranges valid, bounded, and equal to a byte-level reference")
    func randomBlocksMatchReference() {
        var generator = SplitMix(seed: 0x5ACC_B0A2)
        let limit = 4_000
        let next = una.advanced(by: UInt32(limit))
        var scoreboard = SACKScoreboard()
        var reference = [Bool](repeating: false, count: limit)
        for _ in 0..<1_000 {
            let blocks = (0..<4).map { _ in
                let start = Int(generator.next() % UInt64(limit + 400)) - 200
                let length = Int(generator.next() % 120) - 20
                return block(start, start + length)
            }
            let before = reference.count { $0 }
            for block in blocks {
                let start = Int(block.leftEdge.distance(from: una))
                let end = Int(block.rightEdge.distance(from: una))
                guard start > 0, end > start, end <= limit else { continue }
                var candidate = reference
                candidate.replaceSubrange(start..<end, with: repeatElement(true, count: end - start))
                if Self.ranges(of: candidate).count <= SACKScoreboard.maximumRanges { reference = candidate }
            }
            let hasNew = update(&scoreboard, blocks, sendNext: next)
            #expect(hasNew == (reference.count { $0 } > before))
            #expect(scoreboard.ranges == Self.ranges(of: reference))
            #expect(scoreboard.ranges.count <= SACKScoreboard.maximumRanges)
        }
    }

    private static func ranges(of bytes: [Bool]) -> [Range<Int>] {
        var result: [Range<Int>] = []
        var start: Int?
        for (index, isSACKed) in bytes.enumerated() {
            if isSACKed, start == nil { start = index }
            if !isSACKed, let begin = start {
                result.append(begin..<index)
                start = nil
            }
        }
        if let begin = start { result.append(begin..<bytes.count) }
        return result
    }
}
