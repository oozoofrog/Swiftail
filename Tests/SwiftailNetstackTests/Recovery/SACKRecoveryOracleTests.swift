import SwiftailBase
import Testing

@testable import SwiftailNetstack

@Suite("RFC 6675 SACK oracle, CUBIC, ABC, and burst-loss recovery")
struct SACKRecoveryOracleTests {
    private static func referencePipe(
        ranges: [Range<Int>], sendLimit: Int, retransmittedEnd: Int, smss: Int
    ) -> Int {
        var total = 0
        for byte in 0..<sendLimit {
            if ranges.contains(where: { $0.lowerBound <= byte && byte < $0.upperBound }) { continue }
            var higherRanges = 0
            var higherBytes = 0
            for range in ranges where range.lowerBound > byte {
                higherRanges += 1
                higherBytes += range.count
            }
            let lost = higherRanges >= 3 || higherBytes > 2 * smss
            if !lost { total += 1 }
            if byte < retransmittedEnd { total += 1 }
        }
        return total
    }

    @Test("Matches byte-level RFC 6675 SetPipe and IsLost across 10,000 randomized scoreboards")
    func pipeAndIsLostOracle() {
        var rng = SplitMix(seed: 0x6675_0150)
        for _ in 0..<10_000 {
            let smss = Int.random(in: 1...16, using: &rng)
            let sendLimit = Int.random(in: 0...128, using: &rng)
            let highRxt = Int.random(in: 0...(sendLimit + 4), using: &rng)
            var scoreboard = SACKScoreboard()
            let base = SequenceNumber(10_000)
            let end = base.advanced(by: UInt32(sendLimit))
            let blockCount = Int.random(in: 0...12, using: &rng)
            var blocks: [TCPSegment.SACKBlock] = []
            for _ in 0..<blockCount {
                let left = Int.random(in: 1...max(1, sendLimit), using: &rng)
                let right = Int.random(in: left...max(left, sendLimit), using: &rng)
                if right > left {
                    blocks.append(TCPSegment.SACKBlock(leftEdge: base.advanced(by: UInt32(left)), rightEdge: base.advanced(by: UInt32(right))))
                }
            }
            for batch in stride(from: 0, to: blocks.count, by: 4) {
                scoreboard.update(
                    with: Array(blocks[batch..<min(batch + 4, blocks.count)]),
                    sendUnacknowledged: base, sendNext: end, dataEnd: end)
            }
            let actual = scoreboard.pipe(sendLimit: sendLimit, retransmittedEnd: highRxt, smss: smss)
            let expected = Self.referencePipe(ranges: scoreboard.ranges, sendLimit: sendLimit, retransmittedEnd: highRxt, smss: smss)
            #expect(actual == expected)
        }
    }

    @Test("NextSeg rules 1, 3, 4 and SR9 post-RTO skipping select exact unsacked holes")
    func nextSegAndSkipping() {
        var scoreboard = SACKScoreboard()
        let base = SequenceNumber(1_000)
        let sendLimit = 10_000
        let end = base.advanced(by: UInt32(sendLimit))
        scoreboard.update(
            with: [
                .init(leftEdge: base.advanced(by: 1_000), rightEdge: base.advanced(by: 2_000)),
                .init(leftEdge: base.advanced(by: 3_000), rightEdge: base.advanced(by: 4_000)),
                .init(leftEdge: base.advanced(by: 5_000), rightEdge: base.advanced(by: 6_000)),
            ],
            sendUnacknowledged: base, sendNext: end, dataEnd: end)
        // Rule 1: offset 0 is lost (3 higher ranges).
        #expect(scoreboard.nextRetransmitSegment(sendLimit: sendLimit, retransmittedEnd: 0, smss: 1_000, payloadLimit: 1_200, allowNonLost: false) == 0..<1_000)
        // Advance past offset 0: offset 2000 has only 2 higher ranges, 2000 bytes (not > 2*1000).
        #expect(scoreboard.nextRetransmitSegment(sendLimit: sendLimit, retransmittedEnd: 1_000, smss: 1_000, payloadLimit: 1_200, allowNonLost: false) == nil)
        // Rule 3 allows non-lost unsacked hole below highestSACKedOffset (6000).
        #expect(scoreboard.nextRetransmitSegment(sendLimit: sendLimit, retransmittedEnd: 1_000, smss: 1_000, payloadLimit: 1_200, allowNonLost: true) == 2_000..<3_000)
        // SR9 skipping advances over SACKed ranges.
        #expect(scoreboard.firstUnsackedOffset(atOrAfter: 1_200, limit: sendLimit) == 2_000)
        #expect(scoreboard.firstUnsackedOffset(atOrAfter: 5_000, limit: sendLimit) == 6_000)
    }

    @Test("CUBIC mode applies RFC 3465 ABC in slow start (2·SMSS cap) and grows faster than NewReno after loss on high RTT")
    func cubicAndABCGrowth() {
        let iss = SequenceNumber(1_000)
        let mss = 1_240
        var cubic = NewRenoCongestionControl(maximumSegmentSize: mss, initialSequenceNumber: iss, usesCUBIC: true)
        var reno = NewRenoCongestionControl(maximumSegmentSize: mss, initialSequenceNumber: iss, usesCUBIC: false)
        let una = iss.advanced(by: 1)
        let start = ContinuousClock.now
        _ = cubic.acknowledgeNewData(bytes: 3 * mss, ackNumber: una.advanced(by: UInt32(3 * mss)), sendNext: una.advanced(by: 100_000), at: start, minRTT: .milliseconds(60))
        _ = reno.acknowledgeNewData(bytes: 3 * mss, ackNumber: una.advanced(by: UInt32(3 * mss)), sendNext: una.advanced(by: 100_000))
        #expect(cubic.congestionWindow == NewRenoCongestionControl.initialWindow(maximumSegmentSize: mss) + 2 * mss)
        #expect(reno.congestionWindow == NewRenoCongestionControl.initialWindow(maximumSegmentSize: mss) + mss)

        // Trigger loss at 100 segments flight, exit recovery, then run 10 RTTs of 60ms.
        let flight = UInt32(100 * mss)
        var ack = una.advanced(by: UInt32(3 * mss))
        let highNext = ack.advanced(by: flight)
        for _ in 0..<3 {
            _ = cubic.receiveDuplicateACK(ackNumber: ack, sendNext: highNext)
            _ = reno.receiveDuplicateACK(ackNumber: ack, sendNext: highNext)
        }
        #expect(cubic.slowStartThreshold == Int(Double(flight) * 0.7))
        #expect(reno.slowStartThreshold == Int(flight / 2))
        ack = highNext
        let extNext = highNext.advanced(by: 200_000)
        _ = cubic.acknowledgeNewData(bytes: Int(flight), ackNumber: ack, sendNext: extNext, at: start, minRTT: .milliseconds(60))
        _ = reno.acknowledgeNewData(bytes: Int(flight), ackNumber: ack, sendNext: extNext)
        var now = start
        for _ in 0..<10 {
            now = now.advanced(by: .milliseconds(60))
            ack = ack.advanced(by: UInt32(20 * mss))
            _ = cubic.acknowledgeNewData(bytes: 20 * mss, ackNumber: ack, sendNext: ack.advanced(by: 200_000), at: now, minRTT: .milliseconds(60))
            _ = reno.acknowledgeNewData(bytes: 20 * mss, ackNumber: ack, sendNext: ack.advanced(by: 200_000))
        }
        #expect(cubic.congestionWindow > reno.congestionWindow)
    }

    @Test("Burst loss of 10 and 30 consecutive segments recovers without RTO under SACK", arguments: [10, 30])
    func burstLossZeroRTO(_ burst: Int) throws {
        let delay = Duration.milliseconds(15)
        let rule = LinkSimulator.DropRule(occurrences: Set(100..<(100 + burst))) { !$0.payload.isEmpty }
        var link = try LinkSimulator(
            seed: 0xB057 + UInt64(burst),
            clientPolicy: .init(delay: delay, rules: [rule]),
            serverPolicy: .init(delay: delay))
        link.recordsTransmissions = false
        try link.open()
        let size = 1_048_576
        let payload = scenarioBytes(size, salt: 19)
        var accepted = 0
        var received: [UInt8] = []
        received.reserveCapacity(size)
        try link.run(for: .seconds(60), application: { link in
            if accepted < payload.count, try link.connection(.client).writableByteCount > 0 {
                accepted += try link.write(payload[accepted...], from: .client)
            }
            while case let chunk = try link.read(from: .server), !chunk.isEmpty {
                received += chunk
            }
        }, until: { link in
            received.count == payload.count && link.connections[0]?.unacknowledgedSendByteCount == 0
        })
        let stats = try link.connection(.client).statistics
        #expect(received == payload)
        #expect(stats.retransmissionTimeouts == 0)
        #expect(link.droppedCounts == [burst, 0])
    }

    @Test("Non-zero RTT: RFC 8985 TLP recovers a 3-segment tail drop in ~2*RTT with zero RTOs")
    func tlpAndRACKOnNonZeroRTT() throws {
        let delay = Duration.milliseconds(10) // 20ms RTT
        let rule = LinkSimulator.DropRule(occurrences: [1]) { !$0.payload.isEmpty }
        var link = try LinkSimulator(
            seed: 0x7190,
            clientPolicy: .init(delay: delay, rules: [rule]),
            serverPolicy: .init(delay: delay))
        try link.open()
        let start = link.elapsed
        let payload = scenarioBytes(3 * 1_240, salt: 23)
        #expect(try link.write(payload[...], from: .client) == payload.count)
        var received: [UInt8] = []
        try link.run(for: .seconds(2), application: { link in
            while case let chunk = try link.read(from: .server), !chunk.isEmpty {
                received += chunk
            }
        }, until: { link in
            received.count == payload.count && link.connections[0]?.unacknowledgedSendByteCount == 0
        })
        let stats = try link.connection(.client).statistics
        #expect(received == payload)
        #expect(stats.retransmissionTimeouts == 0)
        #expect(stats.fastRetransmits == 1)
        #expect(link.elapsed - start < .milliseconds(120))
    }
}
