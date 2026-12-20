import SwiftailBase
import Testing

@testable import SwiftailNetstack

@Suite("Connection close statistics")
struct ConnectionStatisticsTests {
    private func dropFirstDataSegment(_ pair: inout ConnectionPair) {
        var dropped = false
        pair.drop = { side, segment in
            guard side == .client, !segment.payload.isEmpty, !dropped else { return false }
            dropped = true
            return true
        }
    }

    @Test("Lossless transfer: counts only sent bytes, with zero retransmissions and loss signals")
    func lossless() throws {
        var pair = try ConnectionPair.established()
        let data = patternBytes(count: 100 * 1_024)
        let (_, received) = try pair.exchange(clientSends: data, serverSends: [])
        #expect(received == data)
        let statistics = pair.client.statistics
        #expect(statistics.sentBytes == data.count)
        #expect(statistics.retransmittedBytes == 0)
        #expect(statistics.retransmissionTimeouts == 0)
        #expect(statistics.fastRetransmits == 0)
        #expect(statistics.partialAcknowledgmentRetransmits == 0)
        #expect(statistics.duplicateAcknowledgments == 0)
        #expect(statistics.acknowledgmentsWithSACK == 0)
        #expect(statistics.slowStartThresholdReductions == 0)
        #expect(statistics.sackPermitted)
        #expect(statistics.maximumCongestionWindow > NewRenoCongestionControl.initialWindow(maximumSegmentSize: 1_240))
        #expect(pair.server.statistics.sentBytes == 0)
        #expect(pair.server.statistics.maximumCongestionWindow
            == NewRenoCongestionControl.initialWindow(maximumSegmentSize: 1_240))
    }

    @Test("Three segments in flight with the first lost: RFC 8985 TLP prompts a third SACK ACK and recovers via fast retransmit with zero RTOs")
    func retransmissionTimeout() throws {
        var pair = try ConnectionPair.established()
        dropFirstDataSegment(&pair)
        let data = patternBytes(count: 3 * 1_240)
        _ = pair.write(data, from: .client)
        try pair.run(for: .seconds(1))
        #expect(pair.read(.server) == data)
        let statistics = pair.client.statistics
        #expect(statistics.sentBytes == data.count)
        #expect(statistics.retransmittedBytes == 2_480)
        #expect(statistics.retransmissionTimeouts == 0)
        #expect(statistics.retransmissionTimeoutsAtTail == 0)
        #expect(statistics.fastRetransmits == 1)
        #expect(statistics.duplicateAcknowledgments == 3)
        #expect(statistics.acknowledgmentsWithSACK == 3)
        #expect(statistics.sackExcludedDuplicateAcknowledgments == 0)
        #expect(statistics.slowStartThresholdReductions == 1)
    }

    @Test("One fast retransmit after an active open: all seven ACKs carrying SACK count as duplicate ACKs, and no RTO")
    func fastRetransmit() throws {
        var pair = try ConnectionPair.established()
        pair.batched = false
        dropFirstDataSegment(&pair)
        let data = patternBytes(count: 8 * 1_240)
        _ = pair.write(data, from: .client)
        try pair.deliver()
        #expect(pair.read(.server) == data)
        let statistics = pair.client.statistics
        #expect(statistics.sentBytes == data.count)
        #expect(statistics.retransmittedBytes == 1_240)
        #expect(statistics.retransmissionTimeouts == 0)
        #expect(statistics.fastRetransmits == 1)
        #expect(statistics.partialAcknowledgmentRetransmits == 0)
        #expect(statistics.duplicateAcknowledgments == 7)
        #expect(statistics.acknowledgmentsWithSACK == 7)
        #expect(statistics.sackExcludedDuplicateAcknowledgments == 0)
        #expect(statistics.slowStartThresholdReductions == 1)
    }

    @Test("Counts ACKs carrying a SACK option, even when SACK was not negotiated")
    func receivedSACKOptions() throws {
        var peer = try ManualPeer.established()
        #expect(!peer.connection.statistics.sackPermitted)
        _ = peer.connection.write(patternBytes(count: 4 * 1_240)[...], at: peer.now)
        let unacknowledged = peer.connection.sendUnacknowledged
        let block = TCPSegment.SACKBlock(
            leftEdge: unacknowledged.advanced(by: 1_240), rightEdge: unacknowledged.advanced(by: 2_480))
        var withSACK = peer.segment(acknowledgment: unacknowledged, flags: [.ack])
        withSACK.sackBlocks = [block]
        _ = peer.receive(try withSACK.roundTripped())
        _ = peer.receive(try withSACK.roundTripped())
        _ = peer.receive(try peer.segment(acknowledgment: unacknowledged, flags: [.ack]).roundTripped())
        #expect(peer.connection.statistics.acknowledgmentsWithSACK == 2)
        #expect(peer.connection.statistics.duplicateAcknowledgments == 3)
        #expect(peer.connection.statistics.fastRetransmits == 1)
    }

    @Test("ACKs carrying SACK at SND.UNA that change the window or carry data count as SACK-excluded, not as duplicate ACKs")
    func sackExcludedDuplicateAcknowledgments() throws {
        var peer = try ManualPeer.established()
        _ = peer.connection.write(patternBytes(count: 4 * 1_240)[...], at: peer.now)
        let unacknowledged = peer.connection.sendUnacknowledged
        let block = TCPSegment.SACKBlock(
            leftEdge: unacknowledged.advanced(by: 1_240), rightEdge: unacknowledged.advanced(by: 2_480))
        var windowChange = peer.segment(acknowledgment: unacknowledged, flags: [.ack], window: 60_000)
        windowChange.sackBlocks = [block]
        _ = peer.receive(try windowChange.roundTripped())
        var withData = peer.segment(acknowledgment: unacknowledged, flags: [.ack], payload: [1], window: 60_000)
        withData.sackBlocks = [block]
        peer.peerNext = peer.peerNext.advanced(by: 1)
        _ = peer.receive(try withData.roundTripped())
        var duplicate = peer.segment(acknowledgment: unacknowledged, flags: [.ack], window: 60_000)
        duplicate.sackBlocks = [block]
        _ = peer.receive(try duplicate.roundTripped())
        var cumulative = peer.segment(acknowledgment: unacknowledged.advanced(by: 1_240), flags: [.ack], window: 50_000)
        cumulative.sackBlocks = [block]
        _ = peer.receive(try cumulative.roundTripped())
        let statistics = peer.connection.statistics
        #expect(statistics.acknowledgmentsWithSACK == 4)
        #expect(statistics.sackExcludedDuplicateAcknowledgments == 2)
        #expect(statistics.duplicateAcknowledgments == 1)
    }

    struct TimeoutCause: Sendable, CustomTestStringConvertible {
        let segments: Int
        let acknowledgments: Int
        let changesWindow: Bool
        let causes: [Int]
        var testDescription: String {
            "segments=\(segments), ACKs at SND.UNA=\(acknowledgments), changesWindow=\(changesWindow)"
        }
    }

    static let timeoutCauses: [TimeoutCause] = [
        TimeoutCause(segments: 8, acknowledgments: 3, changesWindow: false, causes: [1, 0, 0, 0]),
        TimeoutCause(segments: 3, acknowledgments: 2, changesWindow: false, causes: [0, 0, 1, 0]),
        TimeoutCause(segments: 8, acknowledgments: 2, changesWindow: false, causes: [0, 0, 0, 1]),
        TimeoutCause(segments: 8, acknowledgments: 2, changesWindow: true, causes: [0, 0, 0, 1]),
        TimeoutCause(segments: 8, acknowledgments: 0, changesWindow: false, causes: [0, 0, 0, 0]),
    ]

    @Test("Classifies an RTO as in recovery, at the tail, after duplicate ACK signals, or without feedback", arguments: timeoutCauses)
    func retransmissionTimeoutCause(_ cause: TimeoutCause) throws {
        var peer = try ManualPeer.established()
        _ = peer.connection.write(patternBytes(count: cause.segments * 1_240)[...], at: peer.now)
        let unacknowledged = peer.connection.sendUnacknowledged
        for index in 0..<cause.acknowledgments {
            var acknowledgment = peer.segment(
                acknowledgment: unacknowledged, flags: [.ack],
                window: cause.changesWindow ? UInt16(60_000 - index) : nil)
            acknowledgment.sackBlocks = [
                TCPSegment.SACKBlock(
                    leftEdge: unacknowledged.advanced(by: 1_240),
                    rightEdge: unacknowledged.advanced(by: UInt32(1_240 * (index + 2))))
            ]
            _ = peer.receive(try acknowledgment.roundTripped())
        }
        _ = peer.advance(by: peer.connection.retransmissionTimeout)
        let statistics = peer.connection.statistics
        #expect(statistics.retransmissionTimeouts == 1)
        #expect(Self.causes(statistics) == cause.causes)
        #expect(statistics.duplicateAcknowledgments == (cause.changesWindow ? 0 : cause.acknowledgments))
        #expect(statistics.sackExcludedDuplicateAcknowledgments == (cause.changesWindow ? cause.acknowledgments : 0))
    }

    @Test("An RTO with no ACK progress since the previous RTO counts as repeated")
    func repeatedRetransmissionTimeout() throws {
        var peer = try ManualPeer.established()
        _ = peer.connection.write(patternBytes(count: 8 * 1_240)[...], at: peer.now)
        _ = peer.advance(by: peer.connection.retransmissionTimeout)
        _ = peer.advance(by: peer.connection.retransmissionTimeout)
        let statistics = peer.connection.statistics
        #expect(statistics.retransmissionTimeouts == 2)
        #expect(Self.causes(statistics) == [0, 1, 0, 0])
    }

    private static func causes(_ statistics: TCPConnection.Statistics) -> [Int] {
        [
            statistics.retransmissionTimeoutsDuringRecovery, statistics.retransmissionTimeoutsRepeated,
            statistics.retransmissionTimeoutsAtTail, statistics.retransmissionTimeoutsWithDuplicateAcks,
        ]
    }

    @Test("The stack's .closed carries statistics at the time the connection ends")
    func stackReportsStatistics() throws {
        var pair = StackPair()
        let listener = try pair.server.listen(on: 443)
        let ids = try pair.open(listener: listener)
        #expect(pair.write(patternBytes(count: 5_000), to: ids.client, from: .client) == 5_000)
        try pair.deliver()
        let events = pair.client.abort(ids.client, at: pair.now).events
        guard case .closed(ids.client, .aborted, let statistics) = events.last else {
            Issue.record("No close event: \(events)")
            return
        }
        #expect(statistics.sentBytes == 5_000)
        #expect(statistics.retransmittedBytes == 0)
        #expect(statistics.sackPermitted)
    }
}
