import SwiftailBase
import Testing

@testable import SwiftailNetstack

func negotiatedPeer(permitsSACK: Bool, window: UInt16 = 8_192) throws -> ManualPeer {
    let start = ContinuousClock.now
    let syn = TCPSegment(
        source: ConnectionHosts.client, destination: ConnectionHosts.server,
        sequenceNumber: SequenceNumber(4_999), flags: [.syn], window: 65_535,
        maximumSegmentSize: 1_240, windowScale: 3, sackPermitted: permitsSACK)
    let (connection, _) = try TCPConnection.accept(
        syn.roundTripped(), initialSequenceNumber: SequenceNumber(70_000), at: start)
    var peer = ManualPeer(connection: connection, now: start, peerNext: SequenceNumber(5_000))
    peer.peerWindow = window
    let established = peer.send(flags: [.ack])
    guard established.events == [.established], connection.peerPermitsSACK == permitsSACK else {
        throw HarnessError(description: "Connection was not established: \(established)")
    }
    return peer
}

extension ManualPeer {
    mutating func acknowledge(
        _ acknowledgment: SequenceNumber, sack: [(SequenceNumber, SequenceNumber)] = [], window: UInt16? = nil,
        payload: [UInt8] = []
    ) throws -> [TCPSegment] {
        var segment = segment(acknowledgment: acknowledgment, flags: [.ack], payload: payload, window: window)
        segment.sackBlocks = sack.map { TCPSegment.SACKBlock(leftEdge: $0.0, rightEdge: $0.1) }
        peerNext = peerNext.advanced(by: segment.sequenceLength)
        return receive(try segment.roundTripped()).segments.filter { !$0.payload.isEmpty }
    }
}

@Suite("Sender SACK recovery entry (M6-10b S2(b))")
struct ConnectionSACKRecoveryTests {
    private static let mss = 1_240

    private func writeSegments(_ count: Int, into peer: inout ManualPeer) -> [TCPSegment] {
        peer.connection.write(patternBytes(count: count * Self.mss)[...], at: peer.now).outputs.segments
    }

    private func offset(_ base: SequenceNumber, _ segments: Int) -> SequenceNumber {
        base.advanced(by: UInt32(segments * Self.mss))
    }

    @Test("Three window-changing ACKs with new SACK blocks trigger fast retransmit. Without SACK they stay SACK-excluded and the loss waits for RTO", arguments: [true, false])
    func windowChangingAcknowledgments(permitsSACK: Bool) throws {
        var peer = try negotiatedPeer(permitsSACK: permitsSACK)
        #expect(writeSegments(8, into: &peer).count == 8)
        let una = peer.connection.sendUnacknowledged
        var retransmissions: [TCPSegment] = []
        for index in 1...3 {
            retransmissions += try peer.acknowledge(
                una, sack: [(offset(una, 1), offset(una, index + 1))], window: UInt16(8_192 - index))
            if index < 3 { #expect(retransmissions.isEmpty) }
        }
        let statistics = peer.connection.statistics
        #expect(statistics.acknowledgmentsWithSACK == 3)
        if permitsSACK {
            #expect(retransmissions.first?.sequenceNumber == una)
            #expect(statistics.fastRetransmits == 1)
            #expect(statistics.duplicateAcknowledgments == 3)
            #expect(statistics.sackExcludedDuplicateAcknowledgments == 0)
            #expect(peer.connection.congestionControl.isInFastRecovery)
        } else {
            #expect(retransmissions.isEmpty)
            #expect(statistics.fastRetransmits == 0)
            #expect(statistics.duplicateAcknowledgments == 0)
            #expect(statistics.sackExcludedDuplicateAcknowledgments == 3)
            #expect(peer.connection.sackScoreboard.ranges.isEmpty)
        }
        #expect(statistics.retransmissionTimeouts == 0)
    }

    @Test("Data-bearing ACKs with new SACK blocks count as duplicate ACKs and trigger fast retransmit", arguments: [true, false])
    func dataBearingAcknowledgments(permitsSACK: Bool) throws {
        var peer = try negotiatedPeer(permitsSACK: permitsSACK)
        _ = writeSegments(8, into: &peer)
        let una = peer.connection.sendUnacknowledged
        var retransmissions: [TCPSegment] = []
        for index in 1...3 {
            retransmissions += try peer.acknowledge(
                una, sack: [(offset(una, 1), offset(una, index + 1))], payload: [UInt8(index)])
        }
        #expect(peer.connection.read(upTo: 3, at: peer.now).bytes == [1, 2, 3])
        #expect(retransmissions.first?.sequenceNumber == (permitsSACK ? una : nil))
        #expect(peer.connection.statistics.fastRetransmits == (permitsSACK ? 1 : 0))
        #expect(peer.connection.statistics.duplicateAcknowledgments == (permitsSACK ? 3 : 0))
    }

    struct SingleAcknowledgment: Sendable, CustomTestStringConvertible {
        let blocks: [(Int, Int)]
        let entersRecovery: Bool
        var testDescription: String { "blocks=\(blocks), entersRecovery=\(entersRecovery)" }
    }

    static let singleAcknowledgments: [SingleAcknowledgment] = [
        SingleAcknowledgment(blocks: [(1_240, 4_960)], entersRecovery: true),
        SingleAcknowledgment(blocks: [(1_240, 3_720)], entersRecovery: false),
        SingleAcknowledgment(blocks: [(1_240, 3_721)], entersRecovery: true),
        SingleAcknowledgment(blocks: [(1_240, 1_340), (2_480, 2_580), (3_720, 3_820)], entersRecovery: true),
        SingleAcknowledgment(blocks: [(1_240, 1_340), (2_480, 2_580)], entersRecovery: false),
    ]

    @Test("A single ACK enters recovery at once when IsLost(SND.UNA) holds: more than 2·SMSS SACKed bytes or three ranges", arguments: singleAcknowledgments)
    func isLostEntersOnFirstAcknowledgment(_ scenario: SingleAcknowledgment) throws {
        var peer = try negotiatedPeer(permitsSACK: true)
        _ = writeSegments(8, into: &peer)
        let una = peer.connection.sendUnacknowledged
        let sent = try peer.acknowledge(
            una, sack: scenario.blocks.map { (una.advanced(by: UInt32($0.0)), una.advanced(by: UInt32($0.1))) })
        let control = peer.connection.congestionControl
        #expect(control.isInFastRecovery == scenario.entersRecovery)
        #expect(peer.connection.statistics.duplicateAcknowledgments == 1)
        if scenario.entersRecovery {
            #expect(sent.first?.sequenceNumber == una)
            #expect(control.slowStartThreshold == Int(Double(8 * Self.mss) * 0.7))
            #expect(control.congestionWindow == control.slowStartThreshold)
            #expect(peer.connection.statistics.fastRetransmits == 1)
        } else {
            #expect(sent.isEmpty)
            #expect(control.congestionWindow == NewRenoCongestionControl.initialWindow(maximumSegmentSize: Self.mss))
        }
    }

    @Test("A cumulative ACK that also carries new SACK information resets DupAcks and then counts one duplicate ACK")
    func cumulativeAcknowledgmentWithNewSACK() throws {
        var peer = try negotiatedPeer(permitsSACK: true)
        _ = writeSegments(8, into: &peer)
        let una = peer.connection.sendUnacknowledged
        _ = try peer.acknowledge(una, sack: [(offset(una, 2), offset(una, 3))])
        _ = try peer.acknowledge(una)
        #expect(peer.connection.congestionControl.duplicateACKCount == 2)
        _ = try peer.acknowledge(offset(una, 1), sack: [(offset(una, 2), offset(una, 4))])
        #expect(peer.connection.congestionControl.duplicateACKCount == 1)
        #expect(peer.connection.sackScoreboard.ranges == [Self.mss..<3 * Self.mss])
        #expect(peer.connection.statistics.duplicateAcknowledgments == 3)
        _ = try peer.acknowledge(offset(una, 1), sack: [(offset(una, 2), offset(una, 4))])
        #expect(peer.connection.congestionControl.duplicateACKCount == 2)
        #expect(!peer.connection.congestionControl.isInFastRecovery)
    }

    @Test("A cumulative ACK at the start of or inside a SACKed range clears the scoreboard (reneging), and the transfer still completes")
    func reneging() throws {
        var peer = try negotiatedPeer(permitsSACK: true)
        _ = writeSegments(8, into: &peer)
        let una = peer.connection.sendUnacknowledged
        _ = try peer.acknowledge(una, sack: [(offset(una, 1), offset(una, 2)), (offset(una, 3), offset(una, 4))])
        #expect(peer.connection.sackScoreboard.ranges == [Self.mss..<2 * Self.mss, 3 * Self.mss..<4 * Self.mss])
        _ = try peer.acknowledge(offset(una, 2))
        #expect(peer.connection.sackScoreboard.ranges == [Self.mss..<2 * Self.mss])
        _ = try peer.acknowledge(offset(una, 3).advanced(by: 100))
        #expect(peer.connection.sackScoreboard.ranges.isEmpty)
        _ = try peer.acknowledge(offset(una, 8))
        #expect(peer.connection.unacknowledgedSendByteCount == 0)
    }

    @Test("RTO clears the scoreboard")
    func retransmissionTimeoutClears() throws {
        var peer = try negotiatedPeer(permitsSACK: true)
        _ = writeSegments(8, into: &peer)
        let una = peer.connection.sendUnacknowledged
        _ = try peer.acknowledge(una, sack: [(offset(una, 1), offset(una, 2))])
        #expect(!peer.connection.sackScoreboard.ranges.isEmpty)
        let retransmitted = peer.advance(by: peer.connection.retransmissionTimeout).segments
        #expect(retransmitted.first?.sequenceNumber == una)
        #expect(peer.connection.statistics.retransmissionTimeouts == 1)
        #expect(peer.connection.sackScoreboard.ranges.isEmpty)
    }

    @Test("Termination by RST clears the scoreboard")
    func terminationClears() throws {
        var peer = try negotiatedPeer(permitsSACK: true)
        _ = writeSegments(8, into: &peer)
        let una = peer.connection.sendUnacknowledged
        _ = try peer.acknowledge(una, sack: [(offset(una, 1), offset(una, 2))])
        _ = peer.receive(peer.segment(flags: [.rst]))
        #expect(peer.connection.state == .closed)
        #expect(peer.connection.sackScoreboard.ranges.isEmpty)
    }

    @Test("SACK blocks from a peer that did not negotiate SACK leave the scoreboard empty and keep RFC 5681 counting")
    func ignoredWithoutNegotiation() throws {
        var peer = try negotiatedPeer(permitsSACK: false)
        _ = writeSegments(8, into: &peer)
        let una = peer.connection.sendUnacknowledged
        let sent = try peer.acknowledge(una, sack: [(offset(una, 1), offset(una, 5))])
        #expect(sent.isEmpty)
        #expect(peer.connection.sackScoreboard.ranges.isEmpty)
        #expect(!peer.connection.congestionControl.isInFastRecovery)
        #expect(peer.connection.statistics.duplicateAcknowledgments == 1)
    }
}

@Suite("Limited Transmit (RFC 3042)")
struct ConnectionLimitedTransmitTests {
    private static let mss = 1_240

    private func smallWindowPeer(permitsSACK: Bool) throws -> ManualPeer {
        var peer = try negotiatedPeer(permitsSACK: permitsSACK)
        _ = peer.connection.write(patternBytes(count: Self.mss)[...], at: peer.now)
        _ = peer.advance(by: peer.connection.retransmissionTimeout)
        _ = try peer.acknowledge(peer.connection.sendNext)
        _ = peer.connection.write(patternBytes(count: Self.mss)[...], at: peer.now)
        _ = try peer.acknowledge(peer.connection.sendNext)
        #expect(peer.connection.unacknowledgedSendByteCount == 0)
        #expect((2 * Self.mss ..< 3 * Self.mss).contains(peer.connection.congestionWindow))
        #expect(peer.connection.statistics.retransmissionTimeouts == 1)
        return peer
    }

    @Test("With cwnd near 2·SMSS and the first segment lost, the first two duplicate ACKs each send one new segment without changing cwnd, and the third triggers fast retransmit with no RTO", arguments: [true, false])
    func recoversWithoutTimeout(permitsSACK: Bool) throws {
        var peer = try smallWindowPeer(permitsSACK: permitsSACK)
        let cwnd = peer.connection.congestionWindow
        let una = peer.connection.sendNext
        let original = peer.connection.write(patternBytes(count: 10 * Self.mss)[...], at: peer.now).outputs.segments
        #expect(original.map(\.sequenceNumber) == [una, una.advanced(by: 1_240)])

        for index in 1...2 {
            let sack = permitsSACK ? [(una.advanced(by: 1_240), una.advanced(by: UInt32((index + 1) * Self.mss)))] : []
            let sent = try peer.acknowledge(una, sack: sack)
            #expect(sent.map(\.sequenceNumber) == [una.advanced(by: UInt32((index + 1) * Self.mss))])
            #expect(sent.first?.payload.count == Self.mss)
            #expect(peer.connection.congestionWindow == cwnd)
            let flight = Int(peer.connection.sendNext.distance(from: una))
            #expect(flight == (index + 2) * Self.mss)
            #expect(flight <= cwnd + 2 * Self.mss)
        }

        let sack = permitsSACK ? [(una.advanced(by: 1_240), una.advanced(by: UInt32(4 * Self.mss)))] : []
        let sent = try peer.acknowledge(una, sack: sack)
        #expect(sent.first?.sequenceNumber == una)
        let control = peer.connection.congestionControl
        #expect(control.isInFastRecovery)
        #expect(control.slowStartThreshold == 2 * Self.mss)
        #expect(control.congestionWindow == (permitsSACK ? 2 * Self.mss : 5 * Self.mss))
        let statistics = peer.connection.statistics
        #expect(statistics.fastRetransmits == 1)
        #expect(statistics.retransmissionTimeouts == 1)
        #expect(statistics.duplicateAcknowledgments == 3)

        while peer.connection.unacknowledgedSendByteCount > 0 {
            _ = try peer.acknowledge(peer.connection.sendNext)
        }
        #expect(peer.connection.statistics.retransmissionTimeouts == 1)
    }

    @Test("On a SACK connection, a duplicate ACK without new SACK information sends no new data")
    func requiresNewSACKInformation() throws {
        var peer = try smallWindowPeer(permitsSACK: true)
        let una = peer.connection.sendNext
        _ = peer.connection.write(patternBytes(count: 10 * Self.mss)[...], at: peer.now)
        let block = (una.advanced(by: 1_240), una.advanced(by: 2_480))
        #expect(try peer.acknowledge(una, sack: [block]).count == 1)
        #expect(try peer.acknowledge(una, sack: [block]).isEmpty)
        #expect(peer.connection.congestionControl.duplicateACKCount == 2)
    }

    @Test("Sends no new data on duplicate ACKs while go-back-N retransmission after RTO is pending")
    func notDuringRetransmission() throws {
        var peer = try negotiatedPeer(permitsSACK: false)
        _ = peer.connection.write(patternBytes(count: 20 * Self.mss)[...], at: peer.now)
        let una = peer.connection.sendUnacknowledged
        let retransmitted = peer.advance(by: peer.connection.retransmissionTimeout).segments
        #expect(retransmitted.map(\.sequenceNumber) == [una])
        #expect(peer.connection.transmitNext.precedes(peer.connection.sendNext))
        for _ in 1...2 {
            #expect(try peer.acknowledge(una).isEmpty)
        }
    }

    @Test("Sends nothing extra when no unsent data is waiting")
    func requiresUnsentData() throws {
        var peer = try negotiatedPeer(permitsSACK: true)
        _ = peer.connection.write(patternBytes(count: 4 * Self.mss)[...], at: peer.now)
        let una = peer.connection.sendUnacknowledged
        #expect(try peer.acknowledge(una, sack: [(una.advanced(by: 1_240), una.advanced(by: 2_480))]).isEmpty)
    }
}
