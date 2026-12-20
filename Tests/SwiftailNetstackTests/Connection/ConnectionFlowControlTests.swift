import SwiftailBase
import Testing

@testable import SwiftailNetstack

@Suite("Flow control")
struct ConnectionFlowControlTests {
    @Test("If the receiver does not read, the sender stalls at 256KiB and resumes when the receiver reads")
    func receiverBackpressure() throws {
        var pair = try ConnectionPair.established()
        let data = patternBytes(count: ReceiveBuffer.defaultCapacity + 344 * 1024)
        var offset = pair.write(data, from: .client)
        try pair.run(for: .seconds(2))
        let windowStep = 1 << TCPConnection.ownWindowShift
        #expect(((ReceiveBuffer.defaultCapacity - 2 * windowStep)...ReceiveBuffer.defaultCapacity).contains(pair.server.readableByteCount))
        #expect(pair.client.sendWindow == 0)
        #expect(pair.client.state == .established)
        var received: [UInt8] = []
        while received.count < data.count {
            received += pair.read(.server)
            if offset < data.count { offset += pair.write(Array(data[offset...]), from: .client) }
            try pair.run(for: .milliseconds(50))
        }
        #expect(received == data)
    }

    @Test("Zero-window probe: 1 byte at <SEQ=SND.UNA−1> after RTO, with intervals doubling. Continues if the peer replies and sends when the window opens")
    func zeroWindowProbes() throws {
        var peer = try ManualPeer.established(ackWindow: 0)
        let start = peer.now
        let (accepted, outputs) = peer.connection.write(patternBytes(count: 1_000)[...], at: peer.now)
        #expect(accepted == 1_000)
        #expect(outputs.segments.isEmpty)
        #expect(peer.connection.nextDeadline == start + .milliseconds(200))
        var probeTimes: [Duration] = []
        for _ in 0..<4 {
            let deadline = try #require(peer.connection.nextDeadline)
            peer.now = deadline
            let probe = try #require(peer.connection.advance(to: deadline).segments.first)
            #expect(probe.sequenceNumber == peer.connection.sendUnacknowledged.advanced(by: .max))
            #expect(probe.payload == [0])
            probeTimes.append(deadline - start)
            #expect(peer.receive(peer.segment(flags: [.ack], window: 0)).segments.isEmpty)
        }
        #expect(probeTimes == [200, 600, 1_400, 3_000].map { Duration.milliseconds($0) })
        let opened = peer.receive(peer.segment(flags: [.ack], window: 5_000))
        #expect(opened.segments.map(\.payload.count) == [1_000])
        #expect(peer.connection.state == .established)
    }

    @Test("After 15 probes without any ACK, yields .timedOut. The interval is capped at 60 seconds")
    func zeroWindowProbeLimit() throws {
        var peer = try ManualPeer.established(ackWindow: 0)
        let start = peer.now
        _ = peer.connection.write(patternBytes(count: 10)[...], at: peer.now)
        var probeTimes: [Duration] = []
        var closedAt: Duration?
        while let deadline = peer.connection.nextDeadline {
            let outputs = peer.connection.advance(to: deadline)
            if !outputs.segments.isEmpty { probeTimes.append(deadline - start) }
            if outputs.events == [.closed(.timedOut)] { closedAt = deadline - start }
        }
        #expect(probeTimes.count == 15)
        #expect(Array(probeTimes.prefix(8)) == [200, 600, 1_400, 3_000, 6_200, 12_600, 25_400, 51_000].map { Duration.milliseconds($0) })
        #expect(probeTimes.last == .milliseconds(462_200))
        #expect(closedAt == .milliseconds(522_200))
    }

    @Test("Sender SWS avoidance: waits with a small window, then sends what the window allows after 200ms. Sends immediately if D =< U")
    func senderSillyWindowAvoidance() throws {
        var peer = try ManualPeer.established()
        _ = peer.receive(peer.segment(flags: [.ack], window: 1_000))
        #expect(peer.connection.sendWindow == 1_000)
        let start = peer.now
        let (_, outputs) = peer.connection.write(patternBytes(count: 5_000)[...], at: peer.now)
        #expect(outputs.segments.isEmpty)
        #expect(peer.advance(by: .milliseconds(199)).segments.isEmpty)
        let forced = peer.advance(by: .milliseconds(1)).segments
        #expect(forced.map(\.payload.count) == [1_000])
        #expect(peer.now - start == .milliseconds(200))

        var small = try ManualPeer.established()
        _ = small.receive(small.segment(flags: [.ack], window: 1_000))
        let (_, immediate) = small.connection.write(patternBytes(count: 600)[...], at: small.now)
        #expect(immediate.segments.map(\.payload.count) == [600])
    }

    @Test("Receiver SWS avoidance: sends a window update ACK only after reading opens at least one MSS of space")
    func receiverSillyWindowAvoidance() throws {
        var peer = try ManualPeer.established(windowScale: 7)
        for _ in 0..<(ReceiveBuffer.defaultCapacity / 1_024) {
            peer.send(flags: [.ack], payload: patternBytes(count: 1_024))
        }
        _ = peer.advance(by: .milliseconds(40))
        let (first, quiet) = peer.connection.read(upTo: 1_000, at: peer.now)
        #expect(first.count == 1_000)
        #expect(quiet.segments.isEmpty)
        let probeAnswer = peer.receive(peer.segment(flags: [.ack], payload: [0]))
        #expect(probeAnswer.segments.map(\.window) == [0])
        let (second, update) = peer.connection.read(upTo: 300, at: peer.now)
        #expect(second.count == 300)
        let segment = try #require(update.segments.first)
        #expect(Int(segment.window) << TCPConnection.ownWindowShift == (1_300 >> TCPConnection.ownWindowShift) << TCPConnection.ownWindowShift)
        #expect(segment.acknowledgmentNumber == peer.peerNext)
    }

    private static func peer(holding unread: Int) throws -> ManualPeer {
        var peer = try ManualPeer.established(windowScale: 7)
        for _ in 0..<(unread / 1_024) {
            peer.send(flags: [.ack], payload: patternBytes(count: 1_024))
        }
        _ = peer.advance(by: .milliseconds(40))
        return peer
    }

    @Test("Window update: reading does not send a pure ACK if the advertised remaining window exceeds half the buffer (just above the boundary)")
    func noWindowUpdateWhileRemainingWindowAboveHalf() throws {
        let half = ReceiveBuffer.defaultCapacity / 2
        var peer = try Self.peer(holding: half - 1_024)
        #expect(peer.connection.advertisedWindowEnd.distance(from: peer.connection.receiveNext) == half + 1_024)
        let (bytes, outputs) = peer.connection.read(upTo: 64 * 1_024, at: peer.now)
        #expect(bytes.count == 64 * 1_024)
        #expect(outputs.segments.isEmpty)
        peer.send(flags: [.ack], payload: patternBytes(count: 1_240))
        let acknowledgment = peer.send(flags: [.ack], payload: patternBytes(count: 1_240)).segments
        #expect(acknowledgment.count == 1)
        #expect(acknowledgment.first?.acknowledgmentNumber == peer.peerNext)
        let held = half - 1_024 - 64 * 1_024 + 2_480
        let shift = TCPConnection.ownWindowShift
        #expect(acknowledgment.first.map { Int($0.window) << shift } == ((ReceiveBuffer.defaultCapacity - held) >> shift) << shift)
    }

    @Test("Window update: when the advertised remaining window is at most half the buffer, sends a pure ACK as soon as reading reaches the threshold (just below the boundary)")
    func windowUpdateWhenRemainingWindowAtMostHalf() throws {
        let half = ReceiveBuffer.defaultCapacity / 2
        var peer = try Self.peer(holding: half + 1_024)
        let (small, quiet) = peer.connection.read(upTo: 1_000, at: peer.now)
        #expect(small.count == 1_000)
        #expect(quiet.segments.isEmpty)
        let (more, update) = peer.connection.read(upTo: 1_000, at: peer.now)
        #expect(more.count == 1_000)
        let segment = try #require(update.segments.first)
        #expect(segment.payload.isEmpty)
        #expect(segment.acknowledgmentNumber == peer.peerNext)
        let shift = TCPConnection.ownWindowShift
        #expect(Int(segment.window) << shift == ((ReceiveBuffer.defaultCapacity - (half + 1_024 - 2_000)) >> shift) << shift)
    }

    @Test("Reading opens the window even with a gap, so the connection does not get stuck at a window that scales down to 0")
    func windowOpensWhileReceiveGap() throws {
        let cap = ReceiveBuffer.defaultCapacity
        var peer = try Self.peer(holding: cap - 1_024)
        peer.send(flags: [.ack], payload: patternBytes(count: 1_022))
        let base = peer.peerNext
        let ahead = peer.segment(sequence: base.advanced(by: 1), flags: [.ack], payload: [7])
        let duplicate = try #require(peer.connection.receive(ahead, at: peer.now).segments.first)
        #expect(duplicate.acknowledgmentNumber == base)
        #expect(duplicate.window == 0)

        let (bytes, outputs) = peer.connection.read(upTo: cap, at: peer.now)
        #expect(bytes.count == cap - 2)
        let update = try #require(outputs.segments.first)
        #expect(update.payload.isEmpty)
        #expect(update.acknowledgmentNumber == base)
        #expect(update.window > 0)

        let fill = peer.segment(sequence: base, flags: [.ack], payload: [6])
        _ = peer.connection.receive(fill, at: peer.now)
        #expect(peer.connection.read(upTo: 10, at: peer.now).0 == [6, 7])
    }

    @Test("Window update: a large transfer does not stall even if the application reads in small amounts")
    func smallReadsDoNotStallTransfer() throws {
        var pair = try ConnectionPair.established()
        let data = patternBytes(count: 2 * 1_024 * 1_024)
        let start = pair.now
        var offset = pair.write(data, from: .client)
        var received: [UInt8] = []
        while received.count < data.count {
            received += pair.read(.server, upTo: 1_000)
            if offset < data.count { offset += pair.write(Array(data[offset...]), from: .client) }
            try pair.run(for: .milliseconds(1))
            try #require(pair.now - start < .seconds(10), "Transfer stalled: \(received.count) bytes")
        }
        #expect(received == data)
        #expect(pair.now - start < .milliseconds(2_300))
        #expect(!pair.clientSent.contains { $0.segment.payload == [0] })
    }

    @Test("Window update: old ACKs and segments with an earlier SEQ (WL1) leave the window unchanged")
    func windowUpdateRules() throws {
        var peer = try ManualPeer.established(ackWindow: 10_000)
        _ = peer.connection.write(patternBytes(count: 2_000)[...], at: peer.now)
        let sendNext = peer.connection.sendNext
        _ = peer.receive(peer.segment(acknowledgment: sendNext, flags: [.ack], window: 20_000))
        #expect(peer.connection.sendWindow == 20_000)
        let older = peer.segment(
            sequence: peer.peerNext.advanced(by: UInt32.max - 9), acknowledgment: sendNext, flags: [.ack],
            payload: patternBytes(count: 20), window: 1)
        _ = peer.receive(older)
        #expect(peer.connection.readableByteCount == 10)
        #expect(peer.connection.sendWindow == 20_000)
        peer.peerNext = peer.peerNext.advanced(by: 10)
        _ = peer.receive(peer.segment(acknowledgment: sendNext.advanced(by: UInt32.max - 99), flags: [.ack], window: 3))
        #expect(peer.connection.sendWindow == 20_000)
    }

    @Test("Shrinking window: sends no new data if the usable window is negative (MUST-34)")
    func shrinkingWindow() throws {
        var peer = try ManualPeer.established(ackWindow: 10_000)
        let (_, first) = peer.connection.write(patternBytes(count: 5_000)[...], at: peer.now)
        #expect(first.segments.map(\.payload.count).reduce(0, +) == 5_000)
        _ = peer.receive(peer.segment(acknowledgment: peer.connection.sendUnacknowledged, flags: [.ack], window: 1_000))
        let (_, second) = peer.connection.write(patternBytes(count: 3_000)[...], at: peer.now)
        #expect(second.segments.isEmpty)
    }
}
