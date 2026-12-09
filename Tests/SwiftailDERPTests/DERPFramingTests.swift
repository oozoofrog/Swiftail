import SwiftailBase
import SwiftailDERP
import Testing

@Suite("DERP frames")
struct DERPFramingTests {
    @Test("SendPacket has type 0x04, length 32 + n, the destination key, and the packet")
    func sendPacketBytes() throws {
        var connection = try DERPFixtures.readyConnection()
        try connection.send([0xAA, 0xBB, 0xCC], to: DERPFixtures.nodeKey(0x11))
        let expected: [UInt8] = [0x04, 0, 0, 0, 35] + [UInt8](repeating: 0x11, count: 32) + [0xAA, 0xBB, 0xCC]
        #expect(connection.takeOutboundBytes() == expected)
    }

    @Test("SendPacket frames are queued in order as one contiguous block each")
    func sendPacketsInOrder() throws {
        var connection = try DERPFixtures.readyConnection()
        try connection.send([1], to: DERPFixtures.nodeKey(1))
        try connection.send([2, 2], to: DERPFixtures.nodeKey(2))
        let expected = DERPFixtures.Server.frame(0x04, [UInt8](repeating: 1, count: 32) + [1])
            + DERPFixtures.Server.frame(0x04, [UInt8](repeating: 2, count: 32) + [2, 2])
        #expect(connection.takeOutboundBytes() == expected)
    }

    @Test("SendPacket encodes the same bytes as a generic frame for empty, small, and maximum-size packets")
    func sendPacketMatchesGenericFrame() throws {
        for size in [0, 1, 1_280, 65_536] {
            var connection = try DERPFixtures.readyConnection()
            let packet = (0..<size).map { UInt8(truncatingIfNeeded: $0) }
            let peer = try DERPFixtures.nodeKey(0x33)
            try connection.send(packet, to: peer)
            #expect(connection.takeOutboundBytes() == DERPFixtures.Server.frame(0x04, peer.rawValue + packet))
        }
    }

    @Test("A maximum-size SendPacket carries the big-endian length 65,568")
    func sendPacketMaximumLength() throws {
        var connection = try DERPFixtures.readyConnection()
        try connection.send([UInt8](repeating: 0, count: 65_536), to: DERPFixtures.nodeKey(0x44))
        #expect(Array(connection.takeOutboundBytes().prefix(5)) == [0x04, 0x00, 0x01, 0x00, 0x20])
    }

    @Test("The first 32 bytes of RecvPacket are the sender's key and the rest is the packet. A key alone yields an empty packet")
    func recvPacket() throws {
        var connection = try DERPFixtures.readyConnection()
        let peer = try DERPFixtures.nodeKey(0x22)
        #expect(try connection.receive(DERPFixtures.Server.recvPacket(from: peer, [5, 6])) == [.packet([5, 6], from: peer)])
        #expect(try connection.receive(DERPFixtures.Server.recvPacket(from: peer, [])) == [.packet([], from: peer)])
    }

    @Test("RecvPacket and PeerGone shorter than 32 bytes are discarded and the connection stays open")
    func shortBodiesAreDropped() throws {
        var connection = try DERPFixtures.readyConnection()
        let short = [UInt8](repeating: 1, count: 31)
        #expect(try connection.receive(DERPFixtures.Server.frame(0x05, short)).isEmpty)
        #expect(try connection.receive(DERPFixtures.Server.frame(0x08, short)).isEmpty)
        #expect(try connection.receive(DERPFixtures.Server.frame(0x05, [])).isEmpty)
        let peer = try DERPFixtures.nodeKey(0x22)
        #expect(try connection.receive(DERPFixtures.Server.recvPacket(from: peer, [1])) == [.packet([1], from: peer)])
    }

    @Test("PeerGone reason codes are 0 disconnected, 1 notHere, and any other value as-is. A missing reason byte means disconnected")
    func peerGoneReasons() throws {
        var connection = try DERPFixtures.readyConnection()
        let peer = try DERPFixtures.nodeKey(0x33)
        let cases: [([UInt8], DERPConnection.PeerGoneReason)] = [
            ([0x00], .disconnected), ([0x01], .notHere), ([0xF0], .unknown(0xF0)), ([0x42], .unknown(0x42)), ([], .disconnected),
        ]
        for (reason, expected) in cases {
            #expect(try connection.receive(DERPFixtures.Server.frame(0x08, peer.rawValue + reason)) == [.peerGone(peer, reason: expected)])
        }
    }

    @Test("Ping produces a Pong with the same 8 bytes. Pings shorter than 8 bytes are discarded and excess bytes are truncated")
    func pingPong() throws {
        var connection = try DERPFixtures.readyConnection()
        let value: [UInt8] = [1, 2, 3, 4, 5, 6, 7, 8]
        #expect(try connection.receive(DERPFixtures.Server.frame(0x12, value)).isEmpty)
        #expect(connection.takeOutboundBytes() == [0x13, 0, 0, 0, 8] + value)

        #expect(try connection.receive(DERPFixtures.Server.frame(0x12, Array(value.dropLast()))).isEmpty)
        #expect(connection.takeOutboundBytes().isEmpty)

        #expect(try connection.receive(DERPFixtures.Server.frame(0x12, value + [9, 9])).isEmpty)
        #expect(connection.takeOutboundBytes() == [0x13, 0, 0, 0, 8] + value)
    }

    @Test("Unknown frames, Health, Restarting, KeepAlive, Pong, and PeerPresent are skipped and the following frame is read")
    func skipsUnhandledFrames() throws {
        var connection = try DERPFixtures.readyConnection()
        let peer = try DERPFixtures.nodeKey(0x44)
        let skipped = DERPFixtures.Server.frame(0xEE, [1, 2, 3])
            + DERPFixtures.Server.frame(0x14, Array("overloaded".utf8))
            + DERPFixtures.Server.frame(0x15, [0, 0, 0, 1, 0, 0, 0, 2])
            + DERPFixtures.Server.frame(0x06, [])
            + DERPFixtures.Server.frame(0x13, [UInt8](repeating: 0, count: 8))
            + DERPFixtures.Server.frame(0x09, [UInt8](repeating: 1, count: 32))
        let events = try connection.receive(skipped + DERPFixtures.Server.recvPacket(from: peer, [7]))
        #expect(events == [.packet([7], from: peer)])
        #expect(connection.takeOutboundBytes().isEmpty)
    }
}
