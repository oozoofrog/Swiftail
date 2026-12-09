import Testing

import SwiftailBase
@testable import SwiftailMagicsock

@Suite("Review of disco keys previously advertised by another peer")
struct DiscoKeyAdvertisementReviewTests {
    let a: TestIdentity
    let b: TestIdentity
    let c: TestIdentity
    let restartedB: TestIdentity

    init() throws {
        a = try TestIdentity(1, address: "192.0.2.1:41641")
        b = try TestIdentity(2, address: "192.0.2.2:41641")
        c = try TestIdentity(3, address: "192.0.2.3:41641")
        restartedB = try TestIdentity(9, address: "192.0.2.2:41641")
    }

    private func squatted() -> Magicsock {
        var sock = a.magicsock()
        _ = sock.setPeers([b.peer(endpoints: [b.address]), c.peer(endpoints: [c.address])], at: sockT0)
        _ = sock.receiveDiscoKeyAdvertisement(restartedB.discoPublicKey, from: c.nodeKey, at: sockTime(1))
        return sock
    }

    @Test("Accepts b's own advertisement even if c advertises b's new key first (accepts both as Go does, making the new key b's active key)")
    func ownerAdvertisementIsAcceptedAfterSquat() {
        var sock = squatted()
        _ = sock.receiveDiscoKeyAdvertisement(restartedB.discoPublicKey, from: b.nodeKey, at: sockTime(2))
        #expect(sock.peers[b.nodeKey]?.discoKey == restartedB.discoPublicKey)
    }

    @Test("b also gets the subsequent UDP Ping that b seals with its new key (node key = b). c holds the same key and learns b's address as a candidate")
    func ownersPingReachesOwner() throws {
        var sock = squatted()
        var random = PathTestRandom(state: 11)
        _ = sock.receiveDiscoKeyAdvertisement(restartedB.discoPublicKey, from: b.nodeKey, at: sockTime(2))
        let txID = try #require(TransactionID([UInt8](repeating: 5, count: 12)))
        let ping = try restartedB.seal(.ping(txID, nodeKey: b.nodeKey), to: a.discoPublicKey)
        _ = sock.receiveUDP(ping, from: b.address, at: sockTime(3), using: &random)
        #expect(sock.peers[c.nodeKey]?.path.candidates.contains { $0.address == b.address } == true)
        #expect(sock.peers[b.nodeKey]?.discoKey == restartedB.discoPublicKey)
        #expect(sock.peers[b.nodeKey]?.path.candidates.first { $0.address == b.address }?.lastPingReceivedTxID == txID)
    }

    @Test("c gets a direct path to b's address. WireGuard traffic from a to c goes to b (same as Go, and c loses only its own traffic)")
    func squatterPathPointsAtOwner() throws {
        var sock = squatted()
        var random = PathTestRandom(state: 11)
        let txID = try #require(TransactionID([UInt8](repeating: 5, count: 12)))
        let ping = try restartedB.seal(.ping(txID, nodeKey: b.nodeKey), to: a.discoPublicKey)
        _ = sock.receiveUDP(ping, from: b.address, at: sockTime(3), using: &random)

        let sent = sock.send(testDatagram(1), to: c.nodeKey, at: sockTime(4), using: &random)
        let pingToB = try #require(sent.compactMap(\.discoPacket).first { $0.udp == b.address })
        guard case .ping(let id, _) = try restartedB.open(pingToB.bytes) else {
            Issue.record("Expected a Ping that b could open")
            return
        }
        let pong = try restartedB.seal(.pong(id, source: a.address), to: a.discoPublicKey, nonce: 2)
        let outputs = sock.receiveUDP(pong, from: b.address, at: sockTime(5), using: &random)
        #expect(outputs.contains(.pathChanged(c.nodeKey, .direct(b.address))))
    }

    @Test("When the netmap gives b its new key, b holds it as its netmap key. c keeps using the key it advertised (same as Go)")
    func recoversOnNetmap() {
        var sock = squatted()
        var newB = b.peer(endpoints: [b.address])
        newB.discoKey = restartedB.discoPublicKey
        _ = sock.setPeers([newB, c.peer(endpoints: [c.address])], at: sockTime(10))
        #expect(sock.peers[b.nodeKey]?.discoKey == restartedB.discoPublicKey)
        #expect(sock.discoPeers[restartedB.discoPublicKey]?.nodes == [b.nodeKey, c.nodeKey])
        #expect(sock.peers[c.nodeKey]?.discoKey == restartedB.discoPublicKey)
        #expect(sock.peers[c.nodeKey]?.discoKeys.netmap == c.discoPublicKey)
    }

    @Test("Even if a peer keeps advertising different keys, the table holds at most two keys per peer (Go also removes old TSMP keys)")
    func rotatingAdvertisementsAreBounded() throws {
        var sock = a.magicsock()
        _ = sock.setPeers([b.peer(endpoints: [b.address])], at: sockT0)
        for seed in UInt8(20)..<UInt8(120) {
            let rotated = try TestIdentity(seed, address: "192.0.2.2:41641")
            _ = sock.receiveDiscoKeyAdvertisement(rotated.discoPublicKey, from: b.nodeKey, at: sockTime(Int64(seed)))
        }
        #expect(sock.discoPeers.count == 2)
        #expect(sock.peers[b.nodeKey]?.discoKeys.netmap == b.discoPublicKey)
    }
}
