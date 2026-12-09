import Testing

import SwiftailBase
@testable import SwiftailMagicsock

enum NetmapRefresh: CaseIterable, Sendable {
    case none
    case same
    case changing
    case pingLearned
}

private struct DownloadSession {
    var network: TestNetwork
    let host: TestIdentity
    let phone: TestIdentity
    let refresh: NetmapRefresh
    private let unreachable: [IPEndpoint]
    private var refreshCount = 0

    init(latency: Duration, refresh: NetmapRefresh) throws {
        host = try TestIdentity(1, address: "192.168.1.10:41641")
        phone = try TestIdentity(2, address: "192.168.1.20:50000")
        unreachable = [try #require(IPEndpoint("203.0.113.9:41641")), try #require(IPEndpoint("203.0.113.10:41641"))]
        self.refresh = refresh
        network = try TestNetwork([host, phone])
        network.udpLatency = latency
        let region = Magicsock.Region(id: 7, stunServers: [network.stunServer])
        applyNetmap()
        if refresh != .pingLearned {
            network.setRegions(0, [region])
        }
        network.setRegions(1, [region])
    }

    mutating func applyNetmap() {
        var hostEndpoints = [host.address], phoneEndpoints = [phone.address]
        switch refresh {
        case .none, .same:
            break
        case .changing:
            if refreshCount % 2 == 1 {
                hostEndpoints = [unreachable[0], host.address, unreachable[1]]
                phoneEndpoints = [unreachable[1], phone.address]
            }
        case .pingLearned:
            hostEndpoints = [unreachable[0]]
        }
        refreshCount += 1
        network.setPeers(0, [phone.peer(homeDERP: 7, endpoints: phoneEndpoints)])
        network.setPeers(1, [host.peer(homeDERP: 7, endpoints: hostEndpoints)])
    }

    mutating func run(seconds: Int64) {
        let end = network.now + .seconds(seconds)
        while refresh != .none, nextRefresh <= end {
            network.run(until: nextRefresh)
            applyNetmap()
        }
        network.run(until: end)
    }

    private var nextRefresh: ContinuousClock.Instant {
        sockT0 + .seconds(30 * Int64(refreshCount))
    }

    mutating func download(seconds: Int64) {
        network.send(from: 1, to: 0)
        network.sendRepeatedly(from: 0, to: 1, every: .milliseconds(20))
        network.sendRepeatedly(from: 1, to: 0, every: .milliseconds(100))
        run(seconds: seconds)
        network.sendRepeatedly(from: 0, to: 1, every: nil)
        network.sendRepeatedly(from: 1, to: 0, every: nil)
    }

    func events(_ node: Int) -> [(time: ContinuousClock.Instant, path: PeerPath?)] {
        network.pathEvents(node, peer: 1 - node)
    }

    var pongsAtPhone: [ContinuousClock.Instant] {
        network.discoLog.filter { $0.from == 0 && $0.to == 1 && !$0.viaDERP && $0.message.isPong }.map(\.time)
    }
}

@Suite("Long Magicsock sessions")
struct MagicsockLongSessionTests {
    @Test(
        "Repeating 26 seconds of downloading and 42 seconds of idle time for 300 seconds emits neither relayed nor nil once the path is direct",
        arguments: [2, 10, 30], NetmapRefresh.allCases
    )
    func repeatedDownloads(latencyMilliseconds: Int, refresh: NetmapRefresh) throws {
        var session = try DownloadSession(latency: .milliseconds(Int64(latencyMilliseconds)), refresh: refresh)
        session.run(seconds: 1)
        while session.network.now < sockT0 + .seconds(270) {
            session.download(seconds: 26)
            session.run(seconds: 42)
        }
        session.download(seconds: 26)

        for node in [0, 1] {
            let events = session.events(node)
            let firstDirect = try #require(events.firstIndex { if case .direct = $0.path { true } else { false } }, "Node \(node)")
            #expect(events[firstDirect].time < sockT0 + .seconds(2), "First direct path for node \(node)")
            let later = events[(firstDirect + 1)...].map(\.path)
            #expect(later.allSatisfy { if case .direct = $0 { true } else { false } }, "Node \(node): \(later)")
        }
        if refresh == .pingLearned {
            let learned = session.network.nodes[1].sock.peers[session.host.nodeKey]?.path.candidates.first { $0.address == session.host.address }
            #expect(learned?.lastPingReceived != nil && learned?.fromCallMeMaybe == false, "The device's bestAddr must be a candidate learned from a Ping")
        }
        #expect(session.network.deadlineViolations == 0)
    }

    @Test("If host Pongs stop during a download, the path becomes relayed 6.5 seconds after the last Pong (trust expires) and direct on a Ping within 5 seconds after the interruption ends")
    func pongLossDuringDownload() throws {
        var session = try DownloadSession(latency: .milliseconds(10), refresh: .none)
        session.run(seconds: 1)
        session.download(seconds: 74)
        let lossStart = session.network.now, lossEnd = lossStart + .seconds(9)
        session.network.pongLoss = (from: 0, during: lossStart..<lossEnd)
        session.download(seconds: 26)

        let events = session.events(1).filter { $0.time >= lossStart }
        #expect(events.count == 2, "\(events)")
        let relayed = try #require(events.first)
        #expect(relayed.path == .relayed(derpRegion: 7))
        let lastPong = try #require(session.pongsAtPhone.last { $0 < relayed.time })
        #expect(relayed.time == lastPong + PeerPathState.trustDuration + .nanoseconds(1))
        let recovered = try #require(events.last)
        #expect(recovered.path == .direct(session.host.address))
        #expect(recovered.time == session.pongsAtPhone.first { $0 >= lossEnd })
        #expect(recovered.time <= lossEnd + PeerPathState.pingInterval + .milliseconds(20))
        #expect(session.events(0).allSatisfy { $0.time < lossStart })
        #expect(session.network.deadlineViolations == 0)
    }

    @Test("Path downgrade reasons include trust expiration, candidate removal, rebinding, a disco key change, idleness, and peer removal")
    func downgradeCauses() throws {
        var session = try DownloadSession(latency: .milliseconds(10), refresh: .none)
        let host = session.host.nodeKey
        session.run(seconds: 1)
        session.network.sendRepeatedly(from: 1, to: 0, every: .milliseconds(100))
        session.run(seconds: 2)
        #expect(session.network.nodes[1].sock.path(to: host, at: session.network.now) == .direct(session.host.address))
        #expect(session.network.nodes[1].sock.downgrade(of: host) == nil)

        session.network.pongLoss = (from: 0, during: session.network.now..<(session.network.now + .seconds(10)))
        session.run(seconds: 9)
        #expect(session.network.nodes[1].sock.path(to: host, at: session.network.now) == .relayed(derpRegion: 7))
        #expect(session.network.nodes[1].sock.downgrade(of: host) == .trustExpired)
        session.run(seconds: 8)
        #expect(session.network.nodes[1].sock.downgrade(of: host) == nil, "Returning to direct clears the reason")

        let elsewhere = try #require(IPEndpoint("203.0.113.9:41641"))
        session.network.setPeers(1, [session.host.peer(homeDERP: 7, endpoints: [elsewhere])])
        #expect(session.network.nodes[1].sock.path(to: host, at: session.network.now) == .relayed(derpRegion: 7))
        #expect(session.network.nodes[1].sock.downgrade(of: host) == .candidateRemoved)
        session.network.setPeers(1, [session.host.peer(homeDERP: 7, endpoints: [session.host.address])])
        session.run(seconds: 6)

        var random = PathTestRandom(state: 9)
        _ = session.network.nodes[1].sock.rebind(
            localPort: session.phone.address.port, localAddresses: [], loopbackAddresses: [],
            at: session.network.now, using: &random
        )
        #expect(session.network.nodes[1].sock.downgrade(of: host) == .rebind)
        session.run(seconds: 6)
        #expect(session.network.nodes[1].sock.path(to: host, at: session.network.now) == .direct(session.host.address))

        session.network.advertiseDiscoKey(from: 0, to: 1)
        #expect(session.network.nodes[1].sock.path(to: host, at: session.network.now) == nil)
        #expect(session.network.nodes[1].sock.downgrade(of: host) == .discoKeyChanged)

        session.run(seconds: 1)
        session.network.sendRepeatedly(from: 1, to: 0, every: nil)
        session.run(seconds: 46)
        #expect(session.network.nodes[1].sock.path(to: host, at: session.network.now) == nil)
        #expect(session.network.nodes[1].sock.downgrade(of: host) == .idle)

        session.network.setPeers(1, [])
        #expect(session.network.nodes[1].sock.downgrade(of: host) == .peerRemoved)
    }
}
