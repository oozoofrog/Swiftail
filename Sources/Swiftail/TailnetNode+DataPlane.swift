import Foundation
import SwiftailBase
import SwiftailEngine
import SwiftailMagicsock

extension TailnetNode {
    func process(_ outputs: [TailnetEngine.Output], repliesTo source: Magicsock.Source? = nil, at now: ContinuousClock.Instant) {
        beginProcessing()
        defer { endProcessing(at: now) }
        for output in outputs {
            switch output {
            case let .datagram(bytes, to: peer):
                process(magicsock?.send(bytes, to: peer, at: now) ?? [], at: now)
            case let .ipPacket(bytes):
                deliverToDevice(bytes)
            case let .cookieReply(bytes):
                if let source { process([source.reply(bytes)], at: now) }
            case let .discoKeyAdvertised(key, from: peer):
                Self.log.debug("Received TSMP disco key advertisement")
                process(magicsock?.receiveDiscoKeyAdvertisement(key, from: peer, at: now) ?? [], at: now)
            case .dropped:
                break
            }
        }
    }

    func process(_ outputs: [Magicsock.Output], at now: ContinuousClock.Instant) {
        beginProcessing()
        defer { endProcessing(at: now) }
        for output in outputs {
            switch output {
            case let .udp(bytes, to: destination):
                sendUDP(bytes, to: destination)
            case let .derp(bytes, to: peer, region: region):
                sendDERP(bytes, to: peer, region: region)
            case let .wireGuard(bytes, from: source):
                let received = engine?.receive(bytes, from: source.engineSource, at: now) ?? []
                if received.contains(where: \.provesSession) { announce(stateMachine.connected()) }
                process(received, repliesTo: source, at: now)
            case let .endpointsChanged(endpoints):
                endpointsChanged(endpoints)
            case let .homeRegionChanged(region):
                homeRegionChanged(to: region)
            case let .pathChanged(peer, path):
                let line = pathEventTally.line(for: peer, path: path, downgrade: magicsock?.downgrade(of: peer), at: now)
                Self.log.info("\(line, privacy: .public)")
                if let name = peerDirectory.name(of: peer) { eventQueue.push(.peerPathChanged(fqdn: name, path: path)) }
            case let .dropped(reason):
                pathEventTally.count(reason)
            }
        }
    }

    func beginProcessing() { processingDepth += 1 }

    func endProcessing(at now: ContinuousClock.Instant) {
        guard processingDepth == 1 else {
            processingDepth -= 1
            return
        }
        settleNetstack(at: now)
        processingDepth = 0
        if !outgoingUDP.isEmpty {
            socket?.enqueue(outgoingUDP)
            outgoingUDP.removeAll(keepingCapacity: true)
        }
        if !outgoingUTUN.isEmpty {
            tunnel?.writeBatch(outgoingUTUN)
            outgoingUTUN.removeAll(keepingCapacity: true)
        }
        flushDERP()
        rearmTimer()
    }

    private func sendUDP(_ bytes: [UInt8], to destination: IPEndpoint) {
        guard !blockedUDPPorts.contains(destination.port) else { return }
        outgoingUDP.append((bytes, destination))
    }

    private var nextDeadline: ContinuousClock.Instant? {
        Self.earliestDeadline(engine: &engine, magicsock: &magicsock, netstack: &netstack)
    }

    private static func earliestDeadline(
        engine: inout TailnetEngine?, magicsock: inout Magicsock?, netstack: inout Netstack?
    ) -> ContinuousClock.Instant? {
        let magicsockDeadline = magicsock?.nextDeadline
        let netstackDeadline = netstack?.stack.nextDeadline
        return engine?.nextDeadline.earlier(magicsockDeadline).earlier(netstackDeadline)
    }

    func runTimer() async {
        while !Task.isCancelled {
            let (changes, continuation) = AsyncStream.makeStream(of: Void.self, bufferingPolicy: .bufferingNewest(1))
            timerChanged = continuation
            let deadline = nextDeadline
            armedDeadline = deadline
            await withTaskGroup(of: Void.self) { group in
                if let deadline { group.addTask { try? await Task.sleep(until: deadline, clock: .continuous) } }
                group.addTask { for await _ in changes { return } }
                await group.next()
                group.cancelAll()
            }
            let now = ContinuousClock.now
            beginProcessing()
            let recomputesPeers = engine?.recomputesPeers(at: now) ?? false
            process(engine?.advance(to: now) ?? [], at: now)
            if recomputesPeers, let lastNetmap { updateAddressOwners(for: lastNetmap) }
            process(magicsock?.advance(to: now) ?? [], at: now)
            process(netstack?.stack.advance(to: now) ?? [], at: now)
            endProcessing(at: now)
        }
        timerChanged = nil
    }

    func rearmTimer() {
        guard let next = nextDeadline else { return }
        if let armedDeadline, armedDeadline <= next { return }
        timerChanged?.yield()
    }
}

extension TailnetEngine.Output {
    var provesSession: Bool {
        switch self {
        case .ipPacket, .discoKeyAdvertised: true
        case .datagram, .cookieReply: false
        case let .dropped(reason):
            switch reason {
            case .inbound, .malformedPacket, .unsupportedPacket, .consumedControlPacket: true
            case .serviceIPPacket, .noPeerForDestination, .wireGuard: false
            }
        }
    }
}

extension Magicsock.Source {
    var engineSource: TailnetEngine.Source {
        switch self {
        case let .udp(endpoint):
            let address = endpoint.address.bytes
            return TailnetEngine.Source(address: address + endpoint.port.littleEndianBytes, host: address)
        case let .derp(peer, _):
            return TailnetEngine.Source(address: peer.rawValue, host: peer.rawValue)
        }
    }

    func reply(_ bytes: [UInt8]) -> Magicsock.Output {
        switch self {
        case let .udp(endpoint): .udp(bytes, to: endpoint)
        case let .derp(peer, region): .derp(bytes, to: peer, region: region)
        }
    }
}

struct PathEventTally: Sendable {
    private var peers: [NodePublicKey: (number: Int, lastEvent: ContinuousClock.Instant)] = [:]
    private var nextPeerNumber = 1
    private var unknownKey = 0
    private var unopened = 0
    private var misrouted = 0

    mutating func retainPeers(_ keys: Set<NodePublicKey>) { peers = peers.filter { keys.contains($0.key) } }

    mutating func count(_ drop: Magicsock.Drop) {
        switch drop {
        case .unknownDiscoKey: unknownKey += 1
        case .malformedDisco: unopened += 1
        case .misroutedDisco: misrouted += 1
        default: break
        }
    }

    mutating func line(
        for peer: NodePublicKey, path: PeerPath?, downgrade: PathDowngrade?, at now: ContinuousClock.Instant
    ) -> String {
        var details: [String] = []
        if let downgrade { details.append(downgrade.logName) }
        let number: Int
        if let previous = peers[peer] {
            number = previous.number
            let (seconds, attoseconds) = max(.zero, previous.lastEvent.duration(to: now)).components
            let tenths = seconds * 10 + attoseconds / 100_000_000_000_000_000
            details.append("\(tenths / 10).\(tenths % 10)s since previous event")
        } else {
            number = nextPeerNumber
            nextPeerNumber += 1
            details.append("first event")
        }
        details.append("dropped disco: unknown key \(unknownKey), could not open \(unopened), path rule \(misrouted)")
        peers[peer] = (number, now)
        (unknownKey, unopened, misrouted) = (0, 0, 0)
        return "Peer \(number) path: \(path.logName) (\(details.joined(separator: ", ")))"
    }
}

extension PathDowngrade {
    var logName: String {
        switch self {
        case .trustExpired: "trust expired"
        case .candidateRemoved: "candidate removed"
        case .rebind: "rebind"
        case .discoKeyChanged: "disco key changed"
        case .idle: "idle"
        case .peerRemoved: "peer removed"
        }
    }
}

extension Optional<PeerPath> {
    var logName: String {
        switch self {
        case .direct: "direct"
        case let .relayed(region): "relayed(\(region))"
        case nil: "none"
        }
    }
}
