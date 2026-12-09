import SwiftailBase
import Testing

@testable import SwiftailNetstack

enum ConnectionHosts {
    static let client = IPEndpoint(address: WireHosts.v4a, port: 40_000)
    static let server = IPEndpoint(address: WireHosts.v4b, port: 443)
    static let client6 = IPEndpoint(address: WireHosts.v6a, port: 40_000)
    static let server6 = IPEndpoint(address: WireHosts.v6b, port: 443)
}

struct HarnessError: Error, CustomStringConvertible {
    var description: String
}

extension Array where Element == TCPConnection.Output {
    var segments: [TCPSegment] {
        compactMap { if case .segment(let segment) = $0 { segment } else { nil } }
    }

    var events: [TCPConnection.Event] {
        compactMap { if case .event(let event) = $0 { event } else { nil } }
    }
}

extension TCPSegment {
    func roundTripped() throws -> TCPSegment {
        guard let packet = ipPacket() else { throw HarnessError(description: "Could not create an IP packet: \(self)") }
        return try TCPSegment(parsingIPPacket: packet)
    }
}

func patternBytes(count: Int, seed: UInt8 = 7) -> [UInt8] {
    (0..<count).map { UInt8(truncatingIfNeeded: $0 &* 31 &+ Int(seed) &+ ($0 >> 8)) }
}

struct ConnectionPair {
    enum Side { case client, server }

    var now: ContinuousClock.Instant
    var client: TCPConnection
    var server: TCPConnection
    var clientEvents: [TCPConnection.Event] = []
    var serverEvents: [TCPConnection.Event] = []
    var clientSent: [(at: ContinuousClock.Instant, segment: TCPSegment)] = []
    var serverSent: [(at: ContinuousClock.Instant, segment: TCPSegment)] = []
    var toServer: [TCPSegment] = []
    var toClient: [TCPSegment] = []
    var drop: (Side, TCPSegment) -> Bool = { _, _ in false }
    var batched = true

    static func established(
        clientISS: UInt32 = 1_000, serverISS: UInt32 = 900_000,
        client local: IPEndpoint = ConnectionHosts.client, server remote: IPEndpoint = ConnectionHosts.server,
        roundTrip: Duration = .milliseconds(10)
    ) throws -> ConnectionPair {
        var pair = try opened(
            clientISS: clientISS, serverISS: serverISS, client: local, server: remote, roundTrip: roundTrip)
        try pair.deliver()
        guard pair.client.state == .established, pair.server.state == .established else {
            throw HarnessError(description: "Connection was not established: \(pair.client.state), \(pair.server.state)")
        }
        return pair
    }

    static func opened(
        clientISS: UInt32 = 1_000, serverISS: UInt32 = 900_000,
        client local: IPEndpoint = ConnectionHosts.client, server remote: IPEndpoint = ConnectionHosts.server,
        roundTrip: Duration = .milliseconds(10)
    ) throws -> ConnectionPair {
        let start = ContinuousClock.now
        let (client, clientOutputs) = TCPConnection.connect(
            from: local, to: remote, initialSequenceNumber: SequenceNumber(clientISS), at: start)
        guard let syn = clientOutputs.segments.first else { throw HarnessError(description: "No SYN") }
        let arrival = start + roundTrip / 2
        let (server, serverOutputs) = try TCPConnection.accept(
            syn.roundTripped(), initialSequenceNumber: SequenceNumber(serverISS), at: arrival)
        var pair = ConnectionPair(now: start + roundTrip, client: client, server: server)
        pair.clientSent = [(start, syn)]
        pair.collect(serverOutputs, from: .server)
        return pair
    }

    mutating func collect(_ outputs: [TCPConnection.Output], from side: Side) {
        for output in outputs {
            switch output {
            case .segment(let segment):
                switch side {
                case .client:
                    clientSent.append((now, segment))
                    if !drop(.client, segment) { toServer.append(segment) }
                case .server:
                    serverSent.append((now, segment))
                    if !drop(.server, segment) { toClient.append(segment) }
                }
            case .event(let event):
                switch side {
                case .client: clientEvents.append(event)
                case .server: serverEvents.append(event)
                }
            }
        }
    }

    mutating func deliver() throws {
        var rounds = 0
        while !toServer.isEmpty || !toClient.isEmpty {
            rounds += 1
            guard rounds < 100_000 else { throw HarnessError(description: "The exchange did not finish") }
            let forServer = toServer
            toServer = []
            for segment in forServer {
                collect(server.receive(try segment.roundTripped(), at: now), from: .server)
                if !batched { collect(server.advance(to: now), from: .server) }
            }
            if !forServer.isEmpty { collect(server.advance(to: now), from: .server) }
            let forClient = toClient
            toClient = []
            for segment in forClient {
                collect(client.receive(try segment.roundTripped(), at: now), from: .client)
                if !batched { collect(client.advance(to: now), from: .client) }
            }
            if !forClient.isEmpty { collect(client.advance(to: now), from: .client) }
        }
    }

    mutating func run(until limit: ContinuousClock.Instant) throws {
        try deliver()
        while let next = [client.nextDeadline, server.nextDeadline].compactMap({ $0 }).min(), next <= limit {
            now = max(now, next)
            collect(client.advance(to: now), from: .client)
            collect(server.advance(to: now), from: .server)
            try deliver()
        }
        now = max(now, limit)
    }

    mutating func run(for duration: Duration) throws {
        try run(until: now + duration)
    }

    mutating func write(_ bytes: [UInt8], from side: Side) -> Int {
        switch side {
        case .client:
            let (accepted, outputs) = client.write(bytes[...], at: now)
            collect(outputs, from: .client)
            return accepted
        case .server:
            let (accepted, outputs) = server.write(bytes[...], at: now)
            collect(outputs, from: .server)
            return accepted
        }
    }

    mutating func read(_ side: Side, upTo maximumLength: Int = .max) -> [UInt8] {
        switch side {
        case .client:
            let (bytes, outputs) = client.read(upTo: maximumLength, at: now)
            collect(outputs, from: .client)
            return bytes
        case .server:
            let (bytes, outputs) = server.read(upTo: maximumLength, at: now)
            collect(outputs, from: .server)
            return bytes
        }
    }

    mutating func finishWriting(_ side: Side) {
        switch side {
        case .client: collect(client.finishWriting(at: now), from: .client)
        case .server: collect(server.finishWriting(at: now), from: .server)
        }
    }

    mutating func close(_ side: Side) {
        switch side {
        case .client: collect(client.close(at: now), from: .client)
        case .server: collect(server.close(at: now), from: .server)
        }
    }

    mutating func exchange(
        clientSends: [UInt8], serverSends: [UInt8], step: Duration = .milliseconds(5),
        timeLimit: Duration = .seconds(600)
    ) throws -> (clientReceived: [UInt8], serverReceived: [UInt8]) {
        var clientOffset = 0
        var serverOffset = 0
        var clientReceived: [UInt8] = []
        var serverReceived: [UInt8] = []
        let deadline = now + timeLimit
        while clientReceived.count < serverSends.count || serverReceived.count < clientSends.count {
            guard now < deadline else {
                throw HarnessError(
                    description: "Transfer did not finish: \(serverReceived.count)/\(clientSends.count), "
                        + "\(clientReceived.count)/\(serverSends.count)")
            }
            if clientOffset < clientSends.count {
                clientOffset += write(Array(clientSends[clientOffset...]), from: .client)
            }
            if serverOffset < serverSends.count {
                serverOffset += write(Array(serverSends[serverOffset...]), from: .server)
            }
            try deliver()
            clientReceived += read(.client)
            serverReceived += read(.server)
            try deliver()
            try run(for: step)
        }
        return (clientReceived, serverReceived)
    }
}

struct ManualPeer {
    var connection: TCPConnection
    var now: ContinuousClock.Instant
    var peerNext: SequenceNumber
    var peerWindow: UInt16 = 65_535

    static func established(
        peerISS: UInt32 = 5_000, iss: UInt32 = 70_000, maximumSegmentSize: UInt16? = 1_240,
        windowScale: UInt8? = nil, synWindow: UInt16 = 65_535, ackWindow: UInt16 = 65_535
    ) throws -> ManualPeer {
        let start = ContinuousClock.now
        let syn = TCPSegment(
            source: ConnectionHosts.client, destination: ConnectionHosts.server,
            sequenceNumber: SequenceNumber(peerISS), flags: [.syn], window: synWindow,
            maximumSegmentSize: maximumSegmentSize, windowScale: windowScale)
        let (connection, _) = try TCPConnection.accept(syn, initialSequenceNumber: SequenceNumber(iss), at: start)
        var peer = ManualPeer(connection: connection, now: start, peerNext: SequenceNumber(peerISS).advanced(by: 1))
        peer.peerWindow = ackWindow
        let outputs = peer.send(flags: [.ack])
        guard outputs.events == [.established] else {
            throw HarnessError(description: "Connection was not established: \(outputs)")
        }
        return peer
    }

    func segment(
        sequence: SequenceNumber? = nil, acknowledgment: SequenceNumber? = nil, flags: TCPSegment.Flags,
        payload: [UInt8] = [], window: UInt16? = nil
    ) -> TCPSegment {
        TCPSegment(
            source: ConnectionHosts.client, destination: ConnectionHosts.server,
            sequenceNumber: sequence ?? peerNext,
            acknowledgmentNumber: acknowledgment ?? connection.sendNext, flags: flags,
            window: window ?? peerWindow, payload: payload)
    }

    mutating func receive(_ segment: TCPSegment) -> [TCPConnection.Output] {
        connection.receive(segment, at: now) + connection.advance(to: now)
    }

    @discardableResult
    mutating func send(
        flags: TCPSegment.Flags, payload: [UInt8] = [], acknowledgment: SequenceNumber? = nil, window: UInt16? = nil
    ) -> [TCPConnection.Output] {
        let segment = segment(acknowledgment: acknowledgment, flags: flags, payload: payload, window: window)
        peerNext = peerNext.advanced(by: segment.sequenceLength)
        return receive(segment)
    }

    mutating func advance(by duration: Duration) -> [TCPConnection.Output] {
        now = now + duration
        return connection.advance(to: now)
    }
}
