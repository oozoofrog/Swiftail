import Network
import SwiftailBase
import Testing
@testable import SwiftailPairing

@Suite("Pairing addresses on OS sockets")
struct SocketAddressRegressionTests {
    @Test(
        "Connections in the ChromeOS VM address range are rejected as tailnet connections",
        arguments: ["100.115.92.0:4747", "100.115.93.255:4747", "[::ffff:100.115.92.1]:4747"]
    )
    func rejectsChromeOSRange(host: String) throws {
        let endpoints = try Sample.endpoints(host: host)
        #expect(!PairingEndpoints.isTailnetAddress(endpoints.host.address))
        #expect(!endpoints.isOnTailnet(localAddresses: [endpoints.joiner.address]))
    }

    @Test("Only a single-family tunnel pins the IP version, and the packet tunnel path stays eligible")
    func dialParametersAdmitTunnelPath() throws {
        let v4 = try #require(IPAddress("100.64.0.2"))
        let v6 = try #require(IPAddress("fd7a:115c:a1e0::2"))
        for (addresses, version): ([SwiftailBase.IPAddress], NWProtocolIP.Options.Version) in [
            ([v4, v4], .v4), ([v6], .v6), ([v4, v6], .any), ([v6, v4], .any)
        ] {
            let parameters = SocketPairingTransport.parameters(for: addresses)
            #expect(parameters.prohibitedInterfaceTypes?.isEmpty ?? true)
            #expect(parameters.prohibitedInterfaces?.isEmpty ?? true)
            #expect(parameters.requiredInterfaceType == .other)
            #expect(parameters.requiredInterface == nil)
            let ip = try #require(parameters.defaultProtocolStack.internetProtocol as? NWProtocolIP.Options)
            #expect(ip.version == version)
        }
    }

    @Test("Waiting preserves a dial until readiness, failure, or cancellation")
    func waitsForReadiness() async {
        for (last, ready): (NWConnection.State, Bool) in [(.ready, true), (.failed(.posix(.ECONNREFUSED)), false), (.cancelled, false)] {
            let (states, updates) = AsyncStream.makeStream(of: NWConnection.State.self)
            for state: NWConnection.State in [.preparing, .waiting(.posix(.ENETDOWN)), .preparing, .waiting(.posix(.EAGAIN)), last] {
                updates.yield(state)
            }
            updates.finish()
            #expect(await SocketPairingTransport.waitForReady(states) == ready)
        }
    }

    @Test("Canceling the caller ends a waiting socket dial without another state update")
    func cancelsWaitingDial() async {
        let (states, updates) = AsyncStream.makeStream(of: NWConnection.State.self)
        updates.yield(.waiting(.posix(.ENETDOWN)))
        let open = Task { await SocketPairingTransport.waitForReady(states) }
        open.cancel()
        #expect(await open.value == false)
        updates.finish()
    }

    @Test("A dual-stack dial accepts only an exact local address and an in-range peer")
    func checksBothAddressFamilies() throws {
        let addresses = try ["100.64.0.2", "fd7a:115c:a1e0::2"].map { try #require(IPAddress($0)) }
        for (local, remote, allowed) in [
            ("100.64.0.2:49152", "100.64.0.1:4747", true),
            ("[fd7a:115c:a1e0::2]:49152", "[fd7a:115c:a1e0::1]:4747", true),
            ("[::ffff:100.64.0.2]:49152", "[::ffff:100.64.0.1]:4747", true),
            ("[fd7a:115c:a1e0::3]:49152", "[fd7a:115c:a1e0::1]:4747", false),
            ("[fd7a:115c:a1e0::2]:49152", "[2001:db8::1]:4747", false)
        ] {
            let endpoints = try Sample.endpoints(joiner: local, host: remote)
            #expect(endpoints.isOnTailnet(localAddresses: addresses) == allowed)
        }
    }

    @Test("The public socket joiner rejects an empty or partly invalid address list before dialing",
          arguments: [[], ["100.64.0.2", "2001:db8::1"], ["::ffff:100.115.92.1"]])
    func rejectsInvalidAddresses(values: [String]) async throws {
        let addresses = try values.map { try #require(IPAddress($0)) }
        let error = await pairingError {
            try await PairingJoiner.pair(with: Sample.offer(), deviceName: "Joiner", localAddresses: addresses)
        }
        guard case .invalidConfiguration = error else {
            Issue.record("Expected invalidConfiguration")
            return
        }
    }

    @Test("A name dial reaches each supported family and sends zero bytes to an unverified peer",
          .timeLimit(.minutes(2)), arguments: [
            ("127.0.0.1", ["::ffff:100.64.0.2"]),
            ("127.0.0.1", ["100.64.0.2", "fd7a:115c:a1e0::2"]),
            ("::1", ["100.64.0.2", "fd7a:115c:a1e0::2"])
          ])
    func rejectsLoopbackWithoutSending(host: String, values: [String]) async throws {
        let addresses = try values.map { try #require(IPAddress($0)) }
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = .hostPort(host: NWEndpoint.Host(host), port: .any)
        let listener = try NWListener(using: parameters)
        defer { listener.cancel() }
        let (ports, ready) = AsyncStream.makeStream(of: UInt16.self, bufferingPolicy: .bufferingNewest(1))
        let (reads, received) = AsyncStream.makeStream(of: Int.self)
        listener.newConnectionHandler = { connection in
            connection.start(queue: .global())
            connection.receive(minimumIncompleteLength: 1, maximumLength: 1) { data, _, _, _ in
                received.yield(data?.count ?? 0)
                received.finish()
                connection.cancel()
            }
        }
        listener.stateUpdateHandler = { state in
            switch state {
            case .ready:
                if let port = listener.port { ready.yield(port.rawValue) }
                ready.finish()
            case .failed, .cancelled:
                ready.finish()
            default:
                break
            }
        }
        listener.start(queue: .global())
        var iterator = ports.makeAsyncIterator()
        let port = try #require(await iterator.next())

        let failure = await pairingError {
            try await PairingJoiner.pair(
                with: Sample.offer(host: "localhost", port: port), deviceName: "Joiner", localAddresses: addresses)
        }
        try #require(failure == .notOnTailnet)
        var read = reads.makeAsyncIterator()
        #expect(await read.next() == 0)
    }
}
