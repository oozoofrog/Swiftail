import Foundation
import Network
import Swiftail
import SwiftailBase
import Synchronization
import Testing

@testable import SwiftailPairing

final class PairingNode: Sendable {
    let node: TailnetNode
    private let run: Task<Void, any Error>

    init(directory: URL, hostname: String, controlURL: URL, authKey: String?) throws {
        let node = try TailnetNode(
            configuration: .init(stateDirectory: directory, hostname: hostname, controlURL: controlURL, authKey: authKey),
            device: .inProcess)
        run = Task { try await node.run() }
        self.node = node
    }

    @discardableResult
    func stop() async -> String? {
        run.cancel()
        if case .failure(let error) = await run.result, !(error is CancellationError) {
            return redacted(String(describing: error))
        }
        return nil
    }
}

struct PairingGate: Sendable {
    final class Registry: Sendable {
        let nodes = Mutex<[PairingNode]>([])
    }

    let tool: GoTailnet
    let controlURL: URL
    let root: URL
    let registry: Registry

    func startNode(_ label: String, hostname: String, authKey: String? = nil) throws -> PairingNode {
        let node = try PairingNode(
            directory: root.appending(path: label), hostname: hostname, controlURL: controlURL, authKey: authKey)
        registry.nodes.withLock { $0.append(node) }
        return node
    }

    func waitUntilPeers(_ first: PairingNode, _ second: PairingNode) async throws {
        try await netstackWait("Both Swift nodes appear in each other's netmaps") {
            for (node, other) in [(first, second), (second, first)] {
                let status = await node.node.status
                guard status.state == .running, let address = await other.node.status.addresses.first,
                      await node.node.whoIs(address) != nil
                else { return false }
            }
            return true
        }
    }

    func withHost(
        _ node: PairingNode, port: UInt16 = 4_747, approver: Approver,
        _ body: (PairingHost) async throws -> Void
    ) async throws {
        let host = try await PairingHost(node: node.node, port: port, storeDirectory: root.appending(path: "store")) {
            await approver.decide($0)
        }
        let serving = Task { () async -> PairingError? in
            do throws(PairingError) {
                try await host.run()
                return nil
            } catch {
                return error
            }
        }
        do {
            try await body(host)
        } catch {
            serving.cancel()
            _ = await serving.value
            throw error
        }
        serving.cancel()
        let ending = await serving.value
        #expect(ending == nil, "Canceled run() returns without throwing")
    }
}

func withPairingGate(authKey: String? = nil, _ body: (PairingGate) async throws -> Void) async throws {
    let directory = FileManager.default.temporaryDirectory.appending(path: "swiftail-m9-\(UUID().uuidString)")
    let tool = GoTailnet(temporaryDirectory: directory)
    let registry = PairingGate.Registry()
    defer {
        if FileManager.default.fileExists(atPath: directory.path) {
            do { try FileManager.default.removeItem(at: directory) }
            catch { Issue.record("Could not clean up the pairing gate state directory: \(redacted(String(describing: error)))") }
        }
    }
    func stopNodes() async -> [String] {
        var failures: [String] = []
        for node in registry.nodes.withLock({ $0 }) {
            if let failure = await node.stop() { failures.append(failure) }
        }
        return failures
    }
    do {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let ready = try await tool.start()
        if let authKey {
            _ = try await tool.command(.init(cmd: "setAuth", authKey: authKey), expecting: "auth")
        }
        let gate = PairingGate(tool: tool, controlURL: try #require(ready.controlURL), root: directory, registry: registry)
        try await body(gate)
        _ = await stopNodes()
        await tool.stop()
    } catch {
        let failures = await stopNodes()
        await tool.stop()
        var detail = redacted(String(describing: error))
        if !failures.isEmpty { detail += "\nTailnetNode.run: \(failures.joined(separator: "; "))" }
        throw GateFailure("\(detail)\n\(await tool.diagnostics())")
    }
}

final class Approver: Sendable {
    enum Answer: Sendable {
        case approve, deny
        case wait
    }

    private struct State {
        var answer = Answer.approve
        var requests: [PairingRequest] = []
        var cancelledCount = 0
    }

    private let state = Mutex(State())

    var requests: [PairingRequest] { state.withLock { $0.requests } }
    var cancelledCount: Int { state.withLock { $0.cancelledCount } }

    func set(_ answer: Answer) {
        state.withLock { $0.answer = answer }
    }

    func decide(_ request: PairingRequest) async -> Bool {
        let answer = state.withLock { state in
            state.requests.append(request)
            return state.answer
        }
        switch answer {
        case .approve: return true
        case .deny: return false
        case .wait:
            while !Task.isCancelled { try? await Task.sleep(for: .seconds(1)) }
            state.withLock { $0.cancelledCount += 1 }
            return false
        }
    }
}

final class ConfirmationCodes: Sendable {
    private let codes = Mutex<[String]>([])
    private let arrivals: AsyncStream<Void>
    private let continuation: AsyncStream<Void>.Continuation

    init() {
        (arrivals, continuation) = AsyncStream.makeStream(of: Void.self)
    }

    var all: [String] { codes.withLock { $0 } }

    func record(_ code: String) {
        codes.withLock { $0.append(code) }
        continuation.yield()
    }

    func next() async {
        for await _ in arrivals { return }
    }
}

func pairingFailure<T>(_ body: () async throws -> T) async -> PairingError? {
    do {
        _ = try await body()
        return nil
    } catch let error as PairingError {
        return error
    } catch {
        Issue.record("Unexpected error type in place of PairingError: \(redacted(String(describing: error)))")
        return nil
    }
}

actor LoopbackPairingHost {
    struct Served: Sendable {
        var confirmationCode: String?
        var saved: PairedPeer?
        var ending: PairingHostMachine.Ending?
        var receivedByteCount = 0
    }

    static let joinerIdentity = PeerIdentity(
        stableID: "nEXAMPLEJOINER", name: "rd-phone-5e6f7a8b.tail0001.ts.net", computedName: "rd-phone-5e6f7a8b",
        loginName: "alice@example.com")
    static let hostIdentity = PeerIdentity(
        stableID: "nEXAMPLEHOST", name: "rd-mac-1a2b3c4d.tail0001.ts.net", computedName: "rd-mac-1a2b3c4d",
        loginName: "alice@example.com")

    nonisolated let port: UInt16
    private let listener: NWListener
    private let accepted: AsyncStream<NWConnection>
    private var machine = PairingHostMachine()
    private var nextID: PairingHostMachine.SessionID = 0

    private init(listener: NWListener, port: UInt16, accepted: AsyncStream<NWConnection>) {
        self.listener = listener
        self.port = port
        self.accepted = accepted
    }

    static func start() async throws -> LoopbackPairingHost {
        let parameters = NWParameters(tls: nil, tcp: NWProtocolTCP.Options())
        parameters.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)
        let listener = try NWListener(using: parameters)
        let (accepted, sink) = AsyncStream.makeStream(of: NWConnection.self)
        listener.newConnectionHandler = { sink.yield($0) }
        let (ports, ready) = AsyncStream.makeStream(of: UInt16?.self)
        listener.stateUpdateHandler = { state in
            switch state {
            case .ready: ready.yield(listener.port?.rawValue)
            case .failed, .cancelled: ready.yield(nil)
            default: break
            }
        }
        listener.start(queue: DispatchQueue(label: "test.pairing.listener"))
        var port: UInt16?
        for await value in ports {
            port = value
            break
        }
        guard let port else {
            listener.cancel()
            throw GateFailure("Could not open the loopback listener")
        }
        return LoopbackPairingHost(listener: listener, port: port, accepted: accepted)
    }

    nonisolated func close() {
        listener.cancel()
    }

    func openOffer() -> PairingOffer {
        let offer = PairingOffer(
            host: "127.0.0.1", port: port, expires: Date().addingTimeInterval(300), authKey: nil,
            secret: PairingRandom.bytes(32))
        machine.open(offer)
        return offer
    }

    var hasOpenOffer: Bool { machine.hasOpenOffer }

    func serveNext(approving: Bool) async throws -> Served {
        var connection: NWConnection?
        for await next in accepted {
            connection = next
            break
        }
        guard let connection else { throw GateFailure("The loopback listener closed") }
        let transport = SocketPairingTransport(connection)
        guard await transport.open(), let ends = transport.endpoints else {
            throw GateFailure("The accepted loopback connection did not become ready")
        }
        let id = nextID
        nextID += 1
        var served = Served()
        var actions = machine.accept(
            id, from: Self.joinerIdentity, endpoints: PairingEndpoints(joiner: ends.remote, host: ends.local),
            nonce: PairingRandom.bytes(32), at: .now)
        while true {
            while !actions.isEmpty {
                switch actions.removeFirst() {
                case .send(let bytes):
                    await transport.send(bytes)
                case .requestDecision(let request):
                    served.confirmationCode = request.confirmationCode
                    actions += machine.decided(
                        id, approved: approving, currentPeer: Self.joinerIdentity, host: Self.hostIdentity, at: Date())
                case .save(let peer):
                    served.saved = peer
                    actions += machine.saved(id, succeeded: true)
                case .finish(let ending):
                    served.ending = ending
                    await transport.close()
                    return served
                }
            }
            if let bytes = await transport.receive() {
                served.receivedByteCount += bytes.count
                actions = machine.receive(bytes, on: id, wallClock: Date(), now: .now)
            } else {
                actions = machine.connectionEnded(id)
            }
        }
    }
}
