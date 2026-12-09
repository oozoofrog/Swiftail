import Foundation
import Network
import Synchronization
@testable import SwiftailLoopback

final class PlainLoopbackServer: Sendable {
    let port: UInt16
    private let listener: NWListener
    private let accepted: AsyncStream<NWConnection>
    private let all = Mutex<[NWConnection]>([])
    private let acceptCount: AcceptCount

    var acceptedCount: Int { acceptCount.value.withLock { $0 } }

    private final class AcceptCount: Sendable {
        let value = Mutex(0)
    }

    private init(listener: NWListener, port: UInt16, accepted: AsyncStream<NWConnection>, acceptCount: AcceptCount) {
        self.listener = listener
        self.port = port
        self.accepted = accepted
        self.acceptCount = acceptCount
    }

    static func start(admittingFor bridge: LoopbackBridge? = nil, tls: NWProtocolTLS.Options? = nil) async throws -> PlainLoopbackServer {
        let parameters = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
        parameters.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)
        if let bridge {
            parameters.defaultProtocolStack.applicationProtocols.append(bridge.makeListenerProtocolOptions())
        }
        let listener = try NWListener(using: parameters)
        let (accepted, sink) = AsyncStream.makeStream(of: NWConnection.self)
        let acceptCount = AcceptCount()
        listener.newConnectionHandler = { connection in
            acceptCount.value.withLock { $0 += 1 }
            sink.yield(connection)
        }
        let port = try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<UInt16, any Error>) in
            let once = Mutex<CheckedContinuation<UInt16, any Error>?>(continuation)
            listener.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    if let port = listener.port?.rawValue { once.withLock { $0.take() }?.resume(returning: port) }
                case .failed(let error):
                    once.withLock { $0.take() }?.resume(throwing: error)
                default:
                    break
                }
            }
            listener.start(queue: DispatchQueue(label: "test.listener"))
        }
        return PlainLoopbackServer(listener: listener, port: port, accepted: accepted, acceptCount: acceptCount)
    }

    static func unusedPort() async throws -> UInt16 {
        let server = try await start()
        server.close()
        try await Task.sleep(for: .milliseconds(50))
        return server.port
    }

    func next() async throws -> PeerConnection {
        switch await nextOutcome() {
        case .ready(let peer): return peer
        case .failed(let error): throw PeerConnection.NotReady(description: error)
        }
    }

    func nextOutcome() async -> PeerConnection.Outcome {
        guard let connection = await nextConnection() else { return .failed("The listener closed") }
        return await PeerConnection.start(connection)
    }

    func nextConnection() async -> NWConnection? {
        for await connection in accepted {
            all.withLock { $0.append(connection) }
            return connection
        }
        return nil
    }

    func discard(_ connection: NWConnection) {
        connection.cancel()
        all.withLock { $0.removeAll { $0 === connection } }
    }

    func close() {
        listener.cancel()
        all.withLock { connections in
            for connection in connections { connection.cancel() }
            connections = []
        }
    }
}

struct PeerConnection: Sendable {
    enum Received: Equatable, Sendable {
        case bytes([UInt8])
        case end([UInt8])
        case failed(received: Int, error: String)
    }

    enum Outcome: Sendable {
        case ready(PeerConnection)
        case failed(String)
    }

    struct NotReady: Error, CustomStringConvertible {
        var description: String
    }

    private final class EndSeen: Sendable {
        let value = Mutex(false)
    }

    let connection: NWConnection
    let remotePort: UInt16
    private let endSeen = EndSeen()

    static func start(_ connection: NWConnection) async -> Outcome {
        let (states, sink) = AsyncStream.makeStream(of: Outcome?.self)
        connection.stateUpdateHandler = { state in
            switch state {
            case .ready:
                guard case .hostPort(_, let port) = connection.endpoint else {
                    sink.yield(.failed("No endpoint"))
                    return
                }
                sink.yield(.ready(PeerConnection(connection: connection, remotePort: port.rawValue)))
            case .failed(let error): sink.yield(.failed("\(error)"))
            case .cancelled: sink.yield(.failed("Canceled"))
            default: break
            }
        }
        connection.start(queue: DispatchQueue(label: "test.peer"))
        return await withTaskCancellationHandler {
            for await outcome in states { if let outcome { return outcome } }
            return .failed("Canceled")
        } onCancel: {
            connection.cancel()
        }
    }

    func read() async -> Received {
        if endSeen.value.withLock({ $0 }) { return .end([]) }
        let endSeen = endSeen
        let connection = connection
        return await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<Received, Never>) in
                connection.receive(minimumIncompleteLength: 1, maximumLength: 1 << 20) { data, _, isComplete, error in
                    if let data, !data.isEmpty {
                        if isComplete { endSeen.value.withLock { $0 = true } }
                        continuation.resume(returning: .bytes([UInt8](data)))
                    } else if let error {
                        continuation.resume(returning: .failed(received: 0, error: "\(error)"))
                    } else if isComplete {
                        continuation.resume(returning: .end([]))
                    } else {
                        continuation.resume(returning: .bytes([]))
                    }
                }
            }
        } onCancel: {
            connection.cancel()
        }
    }

    func read(within duration: Duration) async -> Received? {
        let (stream, sink) = AsyncStream.makeStream(of: Received?.self)
        Task { sink.yield(await read()) }
        let timer = Task {
            try? await Task.sleep(for: duration)
            sink.yield(nil)
        }
        defer { timer.cancel() }
        for await result in stream { return result }
        return nil
    }

    func readToEnd() async -> Received {
        var received: [UInt8] = []
        while true {
            switch await read() {
            case .bytes(let bytes): received += bytes
            case .end: return .end(received)
            case .failed(_, let error): return .failed(received: received.count, error: error)
            }
        }
    }

    func send(_ bytes: [UInt8], final: Bool) async throws {
        let connection = connection
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
                connection.send(
                    content: Data(bytes), contentContext: final ? .finalMessage : .defaultMessage, isComplete: true,
                    completion: .contentProcessed { error in
                        if let error { continuation.resume(throwing: error) } else { continuation.resume() }
                    })
            }
        } onCancel: {
            connection.cancel()
        }
    }
}
