import Foundation
import Network
import Synchronization

package final class NetworkSocket: Sendable {
    private static let maximumReadSize = 256 << 10

    let connection: NWConnection
    private let closesOnCancel: Bool
    private let receivedEnd = Mutex(false)

    private init(connection: NWConnection, closesOnCancel: Bool) {
        self.connection = connection
        self.closesOnCancel = closesOnCancel
    }

    deinit {
        connection.cancel()
    }

    package static func connect(
        host: String, port: UInt16, tls: TLS, interface: NWInterface? = nil
    ) async throws(SocketError) -> NetworkSocket {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else { throw .connectFailed("Invalid port") }
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        tcp.connectionTimeout = 10
        let parameters = NWParameters(tls: tls.options, tcp: tcp)
        parameters.requiredInterface = interface
        return try await open(NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: parameters), closesOnCancel: true)
    }

    package static func connectLoopback(port: UInt16) async throws(SocketError) -> NetworkSocket {
        guard port != 0, let nwPort = NWEndpoint.Port(rawValue: port) else { throw .connectFailed("Invalid port") }
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        let connection = NWConnection(host: .ipv4(.loopback), port: nwPort, using: NWParameters(tls: nil, tcp: tcp))
        return try await open(connection, closesOnCancel: false)
    }

    static func open(_ connection: NWConnection, closesOnCancel: Bool) async throws(SocketError) -> NetworkSocket {
        let socket = NetworkSocket(connection: connection, closesOnCancel: closesOnCancel)
        do {
            try await ResumeOnce<Void>.run { once in
                once.resume(with: .failure(SocketError.connectFailed("Connection canceled")))
                connection.cancel()
            } start: { once in
                connection.stateUpdateHandler = { state in
                    switch state {
                    case .ready:
                        once.resume(with: .success(()))
                    case .waiting(let error), .failed(let error):
                        once.resume(with: .failure(SocketError.connectFailed("Could not connect: \(error)")))
                    case .cancelled:
                        once.resume(with: .failure(SocketError.connectFailed("Connection canceled")))
                    default:
                        break
                    }
                }
                connection.start(queue: DispatchQueue(label: "Swiftail.NetworkSocket"))
            }
        } catch {
            connection.cancel()
            throw error as? SocketError ?? .connectFailed("Could not connect")
        }
        return socket
    }

    package static func bindableInterface(_ interface: NWInterface?, forHost host: String) -> NWInterface? {
        isLoopback(host: host) ? nil : interface
    }

    static func isLoopback(host: String) -> Bool {
        let name = host.lowercased()
        if ["localhost", "localhost6", "ip6-loopback", "ip6-localhost", "::1"].contains(name) { return true }
        let octets = name.split(separator: ".", omittingEmptySubsequences: false)
        return octets.count == 4 && octets[0] == "127" && octets.allSatisfy { UInt8($0) != nil }
    }

    package var localPort: UInt16? {
        guard case .hostPort(_, let port)? = connection.currentPath?.localEndpoint else { return nil }
        return port.rawValue
    }

    package func send(_ bytes: [UInt8]) {
        guard !bytes.isEmpty else { return }
        connection.send(content: Data(bytes), completion: .contentProcessed { _ in })
    }

    package func write(_ bytes: [UInt8]) async {
        await writeAccepted(bytes)
    }

    @discardableResult
    package func writeAccepted(_ bytes: [UInt8]) async -> Bool {
        guard !bytes.isEmpty else { return true }
        let connection = connection
        let closesOnCancel = closesOnCancel
        return (try? await ResumeOnce<Bool>.run { once in
            once.resume(with: .success(false))
            if closesOnCancel { connection.cancel() }
        } start: { once in
            connection.send(content: Data(bytes), completion: .contentProcessed { error in
                once.resume(with: .success(error == nil))
            })
        }) ?? false
    }

    package func receive() async throws(SocketError) -> [UInt8]? {
        guard !receivedEnd.withLock({ $0 }) else { return nil }
        let connection = connection
        let closesOnCancel = closesOnCancel
        do {
            return try await ResumeOnce<[UInt8]?>.run { once in
                once.resume(with: .failure(SocketError.readFailed("Read canceled")))
                if closesOnCancel { connection.cancel() }
            } start: { once in
                connection.receive(minimumIncompleteLength: 1, maximumLength: Self.maximumReadSize) { data, _, isComplete, error in
                    if let data, !data.isEmpty {
                        if isComplete { self.receivedEnd.withLock { $0 = true } }
                        once.resume(with: .success([UInt8](data)))
                    } else if let error {
                        once.resume(with: .failure(SocketError.readFailed("Read failed: \(error)")))
                    } else if isComplete {
                        once.resume(with: .success(nil))
                    } else {
                        once.resume(with: .success([]))
                    }
                }
            }
        } catch {
            throw error as? SocketError ?? .readFailed("Read failed")
        }
    }

    package func finishWriting() {
        connection.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .idempotent)
    }

    package func close() {
        connection.cancel()
    }

    package func abort() {
        connection.forceCancel()
    }
}

private final class ResumeOnce<Value: Sendable>: Sendable {
    private enum State {
        case empty
        case waiting(CheckedContinuation<Value, any Error>)
        case early(Result<Value, any Error>)
        case resumed
    }

    private let state = Mutex(State.empty)

    static func run(
        onCancel: @escaping @Sendable (ResumeOnce<Value>) -> Void,
        start: @escaping @Sendable (ResumeOnce<Value>) -> Void
    ) async throws -> Value {
        let once = ResumeOnce<Value>()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                guard once.install(continuation) else { return }
                start(once)
            }
        } onCancel: {
            onCancel(once)
        }
    }

    private func install(_ continuation: CheckedContinuation<Value, any Error>) -> Bool {
        let early: Result<Value, any Error>? = state.withLock { state in
            switch state {
            case .early(let result):
                state = .resumed
                return result
            case .empty:
                state = .waiting(continuation)
                return nil
            case .waiting, .resumed:
                return nil
            }
        }
        guard let early else { return true }
        continuation.resume(with: early)
        return false
    }

    func resume(with result: Result<Value, any Error>) {
        let waiting: CheckedContinuation<Value, any Error>? = state.withLock { state in
            switch state {
            case .waiting(let continuation):
                state = .resumed
                return continuation
            case .empty:
                state = .early(result)
                return nil
            case .early, .resumed:
                return nil
            }
        }
        waiting?.resume(with: result)
    }
}
