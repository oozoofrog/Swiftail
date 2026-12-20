import Network
import Swiftail
import SwiftailBase
import SwiftailIO
import Synchronization

public enum LoopbackBridgeError: Error, Sendable, Equatable {
    case unknownPeer
    case limitReached
    case loopbackUnavailable(String)
    case cancelled
}

public final class LoopbackBridge: Sendable {
    public struct Origin: Sendable, Equatable {
        public var remoteEndpoint: IPEndpoint
        public var peer: PeerIdentity
    }

    private enum LoopbackEnding { case close, reset }

    private let forwarding = Mutex(0)
    private static let chunkSize = 262_144
    private static let connectTimeout = Duration.seconds(5)
    private static let connectAttempts = 3

    private let node: TailnetNode
    let connectionLimit: Int
    let admission = LoopbackAdmissionTable()
    private let willEndLoopback: (@Sendable (LoopbackAdmissionTable.Key, LoopbackAdmissionTable.Snapshot) -> Void)?
    private let willExpect: (@Sendable (LoopbackAdmissionTable.Key, LoopbackAdmissionTable) -> Void)?

    public convenience init(node: TailnetNode) {
        self.init(node: node, connectionLimit: 256)
    }

    init(
        node: TailnetNode, connectionLimit: Int,
        willEndLoopback: (@Sendable (LoopbackAdmissionTable.Key, LoopbackAdmissionTable.Snapshot) -> Void)? = nil,
        willExpect: (@Sendable (LoopbackAdmissionTable.Key, LoopbackAdmissionTable) -> Void)? = nil
    ) {
        self.node = node
        self.connectionLimit = connectionLimit
        self.willEndLoopback = willEndLoopback
        self.willExpect = willExpect
    }

    public func makeListenerProtocolOptions() -> NWProtocolFramer.Options {
        let options = NWProtocolFramer.Options(definition: LoopbackAdmissionFramer.definition)
        options[LoopbackAdmissionFramer.tableOption] = admission
        return options
    }

    public func forward(_ connection: TailnetConnection, toLoopbackPort port: UInt16) async throws(LoopbackBridgeError) {
        guard forwarding.withLock({ count in
            guard count < connectionLimit else { return false }
            count += 1
            return true
        }) else {
            await connection.abort()
            throw .limitReached
        }
        defer { forwarding.withLock { $0 -= 1 } }

        guard let peer = await node.whoIs(connection.remoteEndpoint.address) else {
            await connection.abort()
            throw .unknownPeer
        }

        let token = LoopbackAdmissionTable.makeToken()
        let socket: NetworkSocket
        let key: LoopbackAdmissionTable.Key
        do {
            (socket, key) = try await openLoopback(
                port: port, token: token, origin: Origin(remoteEndpoint: connection.remoteEndpoint, peer: peer))
        } catch {
            await connection.abort()
            throw error
        }
        guard await socket.writeAccepted(token) else {
            endLoopback(socket, key, .reset)
            await connection.abort()
            if Task.isCancelled { throw .cancelled }
            throw .loopbackUnavailable("Could not send the token")
        }

        if await relay(connection, socket, key: key) {
            endLoopback(socket, key, .close)
            await connection.close()
        } else if Task.isCancelled {
            throw .cancelled
        }
    }

    public func origin(of connection: NWConnection) -> Origin? {
        guard case .ready = connection.state,
              case .hostPort(.ipv4(let remoteHost), let remotePort) = connection.endpoint, remoteHost == .loopback,
              case .hostPort(_, let localPort)? = connection.currentPath?.localEndpoint
        else { return nil }
        return admission.take(LoopbackAdmissionTable.Key(sourcePort: remotePort.rawValue, listenerPort: localPort.rawValue))
    }

    private func openLoopback(
        port: UInt16, token: [UInt8], origin: Origin
    ) async throws(LoopbackBridgeError) -> (NetworkSocket, LoopbackAdmissionTable.Key) {
        var refused: [NetworkSocket] = []
        defer { for socket in refused { socket.abort() } }
        for _ in 0..<Self.connectAttempts {
            let socket: NetworkSocket
            do {
                socket = try await withTimeout(Self.connectTimeout) { try await NetworkSocket.connectLoopback(port: port) }
            } catch {
                if Task.isCancelled { throw .cancelled }
                switch error {
                case SocketError.connectFailed(let message): throw .loopbackUnavailable(message)
                case is TimeoutError: throw .loopbackUnavailable("Could not connect within 5 seconds")
                default: throw .loopbackUnavailable("Could not connect")
                }
            }
            guard let sourcePort = socket.localPort else {
                socket.abort()
                throw .loopbackUnavailable("Could not read the source port")
            }
            let key = LoopbackAdmissionTable.Key(sourcePort: sourcePort, listenerPort: port)
            willExpect?(key, admission)
            if admission.expect(token, for: key, origin: origin) { return (socket, key) }
            refused.append(socket)
        }
        throw .loopbackUnavailable("Could not record the token in the table")
    }

    private func relay(_ connection: TailnetConnection, _ socket: NetworkSocket, key: LoopbackAdmissionTable.Key) async -> Bool {
        await withTaskGroup(of: Bool.self) { group in
            group.addTask { await Self.copyToLoopback(from: connection, to: socket) }
            group.addTask { await Self.copyToTailnet(from: socket, to: connection) }
            var finishedCleanly = true
            for await finished in group where !finished && finishedCleanly {
                finishedCleanly = false
                endLoopback(socket, key, .reset)
                await connection.abort()
            }
            return finishedCleanly
        }
    }

    private func endLoopback(_ socket: NetworkSocket, _ key: LoopbackAdmissionTable.Key, _ ending: LoopbackEnding) {
        admission.withdraw(key)
        willEndLoopback?(key, admission.snapshot)
        switch ending {
        case .close: socket.close()
        case .reset: socket.abort()
        }
    }

    private static func copyToLoopback(from connection: TailnetConnection, to socket: NetworkSocket) async -> Bool {
        while true {
            let chunk: [UInt8]?
            do { chunk = try await connection.read(upTo: chunkSize) } catch { return false }
            guard let chunk else {
                socket.finishWriting()
                return true
            }
            guard await socket.writeAccepted(chunk) else { return false }
        }
    }

    private static func copyToTailnet(from socket: NetworkSocket, to connection: TailnetConnection) async -> Bool {
        while true {
            let chunk: [UInt8]?
            do { chunk = try await socket.receive() } catch { return false }
            do {
                guard let chunk else {
                    try await connection.finishWriting()
                    return true
                }
                if !chunk.isEmpty { try await connection.write(chunk) }
            } catch {
                return false
            }
        }
    }
}
