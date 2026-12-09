import Foundation
import Network
import os
import Swiftail
import SwiftailBase

protocol PairingTransport: Sendable {
    func receive() async -> [UInt8]?
    func send(_ bytes: [UInt8]) async
    func close() async
}

struct TailnetPairingTransport: PairingTransport {
    let connection: TailnetConnection

    func receive() async -> [UInt8]? {
        try? await connection.read()
    }

    func send(_ bytes: [UInt8]) async {
        try? await connection.write(bytes)
    }

    func close() async {
        await connection.close()
    }
}

final class SocketPairingTransport: PairingTransport {
    private static let maximumReadLength = 4096
    static let log = Logger(subsystem: "Swiftail", category: "pairing")

    private let connection: NWConnection

    init(_ connection: NWConnection) {
        self.connection = connection
    }

    convenience init(host: String, port: NWEndpoint.Port, localAddresses: [SwiftailBase.IPAddress]) {
        self.init(NWConnection(host: NWEndpoint.Host(host), port: port, using: Self.parameters(for: localAddresses)))
    }

    static func parameters(for localAddresses: [SwiftailBase.IPAddress]) -> NWParameters {
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        let parameters = NWParameters(tls: nil, tcp: tcp)
        if let first = localAddresses.first, localAddresses.allSatisfy({ $0.isIPv4 == first.isIPv4 }),
           let ip = parameters.defaultProtocolStack.internetProtocol as? NWProtocolIP.Options {
            ip.version = first.isIPv4 ? .v4 : .v6
        }
        return parameters
    }

    deinit {
        connection.cancel()
    }

    func open() async -> Bool {
        let (states, continuation) = AsyncStream.makeStream(of: NWConnection.State.self)
        let connection = connection
        let queue = DispatchQueue(label: "Swiftail.Pairing")
        connection.stateUpdateHandler = { [weak connection] state in
            Self.logState(state, path: connection?.currentPath)
            continuation.yield(state)
            if case .waiting = state {
                queue.asyncAfter(deadline: .now() + .seconds(1)) { [weak connection] in connection?.restart() }
            }
        }
        connection.start(queue: queue)
        defer { connection.stateUpdateHandler = nil }
        return await Self.waitForReady(states)
    }

    static func waitForReady(_ states: AsyncStream<NWConnection.State>) async -> Bool {
        for await state in states {
            switch state {
            case .ready: return !Task.isCancelled
            case .failed, .cancelled: return false
            default: continue
            }
        }
        return false
    }

    var endpoints: (local: IPEndpoint, remote: IPEndpoint)? {
        guard let path = connection.currentPath, let local = path.localEndpoint.flatMap(Self.endpoint),
              let remote = path.remoteEndpoint.flatMap(Self.endpoint)
        else { return nil }
        return (local, remote)
    }

    func receive() async -> [UInt8]? {
        let (chunks, continuation) = AsyncStream.makeStream(of: [UInt8].self)
        connection.receive(minimumIncompleteLength: 1, maximumLength: Self.maximumReadLength) {
            data, _, isComplete, error in
            if let data, !data.isEmpty {
                continuation.yield(Array(data))
            } else if error == nil, !isComplete {
                continuation.yield([])
            }
            continuation.finish()
        }
        for await chunk in chunks { return chunk }
        return nil
    }

    func send(_ bytes: [UInt8]) async {
        let (processed, continuation) = AsyncStream.makeStream(of: Void.self)
        connection.send(content: Data(bytes), completion: .contentProcessed { _ in continuation.finish() })
        for await _ in processed {}
    }

    func close() async {
        connection.cancel()
    }

    private static func logState(_ state: NWConnection.State, path: NWPath?) {
        switch state {
        case .ready, .waiting, .failed:
            guard let path else {
                log.info("Pairing socket \(String(describing: state), privacy: .public), no path")
                return
            }
            let types: [NWInterface.InterfaceType] = [.other, .wifi, .cellular, .wiredEthernet, .loopback]
            let used = types.filter { path.usesInterfaceType($0) }.map { "\($0)" }.joined(separator: ",")
            let interfaces = path.availableInterfaces.map { "\($0.name)(\($0.type))" }.joined(separator: ",")
            log.info("""
                Pairing socket \(String(describing: state), privacy: .public); path \(String(describing: path.status), privacy: .public), \
                unsatisfied reason \(String(describing: path.unsatisfiedReason), privacy: .public), uses [\(used, privacy: .public)], \
                interfaces [\(interfaces, privacy: .public)], local \(String(describing: path.localEndpoint), privacy: .private), \
                remote \(String(describing: path.remoteEndpoint), privacy: .private)
                """)
        default:
            log.debug("Pairing socket \(String(describing: state), privacy: .public)")
        }
    }

    private static func endpoint(_ endpoint: NWEndpoint) -> IPEndpoint? {
        guard case .hostPort(let host, let port) = endpoint else { return nil }
        let address: SwiftailBase.IPAddress?
        switch host {
        case .ipv4(let ipv4): address = SwiftailBase.IPAddress(bytes: ipv4.rawValue)
        case .ipv6(let ipv6): address = SwiftailBase.IPAddress(bytes: ipv6.rawValue)
        default: address = nil
        }
        return address.map { IPEndpoint(address: $0, port: port.rawValue) }
    }
}
