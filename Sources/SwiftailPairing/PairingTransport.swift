import Foundation
import Network
import os
import Swiftail
import SwiftailBase

/// A connection the joiner uses to exchange pairing messages. It can be an in-process node connection or an OS socket.
///
/// Does not distinguish failure kinds. The protocol only cares that the connection ended, and the state machine interprets that based on its stage.
protocol PairingTransport: Sendable {
    /// The received bytes. Returns nil if the peer closed, the connection failed, or the waiting Task was canceled.
    func receive() async -> [UInt8]?
    /// Sends bytes. The next `receive()` reports failure.
    func send(_ bytes: [UInt8]) async
    /// Closes the connection. Queued data goes out first.
    func close() async
}

/// A tailnet connection through an in-process node.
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

/// A TCP connection through an OS socket (`NWConnection`). Used by an app whose node is in a tunnel extension. The tunnel carries bytes to the tailnet.
///
/// `NWConnection` reports through callbacks. Converts each callback to a single-value stream and waits on it. Canceling the waiting Task ends the stream
/// and unblocks the wait. Late callback values are discarded (the canceled protocol closes the connection, so nothing is lost). Deallocation closes the connection.
final class SocketPairingTransport: PairingTransport {
    /// The amount read at a time. Every protocol message is smaller.
    private static let maximumReadLength = 4096
    static let log = Logger(subsystem: "Swiftail", category: "pairing")

    private let connection: NWConnection

    init(_ connection: NWConnection) {
        self.connection = connection
    }

    /// A plaintext TCP connection dialed to `host:port`. The OS resolves names (MagicDNS when the tunnel is connected).
    ///
    /// Uses only address families for which the tunnel has supplied a local address.
    convenience init(host: String, port: NWEndpoint.Port, localAddresses: [SwiftailBase.IPAddress]) {
        self.init(NWConnection(host: NWEndpoint.Host(host), port: port, using: Self.parameters(for: localAddresses)))
    }

    /// Restricts no interface types. Network.framework counts a path through a VPN as using the VPN's underlying interface
    /// (`nw_path_uses_interface_type`: "routing through a tunnel that goes over a physical interface"), so prohibiting Wi-Fi and cellular
    /// also prohibits the packet tunnel's path and the connection stays in `waiting` (contract J2, gate 13 status). Requiring `.other` is no restriction
    /// at all (`nw_parameters_get_required_interface_type` returns `other` when none is set). The joiner instead checks the ready connection's
    /// endpoints before sending anything (J2).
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

    /// Starts the connection and waits for readiness. Returns true when ready.
    ///
    /// A waiting connection can recover on a path change. Retry it after one second as well, since a
    /// listener or DNS record can become available without a path change. J1 bounds the entire dial.
    func open() async -> Bool {
        let (states, continuation) = AsyncStream.makeStream(of: NWConnection.State.self)
        let connection = connection
        let queue = DispatchQueue(label: "Swiftail.Pairing")
        connection.stateUpdateHandler = { [weak connection] state in
            Self.logState(state, path: connection?.currentPath)
            continuation.yield(state)
            if case .waiting = state {
                // Network.framework ignores restart() unless this connection is still waiting.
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

    /// The two endpoints of the ready connection (local, remote), or nil if they are not IP addresses.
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

    /// Logs a dial state change to subsystem `Swiftail`, category `pairing` (contract J2, "Diagnostics").
    ///
    /// Intermediate states go to debug. `ready`, `waiting`, and `failed` go to info with the path: its status, unsatisfied reason, the interface
    /// types it uses, and the available interfaces. State names, error codes, and interface types and names are public. Addresses stay private.
    /// No pairing secret exists at this layer.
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
