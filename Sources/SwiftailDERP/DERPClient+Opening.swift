import CryptoKit
import Network
import SwiftailBase
import SwiftailIO

struct OpenedConnection: Sendable {
    let socket: NetworkSocket
    let connection: DERPConnection
    let events: [DERPConnection.Event]
}

extension DERPClient {
    static func open(
        servers: [DERPServer], privateKey: Curve25519.KeyAgreement.PrivateKey, isPreferred: Bool, plaintextForTests: Bool,
        interface: NWInterface?
    ) async throws -> OpenedConnection {
        let (socket, server) = try await connect(to: servers, plaintextForTests: plaintextForTests, interface: interface)
        do {
            var connection = try DERPConnection(
                privateKey: privateKey,
                host: hostHeader(for: server),
                isPreferred: isPreferred,
                clientInfoNonce: [UInt8].random(count: DERPHandshake.nonceSize)
            )
            socket.send(connection.takeOutboundBytes())
            while true {
                guard let bytes = try await socket.receive() else { throw Disconnection.closedByServer }
                let events = try connection.receive(bytes)
                socket.send(connection.takeOutboundBytes())
                if events.contains(.ready) { return OpenedConnection(socket: socket, connection: connection, events: events) }
            }
        } catch {
            socket.close()
            throw error
        }
    }

    private static func connect(
        to servers: [DERPServer], plaintextForTests: Bool, interface: NWInterface?
    ) async throws -> (NetworkSocket, DERPServer) {
        for (index, server) in servers.enumerated() {
            try Task.checkCancellation()
            var targets = server.targets
            if index < servers.count - 1 {
                do {
                    let (probe, target) = try await withTimeout(tcpTimeout) { [targets] in
                        try await dial(targets, of: server, tls: .none, interface: interface)
                    }
                    probe.close()
                    targets = [target]
                } catch {
                    continue
                }
            }
            let security = plaintextForTests ? NetworkSocket.TLS.none : tls(for: server)
            return (try await dial(targets, of: server, tls: security, interface: interface).socket, server)
        }
        throw Disconnection.noServers
    }

    private static func dial(
        _ targets: [DERPServer.Target], of server: DERPServer, tls: NetworkSocket.TLS, interface: NWInterface?
    ) async throws -> (socket: NetworkSocket, target: DERPServer.Target) {
        try await withThrowingTaskGroup(of: (socket: NetworkSocket, target: DERPServer.Target).self) { group in
            for target in targets {
                let host = switch target {
                case .hostName: server.hostName
                case .address(let address): address.description
                }
                let bound = NetworkSocket.bindableInterface(interface, forHost: host)
                group.addTask {
                    (try await NetworkSocket.connect(host: host, port: server.port, tls: tls, interface: bound), target)
                }
            }
            var firstFailure: (any Error)?
            while let result = await group.nextResult() {
                switch result {
                case .success(let winner):
                    group.cancelAll()
                    while let late = await group.nextResult() {
                        if case .success(let loser) = late { loser.socket.close() }
                    }
                    return winner
                case .failure(let failure):
                    if firstFailure == nil { firstFailure = failure }
                }
            }
            throw firstFailure ?? Disconnection.noServers
        }
    }

    private static func tls(for server: DERPServer) -> NetworkSocket.TLS {
        switch server.verification {
        case .system: .system(serverName: server.hostName)
        case .named(let certificateName): .named(serverName: server.hostName, certificateName: certificateName)
        case .pinned(let sha256Hex): .pinned(serverName: server.hostName, sha256Hex: sha256Hex)
        case .noneForTests: .insecureForTests(serverName: server.hostName)
        }
    }

    private static func hostHeader(for server: DERPServer) -> String {
        server.port == 443 ? server.hostName : "\(server.hostName):\(server.port)"
    }
}
