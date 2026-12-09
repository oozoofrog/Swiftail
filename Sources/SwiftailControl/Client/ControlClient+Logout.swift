import Foundation
import SwiftailBase
import SwiftailIO

extension ControlClient {
    static let logoutExpiry = Date(timeIntervalSince1970: 123)

    package func logOut() async throws(ControlError) {
        let endpoint = try ControlEndpoint(serverURL: configuration.serverURL)
        guard let identity = try identityStore.load(), let nodeKey = identity.nodePublicKey else { return }
        let request = RegisterRequest(
            nodeKey: nodeKey,
            nlKey: identity.lockPublicKey,
            expiry: Self.logoutExpiry,
            hostinfo: Hostinfo.swiftail(hostname: configuration.hostname, machineKey: identity.machinePublicKey, netInfo: nil)
        )
        guard let body = try? Self.encode(request) else { throw .connection("Could not encode the logout request as JSON") }
        let interface = networkInterface
        let response: RegisterResponse = try await withControlTimeout(timeouts.logout, name: "Logout") {
            let serverKey = try await ServerKey.fetch(for: endpoint)
            return try await ControlConnection.withConnection(
                to: endpoint, interface: interface, machineKey: identity.machineKey, serverKey: serverKey
            ) { connection in
                let reply = try await connection.response(
                    to: connection.jsonRequest("POST", path: "/machine/register", nodeKey: nodeKey),
                    body: body,
                    limit: Self.maximumRegisterResponseSize
                )
                guard reply.status == 200 else { throw ControlError.http(status: reply.status) }
                guard let decoded = try? JSONDecoder().decode(RegisterResponse.self, from: Data(reply.body)) else {
                    throw ControlError.connection("Could not parse the logout response")
                }
                return decoded
            }
        }
        guard response.error.isEmpty else {
            throw .registrationRejected(Self.rejectionMessage(response.error, authKey: configuration.authKey))
        }
    }
}
