import Foundation
import SwiftailIO

extension ControlClient {
    static let maximumSetDNSResponseSize = 4 << 10

    package func setDNS(name: String, value: String) async throws(ControlError) {
        guard !name.isEmpty, !value.isEmpty else { throw .invalidConfiguration("set-dns requires a nonempty name and value") }
        guard nodePublicKey?.isZero == false else { throw .connection("Cannot send set-dns before registration") }
        _ = try await withControlTimeout(timeouts.setDNS, name: "set-dns") {
            let connection = try await self.waitForConnection()
            guard let nodeKey = await self.nodePublicKey, !nodeKey.isZero else {
                throw ControlError.connection("Cannot send set-dns before registration")
            }
            return try await connection.jsonExchange(
                to: connection.jsonRequest("POST", path: "/machine/set-dns", nodeKey: nodeKey),
                body: SetDNSRequest(nodeKey: nodeKey, name: name, value: value),
                limit: Self.maximumSetDNSResponseSize,
                label: "set-dns",
                as: SetDNSResponse.self
            )
        }
    }

    private func waitForConnection() async throws(ControlError) -> ControlConnection {
        while true {
            if let activeConnection { return activeConnection }
            let (wakeups, continuation) = AsyncStream.makeStream(of: Void.self, bufferingPolicy: .bufferingNewest(1))
            let id = nextConnectionWaiter
            nextConnectionWaiter += 1
            connectionWaiters[id] = continuation
            for await _ in wakeups { break }
            connectionWaiters[id] = nil
            guard !Task.isCancelled else { throw .connection("Canceled") }
        }
    }
}
