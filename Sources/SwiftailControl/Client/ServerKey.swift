import Foundation
import SwiftailBase

enum ServerKey {
    static let maximumBodySize = 64 << 10

    static func fetch(for endpoint: ControlEndpoint) async throws(ControlError) -> MachinePublicKey {
        guard let url = endpoint.url(path: "/key?v=148") else {
            throw .invalidConfiguration("Could not construct the /key address from the server URL")
        }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 10)
        request.httpMethod = "GET"
        var body: [UInt8] = []
        let response: URLResponse
        do {
            let (bytes, received) = try await URLSession.shared.bytes(for: request)
            response = received
            for try await byte in bytes {
                guard body.count < maximumBodySize else { throw ControlError.connection("/key response exceeds 64KiB") }
                body.append(byte)
            }
        } catch let error as ControlError {
            throw error
        } catch {
            throw .connection("/key request failed (code \((error as NSError).code))")
        }
        guard let status = (response as? HTTPURLResponse)?.statusCode else {
            throw .connection("/key response is not HTTP")
        }
        guard status == 200 else { throw .http(status: status) }
        return try parse(body)
    }

    static func parse(_ body: [UInt8]) throws(ControlError) -> MachinePublicKey {
        guard let response = try? JSONDecoder().decode(Response.self, from: Data(body)) else {
            throw .connection("Could not parse the /key response")
        }
        guard !response.publicKey.isZero else { throw .connection("Control server is too old (missing Noise key)") }
        return response.publicKey
    }

    private struct Response: Decodable {
        var publicKey: MachinePublicKey
    }
}
