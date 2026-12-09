import Foundation
import SwiftailIO

protocol AuthKeyTransport: Sendable {
    func send(_ request: AuthKeyHTTPRequest) async throws(AuthKeyIssueError) -> AuthKeyHTTPResponse
}

struct AuthKeyHTTPRequest: Sendable, Equatable {
    var url: URL
    var authorization: String?
    var contentType: String
    var body: [UInt8]
}

struct AuthKeyHTTPResponse: Sendable, Equatable {
    var status: Int
    var body: [UInt8]
}

final class URLSessionAuthKeyTransport: AuthKeyTransport {
    static let requestTimeout: TimeInterval = 15
    static let maximumBodyByteCount = 64 * 1024

    private let session = EphemeralHTTPSession(requestTimeout: requestTimeout, maximumBodyByteCount: maximumBodyByteCount)

    func send(_ request: AuthKeyHTTPRequest) async throws(AuthKeyIssueError) -> AuthKeyHTTPResponse {
        guard !Task.isCancelled else { throw .cancelled }
        var urlRequest = URLRequest(url: request.url)
        urlRequest.httpMethod = "POST"
        if let authorization = request.authorization {
            urlRequest.setValue(authorization, forHTTPHeaderField: "Authorization")
        }
        urlRequest.setValue(request.contentType, forHTTPHeaderField: "Content-Type")
        urlRequest.httpBody = Data(request.body)

        do {
            let (http, body) = try await session.send(urlRequest)
            return AuthKeyHTTPResponse(status: http.statusCode, body: body)
        } catch {
            switch error {
            case .cancelled: throw .cancelled
            case .responseTooLarge: throw .invalidResponse
            case .timedOut, .network: throw Task.isCancelled ? .cancelled : .network
            }
        }
    }
}
