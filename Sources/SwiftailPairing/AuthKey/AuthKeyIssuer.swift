import Foundation

public enum AuthKeyIssueError: Error, Sendable, Equatable {
    case invalidClient
    case invalidTags
    case invalidLifetime
    case invalidBaseURL
    case clientRejected
    case unauthorized
    case forbidden
    case http(status: Int)
    case invalidResponse
    case network
    case cancelled
}

public struct IssuedAuthKey: Sendable {
    public let key: String
    public let expires: Date
}

extension IssuedAuthKey: CustomStringConvertible, CustomReflectable {
    public var description: String {
        "IssuedAuthKey(key: <redacted>, expires: \(expires))"
    }

    public var customMirror: Mirror {
        Mirror(self, children: ["key": "<redacted>", "expires": expires])
    }
}

public struct AuthKeyIssuer: Sendable {
    public static let defaultBaseURL: URL = {
        guard let url = URL(string: "https://api.tailscale.com") else {
            preconditionFailure("The fixed admin API URL is valid")
        }
        return url
    }()

    private let client: TailscaleOAuthClient
    private let baseURL: URL
    private let transport: any AuthKeyTransport

    public init(client: TailscaleOAuthClient, baseURL: URL = AuthKeyIssuer.defaultBaseURL) throws(AuthKeyIssueError) {
        try self.init(client: client, baseURL: baseURL, transport: URLSessionAuthKeyTransport())
    }

    init(client: TailscaleOAuthClient, baseURL: URL, transport: any AuthKeyTransport) throws(AuthKeyIssueError) {
        try client.validate()
        guard Self.isAllowed(baseURL) else { throw .invalidBaseURL }
        self.client = client
        self.baseURL = baseURL
        self.transport = transport
    }

    public func issue(lifetime: Duration) async throws(AuthKeyIssueError) -> IssuedAuthKey {
        let expirySeconds = try AuthKeyExchange.expirySeconds(for: lifetime)
        let token = try await accessToken()
        let request = AuthKeyExchange.keyRequest(baseURL: baseURL, token: token, tags: client.tags, expirySeconds: expirySeconds)
        return try AuthKeyExchange.issuedKey(from: await transport.send(request))
    }

    private func accessToken() async throws(AuthKeyIssueError) -> String {
        do throws(AuthKeyIssueError) {
            return try await fetchAccessToken(.header)
        } catch .cancelled {
            throw .cancelled
        } catch {
            return try await fetchAccessToken(.parameters)
        }
    }

    private func fetchAccessToken(_ style: AuthKeyExchange.CredentialStyle) async throws(AuthKeyIssueError) -> String {
        let request = AuthKeyExchange.tokenRequest(baseURL: baseURL, client: client, style: style)
        return try AuthKeyExchange.accessToken(from: await transport.send(request))
    }

    private static func isAllowed(_ url: URL) -> Bool {
        guard let host = url.host(), !host.isEmpty, url.user() == nil, url.password() == nil,
              url.query() == nil, url.fragment() == nil
        else { return false }
        switch url.scheme?.lowercased() {
        case "https": return true
        case "http": return ["127.0.0.1", "::1", "localhost"].contains(host.lowercased())
        default: return false
        }
    }
}

extension AuthKeyIssuer: CustomStringConvertible, CustomReflectable {
    public var description: String {
        "AuthKeyIssuer(client: \(client), baseURL: \(baseURL))"
    }

    public var customMirror: Mirror {
        Mirror(self, children: ["client": client, "baseURL": baseURL])
    }
}
