import Foundation

enum AuthKeyExchange {

    enum CredentialStyle: Sendable, CaseIterable {
        case header
        case parameters
    }

    static func tokenRequest(baseURL: URL, client: TailscaleOAuthClient, style: CredentialStyle) -> AuthKeyHTTPRequest {
        let url = endpoint(baseURL, "/api/v2/oauth/token")
        switch style {
        case .header:
            let credentials = queryEscape(client.id) + ":" + queryEscape(client.secret)
            return AuthKeyHTTPRequest(
                url: url,
                authorization: "Basic " + Data(credentials.utf8).base64EncodedString(),
                contentType: "application/x-www-form-urlencoded",
                body: Array("grant_type=client_credentials".utf8)
            )
        case .parameters:
            let form = "client_id=\(queryEscape(client.id))&client_secret=\(queryEscape(client.secret))&grant_type=client_credentials"
            return AuthKeyHTTPRequest(
                url: url, authorization: nil, contentType: "application/x-www-form-urlencoded", body: Array(form.utf8)
            )
        }
    }

    static func accessToken(from response: AuthKeyHTTPResponse) throws(AuthKeyIssueError) -> String {
        switch response.status {
        case 200..<300: break
        case 400, 401: throw .clientRejected
        default: throw .http(status: response.status)
        }
        struct Token: Decodable {
            var accessToken: String?
            var error: String?

            enum CodingKeys: String, CodingKey {
                case accessToken = "access_token"
                case error
            }
        }
        let token = try decode(Token.self, from: response.body)
        guard (token.error ?? "").isEmpty, let accessToken = token.accessToken, !accessToken.isEmpty else {
            throw .clientRejected
        }
        guard isHeaderSafe(accessToken) else { throw .invalidResponse }
        return accessToken
    }

    static func expirySeconds(for lifetime: Duration) throws(AuthKeyIssueError) -> Int64 {
        let seconds = lifetime.components.seconds
        guard seconds >= 1 else { throw .invalidLifetime }
        return seconds
    }

    static func keyRequest(baseURL: URL, token: String, tags: [String], expirySeconds: Int64) -> AuthKeyHTTPRequest {
        let body = KeyRequestBody(
            capabilities: .init(devices: .init(create: .init(reusable: false, ephemeral: false, preauthorized: true, tags: tags))),
            expirySeconds: expirySeconds
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let bytes = (try? encoder.encode(body)).map(Array.init) ?? []
        return AuthKeyHTTPRequest(
            url: endpoint(baseURL, "/api/v2/tailnet/-/keys"),
            authorization: "Bearer " + token,
            contentType: "application/json",
            body: bytes
        )
    }

    static func issuedKey(from response: AuthKeyHTTPResponse) throws(AuthKeyIssueError) -> IssuedAuthKey {
        switch response.status {
        case 200: break
        case 401: throw .unauthorized
        case 403: throw .forbidden
        default: throw .http(status: response.status)
        }
        struct Key: Decodable {
            var key: String
            var expires: String
        }
        let key = try decode(Key.self, from: response.body)
        guard key.key.hasPrefix("tskey-auth-"), isHeaderSafe(key.key), let expires = parseRFC3339(key.expires) else {
            throw .invalidResponse
        }
        return IssuedAuthKey(key: key.key, expires: expires)
    }

    private struct KeyRequestBody: Encodable {
        struct Capabilities: Encodable { var devices: Devices }
        struct Devices: Encodable { var create: Create }
        struct Create: Encodable {
            var reusable: Bool
            var ephemeral: Bool
            var preauthorized: Bool
            var tags: [String]
        }

        var capabilities: Capabilities
        var expirySeconds: Int64
    }

    private static func endpoint(_ baseURL: URL, _ path: String) -> URL {
        var base = baseURL.absoluteString
        if base.hasSuffix("/") { base.removeLast() }
        return URL(string: base + path) ?? baseURL
    }

    private static func decode<Value: Decodable>(_ type: Value.Type, from body: [UInt8]) throws(AuthKeyIssueError) -> Value {
        do {
            return try JSONDecoder().decode(type, from: Data(body))
        } catch {
            throw .invalidResponse
        }
    }

    private static func isHeaderSafe(_ value: String) -> Bool {
        !value.isEmpty && value.utf8.allSatisfy { (0x21...0x7E).contains($0) }
    }

    private static func parseRFC3339(_ value: String) -> Date? {
        (try? Date(value, strategy: .iso8601)) ?? (try? Date(value, strategy: Date.ISO8601FormatStyle(includingFractionalSeconds: true)))
    }

    static func isUnreserved(_ byte: UInt8) -> Bool {
        switch byte {
        case UInt8(ascii: "A")...UInt8(ascii: "Z"), UInt8(ascii: "a")...UInt8(ascii: "z"), UInt8(ascii: "0")...UInt8(ascii: "9"),
             UInt8(ascii: "-"), UInt8(ascii: "_"), UInt8(ascii: "."), UInt8(ascii: "~"):
            true
        default:
            false
        }
    }

    static func queryEscape(_ value: String) -> String {
        let hex = Array("0123456789ABCDEF".utf8)
        var escaped: [UInt8] = []
        for byte in value.utf8 {
            if isUnreserved(byte) {
                escaped.append(byte)
            } else if byte == UInt8(ascii: " ") {
                escaped.append(UInt8(ascii: "+"))
            } else {
                escaped += [UInt8(ascii: "%"), hex[Int(byte >> 4)], hex[Int(byte & 0x0F)]]
            }
        }
        return String(decoding: escaped, as: UTF8.self)
    }
}
