import Foundation

enum ACMEInputRules {
    static let maximumJSONByteCount = 64 * 1024
    static let maximumCertificateChainByteCount = 256 * 1024
    static let maximumURLByteCount = 2048
    static let maximumAuthorizationCount = 8
    static let maximumTokenByteCount = 512

    static func isAcceptableURL(_ text: String) -> Bool {
        guard text.utf8.count <= maximumURLByteCount,
              let components = URLComponents(string: text),
              components.scheme?.lowercased() == "https",
              let host = components.host, !host.isEmpty,
              components.user == nil, components.password == nil,
              URL(string: text)?.absoluteString == text
        else { return false }
        return true
    }

    static func hasSameOrigin(_ text: String, as other: String) -> Bool {
        guard let a = URLComponents(string: text), let b = URLComponents(string: other) else { return false }
        return a.scheme?.lowercased() == b.scheme?.lowercased() && a.host?.lowercased() == b.host?.lowercased() && a.port == b.port
    }

    static func isAcceptableNonce(_ text: String) -> Bool { isBase64URLText(text) }

    static func isAcceptableToken(_ text: String) -> Bool { isBase64URLText(text) }

    private static func isBase64URLText(_ text: String) -> Bool {
        let bytes = text.utf8
        return (1...maximumTokenByteCount).contains(bytes.count) && bytes.allSatisfy(Base64URL.isAlphabet)
    }
}

struct ACMEDirectory: Sendable, Equatable, Decodable {
    let newNonce: String
    let newAccount: String
    let newOrder: String

    init?(body: [UInt8]) {
        guard let wire = decodeJSON(Self.self, from: body),
              [wire.newNonce, wire.newAccount, wire.newOrder].allSatisfy(ACMEInputRules.isAcceptableURL)
        else { return nil }
        self = wire
    }
}

enum ACMEAccountStatus: String, Sendable, Decodable {
    case valid, deactivated, revoked

    init?(body: [UInt8]) {
        guard let wire = decodeJSON(Wire.self, from: body) else { return nil }
        self = wire.status
    }

    private struct Wire: Decodable {
        let status: ACMEAccountStatus
    }
}

struct ACMEIdentifier: Sendable, Hashable, Decodable {
    let type: String
    let value: String
}

struct ACMEOrder: Sendable, Equatable, Decodable {
    enum Status: String, Sendable, Decodable {
        case pending, ready, processing, valid, invalid
    }

    let status: Status
    let identifiers: [ACMEIdentifier]
    let authorizations: [String]
    let finalize: String
    let certificate: String?
    let error: ProblemDocument?

    init?(body: [UInt8]) {
        guard let wire = decodeJSON(Self.self, from: body),
              wire.authorizations.count <= ACMEInputRules.maximumAuthorizationCount,
              wire.authorizations.allSatisfy(ACMEInputRules.isAcceptableURL),
              ACMEInputRules.isAcceptableURL(wire.finalize),
              wire.certificate.map(ACMEInputRules.isAcceptableURL) ?? true
        else { return nil }
        self = wire
    }
}

struct ACMEAuthorization: Sendable, Equatable {
    enum Status: String, Sendable, Decodable {
        case pending, valid, invalid, deactivated, expired, revoked
    }

    let identifier: ACMEIdentifier
    let status: Status
    let wildcard: Bool
    let challenges: [ACMEChallenge]

    init?(body: [UInt8]) {
        guard let wire = decodeJSON(Wire.self, from: body) else { return nil }
        identifier = wire.identifier
        status = wire.status
        wildcard = wire.wildcard ?? false
        challenges = wire.challenges
    }

    var dns01Challenge: ACMEChallenge? {
        challenges.first { $0.type == "dns-01" }
    }

    private struct Wire: Decodable {
        let identifier: ACMEIdentifier
        let status: Status
        let wildcard: Bool?
        let challenges: [ACMEChallenge]
    }
}

struct ACMEChallenge: Sendable, Equatable, Decodable {
    enum Status: String, Sendable {
        case pending, processing, valid, invalid
    }

    let type: String
    let url: String?
    let status: String?
    let token: String?
    let error: ProblemDocument?

    var validated: (url: String, token: String, status: Status)? {
        guard let url, ACMEInputRules.isAcceptableURL(url), let token, ACMEInputRules.isAcceptableToken(token),
              let status = status.flatMap(Status.init(rawValue:))
        else { return nil }
        return (url, token, status)
    }
}

enum ACMERequestBody {
    static let findAccount = Array(#"{"onlyReturnExisting":true}"#.utf8)
    static let createAccount = Array(#"{"termsOfServiceAgreed":true}"#.utf8)
    static let respondToChallenge = Array("{}".utf8)
    static let postAsGet: [UInt8] = []

    static func newOrder(_ domain: CertificateDomain) -> [UInt8] {
        Array(#"{"identifiers":[{"type":"dns","value":"\#(domain.name)"}]}"#.utf8)
    }

    static func finalize(_ csr: CertificateSigningRequest) -> [UInt8] {
        Array(#"{"csr":"\#(Base64URL.encode(csr.der))"}"#.utf8)
    }
}

private func decodeJSON<T: Decodable>(_ type: T.Type, from body: [UInt8]) -> T? {
    guard body.count <= ACMEInputRules.maximumJSONByteCount else { return nil }
    return try? JSONDecoder().decode(type, from: Data(body))
}
