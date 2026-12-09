import Foundation

public enum PairingOfferError: Error, Sendable, Equatable {
    case notAnOffer
    case invalidHost
    case invalidPort
    case invalidSecret
    case invalidExpiry
    case invalidAuthKey
    case wrappedAuthKey
}

public struct PairingOffer: Sendable {
    public let host: String
    public let port: UInt16
    public let expires: Date
    public let authKey: String?
    package let secret: [UInt8]

    static let secretLength = 32

    init(host: String, port: UInt16, expires: Date, authKey: String?, secret: [UInt8]) {
        self.host = host
        self.port = port
        self.expires = expires
        self.authKey = authKey
        self.secret = secret
    }
}

extension PairingOffer: CustomStringConvertible, CustomReflectable {
    public var description: String {
        "PairingOffer(host: \(host), port: \(port), expires: \(expires), authKey: \(redactedAuthKey), secret: <redacted>)"
    }

    public var customMirror: Mirror {
        Mirror(self, children: [
            "host": host,
            "port": port,
            "expires": expires,
            "authKey": redactedAuthKey,
            "secret": "<redacted>",
        ])
    }

    private var redactedAuthKey: String { authKey == nil ? "none" : "<redacted>" }
}
