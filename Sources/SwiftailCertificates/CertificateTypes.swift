import CryptoKit
import Foundation

public struct CertificateConfiguration: Sendable {
    public static let letsEncryptDirectoryURL: URL = {
        guard let url = URL(string: "https://acme-v02.api.letsencrypt.org/directory") else {
            preconditionFailure("The fixed Let's Encrypt directory URL is valid")
        }
        return url
    }()

    public var directoryURL: URL

    public var trustAnchors: [[UInt8]]?

    public init(directoryURL: URL = CertificateConfiguration.letsEncryptDirectoryURL, trustAnchors: [[UInt8]]? = nil) {
        self.directoryURL = directoryURL
        self.trustAnchors = trustAnchors
    }
}

public enum CertificateError: Error, Sendable, Equatable {
    case invalidConfiguration(String)
    case storage(String)
    case accountKeyUnreadable
}

public enum CertificateFailure: Sendable, Equatable {
    case nodeNotRunning
    case magicDNSDisabled
    case httpsNotEnabled
    case domainNotAllowed
    case controlRejected(status: Int)
    case acme(status: Int, type: String)
    case rateLimited(retryAfter: Date?)
    case validationFailed(type: String)
    case orderFailed(type: String)
    case unexpectedResponse
    case invalidCertificate
    case network(String)
    case timedOut
}

public struct CertificateStatus: Sendable, Equatable {
    public var domain: String?
    public var notAfter: Date?
    public var lastFailure: CertificateFailure?
    public var nextAttempt: Date?

    public init(domain: String? = nil, notAfter: Date? = nil, lastFailure: CertificateFailure? = nil, nextAttempt: Date? = nil) {
        self.domain = domain
        self.notAfter = notAfter
        self.lastFailure = lastFailure
        self.nextAttempt = nextAttempt
    }
}

extension CertificateStatus: CustomStringConvertible, CustomReflectable {
    public var description: String {
        """
        CertificateStatus(notAfter: \(String(describing: notAfter)), lastFailure: \(String(describing: lastFailure)), \
        nextAttempt: \(String(describing: nextAttempt)))
        """
    }

    public var customMirror: Mirror {
        Mirror(
            self,
            children: ["notAfter": notAfter as Any, "lastFailure": lastFailure as Any, "nextAttempt": nextAttempt as Any],
            displayStyle: .struct
        )
    }
}

public struct TailnetCertificate: Sendable {
    public let domain: String
    public let chain: [[UInt8]]
    public let privateKey: P256.Signing.PrivateKey
    public let notBefore: Date
    public let notAfter: Date

    init(_ certificate: VerifiedCertificate) {
        domain = certificate.lifetime.domain.name
        chain = certificate.chain
        privateKey = certificate.privateKey
        notBefore = certificate.lifetime.notBefore
        notAfter = certificate.lifetime.notAfter
    }
}

extension TailnetCertificate: CustomStringConvertible, CustomReflectable {
    public var description: String {
        "TailnetCertificate(notBefore: \(notBefore), notAfter: \(notAfter))"
    }

    public var customMirror: Mirror {
        Mirror(self, children: ["notBefore": notBefore, "notAfter": notAfter], displayStyle: .struct)
    }
}