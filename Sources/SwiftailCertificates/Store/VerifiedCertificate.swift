import CryptoKit
import Foundation
import Security
import SwiftailIO

package enum CertificateTrustAnchors: Sendable, Equatable {
    case system
    case only([[UInt8]])
}

enum CertificateVerificationError: Error, Sendable, Equatable {
    case malformedChain(PEMError)
    case unparsableCertificate
    case keyMismatch
    case validityUnavailable
    case lifetimeTooShort
    case untrusted(status: Int)
}

struct VerifiedCertificate: Sendable {
    let lifetime: CertificateLifetime
    let receivedChain: [[UInt8]]
    let chain: [[UInt8]]
    let privateKey: P256.Signing.PrivateKey

    static let minimumLifetime: TimeInterval = 3600

    init(
        pemChain: [UInt8],
        maximumByteCount: Int,
        privateKey: P256.Signing.PrivateKey,
        domain: CertificateDomain,
        at now: Date,
        anchors: CertificateTrustAnchors
    ) throws(CertificateVerificationError) {
        let der: [[UInt8]]
        do {
            der = try PEM.certificateChain(from: pemChain, maximumByteCount: maximumByteCount)
        } catch {
            throw .malformedChain(error)
        }
        let facts = try Self.evaluate(der, publicKey: privateKey.publicKey, domain: domain, at: now, anchors: anchors)
        lifetime = CertificateLifetime(domain: domain, notBefore: facts.notBefore, notAfter: facts.notAfter)
        receivedChain = der
        chain = der.enumerated().filter { index, certificate in index == 0 || certificate != facts.anchor }.map(\.element)
        self.privateKey = privateKey
    }

    private struct Facts {
        var notBefore: Date
        var notAfter: Date
        var anchor: [UInt8]?
    }

    private static func evaluate(
        _ der: [[UInt8]],
        publicKey: P256.Signing.PublicKey,
        domain: CertificateDomain,
        at now: Date,
        anchors: CertificateTrustAnchors
    ) throws(CertificateVerificationError) -> Facts {
        guard let certificates = ServerCertificate.parseCertificates(der), let leaf = certificates.first else {
            throw .unparsableCertificate
        }
        guard let leafKey = SecCertificateCopyKey(leaf),
              let leafPoint = SecKeyCopyExternalRepresentation(leafKey, nil) as Data?,
              leafPoint == publicKey.x963Representation
        else { throw .keyMismatch }
        guard let notBefore = SecCertificateCopyNotValidBeforeDate(leaf) as Date?,
              let notAfter = SecCertificateCopyNotValidAfterDate(leaf) as Date?
        else { throw .validityUnavailable }
        guard notAfter.timeIntervalSince(notBefore) >= minimumLifetime else { throw .lifetimeTooShort }

        let anchorRefs: [SecCertificate]?
        switch anchors {
        case .system:
            anchorRefs = nil
        case .only(let anchorDER):
            if anchorDER.isEmpty {
                anchorRefs = []
            } else {
                guard let parsed = ServerCertificate.parseCertificates(anchorDER) else {
                    throw .untrusted(status: Int(errSecParam))
                }
                anchorRefs = parsed
            }
        }
        let evaluated: [SecCertificate]
        do {
            evaluated = try ServerCertificate.evaluate(certificates, name: domain.name, at: now, anchors: anchorRefs, fetch: false)
        } catch {
            switch error {
            case .untrusted(let status): throw .untrusted(status: status)
            default: throw .untrusted(status: Int(errSecParam))
            }
        }
        let anchor = evaluated.count > 1 ? evaluated.last.map { [UInt8](SecCertificateCopyData($0) as Data) } : nil
        return Facts(notBefore: notBefore, notAfter: notAfter, anchor: anchor)
    }
}

extension VerifiedCertificate: CustomStringConvertible, CustomReflectable {
    var description: String {
        "VerifiedCertificate(notBefore: \(lifetime.notBefore), notAfter: \(lifetime.notAfter))"
    }

    var customMirror: Mirror {
        Mirror(self, children: ["notBefore": lifetime.notBefore, "notAfter": lifetime.notAfter], displayStyle: .struct)
    }
}
