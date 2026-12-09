import CryptoKit
import Foundation
import Security
import SwiftailBase

package enum ServerCertificate {
    package enum Failure: Error, Sendable, Equatable {
        case unparsable
        case noCandidate
        case multipleCandidates
        case candidateNotLeaf
        case hashMismatch
        case untrusted(status: Int)
    }

    static let metaCommonNamePrefix = "derpkey"

    package static func checkPinned(
        _ certificates: [[UInt8]], sha256Hex: String, serverName: String, at now: Date
    ) throws(Failure) {
        let parsed = try parse(certificates)
        let candidates = parsed.filter { !isMeta($0.ref) }
        guard let candidate = candidates.first else { throw .noCandidate }
        guard candidates.count == 1 else { throw .multipleCandidates }
        guard !isMeta(parsed[0].ref) else { throw .candidateNotLeaf }
        guard Array(SHA256.hash(data: candidate.der)).hex == sha256Hex else { throw .hashMismatch }
        try evaluate([candidate.ref], name: sniHostName(serverName), at: now, anchors: [candidate.ref], fetch: false)
    }

    package static func checkNamed(
        _ certificates: [[UInt8]], name: String, at now: Date, anchors: [[UInt8]]? = nil
    ) throws(Failure) {
        let parsed = try parse(certificates)
        let anchorRefs = try anchors.map { anchors throws(Failure) in try parse(anchors).map(\.ref) }
        _ = try evaluate(parsed.map(\.ref), name: name, at: now, anchors: anchorRefs, fetch: true)
    }

    package static func sniHostName(_ name: String) -> String? {
        var host = Substring(name)
        if host.count > 1, host.first == "[", host.last == "]" { host = host.dropFirst().dropLast() }
        if let zone = host.lastIndex(of: "%"), zone > host.startIndex { host = host[..<zone] }
        if IPAddress(String(host)) != nil { return nil }
        var result = Substring(name)
        while result.last == "." { result = result.dropLast() }
        return result.isEmpty ? nil : String(result)
    }

    private static func isMeta(_ certificate: SecCertificate) -> Bool {
        var commonName: CFString?
        guard SecCertificateCopyCommonName(certificate, &commonName) == errSecSuccess, let commonName else { return false }
        return (commonName as String).hasPrefix(metaCommonNamePrefix)
    }

    package static func parseCertificates(_ der: [[UInt8]]) -> [SecCertificate]? {
        guard !der.isEmpty else { return nil }
        let refs = der.compactMap { SecCertificateCreateWithData(nil, Data($0) as CFData) }
        return refs.count == der.count ? refs : nil
    }

    package static func evaluatePinned(_ trust: SecTrust, anchors: [[UInt8]]) -> Bool {
        guard let anchorRefs = parseCertificates(anchors),
              SecTrustSetAnchorCertificates(trust, anchorRefs as CFArray) == errSecSuccess,
              SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess,
              SecTrustSetNetworkFetchAllowed(trust, false) == errSecSuccess,
              SecTrustEvaluateWithError(trust, nil)
        else { return false }
        return true
    }

    private static func parse(_ certificates: [[UInt8]]) throws(Failure) -> [(der: [UInt8], ref: SecCertificate)] {
        guard let refs = parseCertificates(certificates) else { throw .unparsable }
        return Array(zip(certificates, refs))
    }

    @discardableResult
    package static func evaluate(
        _ certificates: [SecCertificate], name: String?, at now: Date, anchors: [SecCertificate]?, fetch: Bool
    ) throws(Failure) -> [SecCertificate] {
        var created: SecTrust?
        let policy = name.map { SecPolicyCreateSSL(true, $0 as CFString) } ?? SecPolicyCreateBasicX509()
        try check(SecTrustCreateWithCertificates(certificates as CFArray, policy, &created))
        guard let trust = created else { throw .untrusted(status: Int(errSecParam)) }
        try check(SecTrustSetVerifyDate(trust, now as CFDate))
        if !fetch { try check(SecTrustSetNetworkFetchAllowed(trust, false)) }
        if let anchors {
            try check(SecTrustSetAnchorCertificates(trust, anchors as CFArray))
            try check(SecTrustSetAnchorCertificatesOnly(trust, true))
        }
        var error: CFError?
        guard SecTrustEvaluateWithError(trust, &error) else {
            throw .untrusted(status: error.map { CFErrorGetCode($0) } ?? Int(errSecNotTrusted))
        }
        return SecTrustCopyCertificateChain(trust) as? [SecCertificate] ?? []
    }

    private static func check(_ status: OSStatus) throws(Failure) {
        guard status == errSecSuccess else { throw .untrusted(status: Int(status)) }
    }
}
