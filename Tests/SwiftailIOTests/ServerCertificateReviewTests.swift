import Foundation
import Testing

@testable import SwiftailIO

@Suite("Server certificate verification review")
struct ServerCertificateReviewTests {
    private typealias Fixture = ServerCertificateFixtures
    private typealias Review = ServerCertificateReviewFixtures

    private static let now = Date(timeIntervalSince1970: 1_780_272_000)
    private static let notBefore = Date(timeIntervalSince1970: 1_767_225_600)
    private static let notAfter = Date(timeIntervalSince1970: 1_798_761_600)

    private static func pinned(
        _ certificates: [[UInt8]], hash: String = Fixture.ipLeafSHA256, serverName: String = "100.64.0.1", at now: Date = now
    ) -> ServerCertificate.Failure? {
        do throws(ServerCertificate.Failure) {
            try ServerCertificate.checkPinned(certificates, sha256Hex: hash, serverName: serverName, at: now)
            return nil
        } catch {
            return error
        }
    }

    private static func named(
        _ certificates: [[UInt8]], name: String = "derp-cert.example.test", at now: Date = now
    ) -> ServerCertificate.Failure? {
        do throws(ServerCertificate.Failure) {
            try ServerCertificate.checkNamed(certificates, name: name, at: now, anchors: [Fixture.root])
            return nil
        } catch {
            return error
        }
    }

    private static func isUntrusted(_ failure: ServerCertificate.Failure?) -> Bool {
        if case .untrusted = failure { true } else { false }
    }

    @Test("Pinning requires the pinned certificate to be first (the position whose key the server proved it holds)")
    func pinnedCertificateMustBeTheHandshakeLeaf() {
        #expect(Self.pinned([Fixture.meta, Fixture.ipLeaf]) == .candidateNotLeaf)
        #expect(Self.pinned([Fixture.meta, Fixture.ipLeaf, Fixture.meta]) == .candidateNotLeaf)
        #expect(Self.pinned([Fixture.ipLeaf, Fixture.meta]) == nil)
    }

    @Test("Pinning with a certificate whose CN (VisibleString) Go does not recognize as meta")
    func visibleStringCommonNameIsNotMeta() {
        #expect(Self.pinned([Review.visibleStringMeta, Fixture.ipLeaf]) == .candidateNotLeaf)
        withKnownIssue("The Security framework reads more string types as CN than Go, so it skips a trailing certificate that Go counts (harmless)") {
            #expect(Self.pinned([Fixture.ipLeaf, Review.visibleStringMeta]) == .multipleCandidates)
        }
    }

    @Test("Pinning must not match a server name against an IP SAN when Go does not parse that name as an IP")
    func leadingZeroServerNameIsNotAnIPAddress() {
        withKnownIssue("The SSL policy parses dotted decimal with leading zeros as an IP address") {
            #expect(Self.isUntrusted(Self.pinned([Fixture.ipLeaf], serverName: "100.064.0.1")))
        }
    }

    @Test("Compares the pin verbatim. Whitespace, a prefix, or a truncated value prevents a match")
    func pinnedHashShape() {
        let hash = Fixture.ipLeafSHA256
        for wrong in [" \(hash)", "\(hash) ", "\(hash)\n", "sha256-raw:\(hash)", String(hash.dropLast()), "\(hash)0", "0x\(hash)"] {
            #expect(Self.pinned([Fixture.ipLeaf], hash: wrong) == .hashMismatch)
        }
    }

    @Test("Self-signed certificate forms accepted by Go pinning", arguments: [
        ("10-year validity period", Review.longValidityLeaf, Review.longValidityLeafSHA256),
        ("No EKU", Review.noEKULeaf, Review.noEKULeafSHA256),
        ("Ed25519 key", Review.ed25519Leaf, Review.ed25519LeafSHA256),
    ])
    func pinnedShapesGoAccepts(shape: String, certificate: [UInt8], hash: String) {
        withKnownIssue("SecTrust's SSL server policy is stricter than Go's: \(shape)") {
            #expect(Self.pinned([certificate], hash: hash, serverName: "derp1a.example.test") == nil)
        }
        #expect(Self.pinned([certificate], hash: hash, serverName: "100.64.0.1") == nil, "IP server name: \(shape)")
        #expect(Self.isUntrusted(Self.pinned([certificate], hash: hash, serverName: "100.64.0.1", at: Self.notBefore - 1)))
    }

    @Test("Pinning includes both endpoints of the validity period and excludes times 1 second outside it")
    func pinnedValidityBoundaries() {
        #expect(Self.pinned([Fixture.ipLeaf], at: Self.notBefore) == nil)
        #expect(Self.pinned([Fixture.ipLeaf], at: Self.notAfter) == nil)
        #expect(Self.isUntrusted(Self.pinned([Fixture.ipLeaf], at: Self.notBefore - 1)))
        #expect(Self.isUntrusted(Self.pinned([Fixture.ipLeaf], at: Self.notAfter + 1)))
    }

    @Test("Pinning accepts a certificate without an IP SAN when the server name is an IP literal", arguments: [
        "100.64.0.1", "fd7a:115c:a1e0::1", "[fd7a:115c:a1e0::1]", "fe80::1%en0", "::ffff:100.64.0.1",
    ])
    func pinnedIPLiteralIgnoresSubjectAlternativeNames(serverName: String) {
        #expect(Self.pinned([Fixture.dnsLeaf], hash: Fixture.dnsLeafSHA256, serverName: serverName) == nil)
    }

    @Test("Named verification fails for expired or not-yet-valid certificates")
    func namedValidity() {
        #expect(Self.named([Fixture.namedLeaf], at: Self.notAfter - 1) == nil)
        #expect(Self.isUntrusted(Self.named([Fixture.namedLeaf], at: Self.notAfter + 1)))
        #expect(Self.isUntrusted(Self.named([Fixture.namedLeaf], at: Self.notBefore - 1)))
    }

    @Test("Named verification treats only the first certificate as the leaf, so a matching certificate later in the list is rejected")
    func namedLeafIsFirst() {
        #expect(Self.isUntrusted(Self.named([Fixture.meta, Fixture.namedLeaf])))
        #expect(Self.isUntrusted(Self.named([Fixture.dnsLeaf, Fixture.namedLeaf])))
        #expect(Self.isUntrusted(Self.named([Fixture.root, Fixture.namedLeaf])))
    }

    @Test("Named verification ignores case and a trailing dot, and permits an additional root or a duplicate certificate in the list")
    func namedAccepts() {
        #expect(Self.named([Fixture.namedLeaf], name: "DERP-Cert.Example.Test") == nil)
        #expect(Self.named([Fixture.namedLeaf], name: "derp-cert.example.test.") == nil)
        #expect(Self.named([Fixture.namedLeaf, Fixture.root]) == nil)
        #expect(Self.named([Fixture.namedLeaf, Fixture.namedLeaf]) == nil)
    }

    private static let goServerNames: [(String, String)] = [
        ("", ""),
        (".", ""),
        ("..", ""),
        ("a", "a"),
        ("a.", "a"),
        ("a..", "a"),
        ("derp1a.example.test", "derp1a.example.test"),
        ("derp1a.example.test.", "derp1a.example.test"),
        ("100.64.0.1", ""),
        ("100.64.0.1.", "100.64.0.1"),
        ("[100.64.0.1]", ""),
        ("100.64.0.1%en0", ""),
        ("[100.64.0.1%en0]", ""),
        ("100.064.0.1", "100.064.0.1"),
        ("0100.64.0.1", "0100.64.0.1"),
        ("100.64.1", "100.64.1"),
        ("100.64.0.256", "100.64.0.256"),
        ("0x64.64.0.1", "0x64.64.0.1"),
        ("1681915905", "1681915905"),
        ("100.64.0.1:443", "100.64.0.1:443"),
        (" 100.64.0.1", " 100.64.0.1"),
        ("100.64.0.1 ", "100.64.0.1 "),
        ("0.0.0.0", ""),
        ("255.255.255.255", ""),
        ("::", ""),
        ("::1", ""),
        ("[::1]", ""),
        ("[::1].", "[::1]"),
        ("::1.", "::1"),
        ("fd7a:115c:a1e0::1", ""),
        ("FD7A:115C:A1E0::1", ""),
        ("[fd7a:115c:a1e0::1]", ""),
        ("[[::1]]", "[[::1]]"),
        ("[::1", "[::1"),
        ("::1]", "::1]"),
        ("fe80::1%en0", ""),
        ("[fe80::1%en0]", ""),
        ("fe80::1%", ""),
        ("fe80::1%25en0", ""),
        ("fe80::1%en0%en1", "fe80::1%en0%en1"),
        ("%en0", "%en0"),
        ("%", "%"),
        ("a%b", "a%b"),
        ("[%]", "[%]"),
        ("[", "["),
        ("]", "]"),
        ("[]", "[]"),
        ("[.]", "[.]"),
        ("::ffff:100.64.0.1", ""),
        ("::ffff:100.064.0.1", "::ffff:100.064.0.1"),
        ("::ffff:6440:1", ""),
        ("::100.64.0.1", ""),
        ("64:ff9b::100.64.0.1", ""),
        ("1:2:3:4:5:6:100.64.0.1", ""),
        ("1:2:3:4:5:6:7:100.64.0.1", "1:2:3:4:5:6:7:100.64.0.1"),
        ("1:2:3:4:5:6:7:8", ""),
        ("1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7:8:9"),
        ("1::2::3", "1::2::3"),
        (":::", ":::"),
        ("::1::", "::1::"),
        ("0:0:0:0:0:0:0:1", ""),
        ("00000::1", "00000::1"),
        ("::00001", "::00001"),
        ("::g", "::g"),
        ("1:2:3:4:5:6:7::", ""),
        ("::2:3:4:5:6:7:8", ""),
        ("1::8", ""),
        ("fe80::1%en0.", ""),
        ("[fe80::1%en0].", "[fe80::1%en0]"),
        ("100.64.0.1%", ""),
        ("[::1]%en0", "[::1]%en0"),
        ("::1%en0]", ""),
        ("\u{FF11}\u{FF10}\u{FF10}.64.0.1", "\u{FF11}\u{FF10}\u{FF10}.64.0.1"),
        ("100.64.0.1\u{0}", "100.64.0.1\u{0}"),
        ("100.64.0.1\u{0}.example.test", "100.64.0.1\u{0}.example.test"),
        ("derp%1a.example.test", "derp%1a.example.test"),
        ("::1%\u{301}", ""),
        ("[\u{301}::1]", "[\u{301}::1]"),
    ]

    private static let knownServerNameDifferences: Set<String> = ["::1%\u{301}"]

    private static func sniHostNameMatchesGo(_ input: String, _ expected: String) {
        #expect(ServerCertificate.sniHostName(input) == (expected.isEmpty ? nil : expected), "Input \(input.debugDescription)")
    }

    @Test("The SNI name matches Go hostnameInSNI")
    func sniHostNameMatchesGo() {
        for (input, expected) in Self.goServerNames where !Self.knownServerNameDifferences.contains(input) {
            Self.sniHostNameMatchesGo(input, expected)
        }
    }

    @Test("SNI name inputs that differ from Go (stricter)")
    func sniHostNameDifferences() {
        withKnownIssue("A combining character after the zone's `%` yields a name in Swiftail, unlike in Go (stricter)") {
            for (input, expected) in Self.goServerNames where Self.knownServerNameDifferences.contains(input) {
                Self.sniHostNameMatchesGo(input, expected)
            }
        }
    }
}

enum ServerCertificateReviewFixtures {
    static let longValidityLeaf = der("MIIBjzCCATagAwIBAgIRAOFFbb/j6J2vgIDZNZvRO40wCgYIKoZIzj0EAwIwHjEcMBoGA1UEAxMTZGVycDFhLmV4YW1wbGUudGVzdDAeFw0yNjAxMDEwMDAwMDBaFw0zNjAxMDEwMDAwMDBaMB4xHDAaBgNVBAMTE2RlcnAxYS5leGFtcGxlLnRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATH2STO/rQ/aTsBAg8m0I+PiQoI6MdqUxPRYH0mf4YvmSzMw0QMioyhpaTVVhOK1KUfjG4l2vawc6QHXb10iUJBo1UwUzAOBgNVHQ8BAf8EBAMCBaAwEwYDVR0lBAwwCgYIKwYBBQUHAwEwDAYDVR0TAQH/BAIwADAeBgNVHREEFzAVghNkZXJwMWEuZXhhbXBsZS50ZXN0MAoGCCqGSM49BAMCA0cAMEQCIFQSforo1haJvhAV+ACItlWZk+r9hp0JcUS6//e1FbvOAiB0/D54STV+HKEKhZb22GxycCbGXrHt9jIRrKFDcLKJ1Q==")
    static let longValidityLeafSHA256 = "04be93f33a34909781e021be60a728fe7fc31cd4d7566eaf0230b904ea8bc91e"
    static let noEKULeaf = der("MIIBfDCCASGgAwIBAgIRAKN2TC/OpFGn+1DsgWTWxQUwCgYIKoZIzj0EAwIwHjEcMBoGA1UEAxMTZGVycDFhLmV4YW1wbGUudGVzdDAeFw0yNjAxMDEwMDAwMDBaFw0yNzAxMDEwMDAwMDBaMB4xHDAaBgNVBAMTE2RlcnAxYS5leGFtcGxlLnRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQS2RaxVXO4UbeFxsjs5MMU6NCvspOoUA04rpik/+BNh7lSkLddcl00m2J0wRbFB5idtZ52Xkat2nDcCT6KcGiRo0AwPjAOBgNVHQ8BAf8EBAMCBaAwDAYDVR0TAQH/BAIwADAeBgNVHREEFzAVghNkZXJwMWEuZXhhbXBsZS50ZXN0MAoGCCqGSM49BAMCA0kAMEYCIQCVVEsAe3LF73KM0NUT6db5WrOgFVMTFs4Bw6QkYRMiYwIhANPpHykCY1tj3+bGvUm41oDCqM1ZG55M4AfpMaz1hiBi")
    static let noEKULeafSHA256 = "21a30850b6d41f14f30f33ed65623c0cddb74ee8afa15f933ea3e58507b4fbac"
    static let ed25519Leaf = der("MIIBUDCCAQKgAwIBAgIRAMM5JyrMoelVY1biBi4GBwgwBQYDK2VwMB4xHDAaBgNVBAMTE2RlcnAxYS5leGFtcGxlLnRlc3QwHhcNMjYwMTAxMDAwMDAwWhcNMjcwMTAxMDAwMDAwWjAeMRwwGgYDVQQDExNkZXJwMWEuZXhhbXBsZS50ZXN0MCowBQYDK2VwAyEAGrwtrGxcTuFBC94Z0+4HMInOYIMrureUKmx33u+Ng1yjVTBTMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAMBgNVHRMBAf8EAjAAMB4GA1UdEQQXMBWCE2RlcnAxYS5leGFtcGxlLnRlc3QwBQYDK2VwA0EAMx9VXMFbLvBI5ROHsPQeyYUmm8WBllplsQYsCcQDSdnlml+MRay6ymrh0oOaeUj2s+4DEDYQ3GmyBFAKAQ3TBg==")
    static let ed25519LeafSHA256 = "f0f10a676b31c2799429a8c1e37d2161432dd1d53fb15227c4cc56bd30a6b9c2"
    static let visibleStringMeta = der("MIIBfDCCASKgAwIBAgIRAIZYWnlcVZ9yVlv6sjK2WmkwCgYIKoZIzj0EAwIwFDESMBAGA1UEAxoJZGVycGtleTAwMB4XDTI2MDEwMTAwMDAwMFoXDTI3MDEwMTAwMDAwMFowFDESMBAGA1UEAxoJZGVycGtleTAwMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE6YdGd29edaWB0Ana83eZ+kw7ji90b150nC7mT4Jqryvn7j4tYDfYyBsczrKlsNGXo7VfmM+YhXsz2UIySck3naNVMFMwDgYDVR0PAQH/BAQDAgWgMBMGA1UdJQQMMAoGCCsGAQUFBwMBMAwGA1UdEwEB/wQCMAAwHgYDVR0RBBcwFYITZGVycDFhLmV4YW1wbGUudGVzdDAKBggqhkjOPQQDAgNIADBFAiBjyG4qTalvoGB87iV7REwl2s0Pk/B9ka0sLW870VFwogIhAOOTPaCV6xtlzJ3n3whWjvGWef6Q9mJl/pJkVS5JGVrL")

    private static func der(_ base64: String) -> [UInt8] {
        [UInt8](Data(base64Encoded: base64) ?? Data())
    }
}
