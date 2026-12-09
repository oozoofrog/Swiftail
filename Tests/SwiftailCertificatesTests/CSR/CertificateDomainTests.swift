import Testing

@testable import SwiftailCertificates

@Suite("Name validation")
struct CertificateDomainTests {
    @Test("Accepted names", arguments: [
        ("rd-mac-1a2b3c4d.tail0001.ts.net", "rd-mac-1a2b3c4d.tail0001.ts.net"),
        ("rd-mac-1a2b3c4d.tail0001.ts.net.", "rd-mac-1a2b3c4d.tail0001.ts.net"),
        ("a.b", "a.b"),
        ("0.9a", "0.9a"),
        ("a--b.c-d", "a--b.c-d"),
    ])
    func accepted(input: String, name: String) throws {
        let domain = try #require(CertificateDomain(input))
        #expect(domain.name == name)
        #expect(domain.challengeRecordName == "_acme-challenge." + name)
    }

    @Test("Rejected names", arguments: [
        "", ".", "localhost", "localhost.",
        "-a.b", "a-.b", "a.-b", "a.b-",
        "a..b", ".a.b", "a.b..",
        "Rd-mac.tail0001.ts.net", "a.B",
        "_acme.a.b", "a_b.c", "*.a.b",
        "a/b.c", "a\\b.c", "a:b.c", "a\u{0}b.c", "../a.b", "a b.c",
        "é.a.b", "ａ.b",
        "100.64.0.1", "a.b.123", "0.9",
    ])
    func rejected(_ input: String) {
        #expect(CertificateDomain(input) == nil)
    }

    @Test("Accepts a 63-character label and rejects a 64-character label")
    func labelLength() {
        #expect(CertificateDomain(String(repeating: "a", count: 63) + ".b") != nil)
        #expect(CertificateDomain(String(repeating: "a", count: 64) + ".b") == nil)
    }

    private static func name(length: Int) -> String {
        let base = Array(repeating: String(repeating: "a", count: 63), count: 3).joined(separator: ".")
        let last = String(repeating: "b", count: length - base.count - 1)
        return base + "." + last
    }

    @Test("Total length: accepts 237 characters and rejects 238 characters, which exceed 253 characters after adding _acme-challenge.")
    func totalLength() {
        #expect(CertificateDomain.maximumLength == 237)
        let longest = Self.name(length: 237)
        #expect(CertificateDomain(longest)?.challengeRecordName.utf8.count == 253)
        #expect(CertificateDomain(longest + ".") != nil)
        #expect(CertificateDomain(Self.name(length: 238)) == nil)
        #expect(CertificateDomain(Self.name(length: 253)) == nil)
    }
}
