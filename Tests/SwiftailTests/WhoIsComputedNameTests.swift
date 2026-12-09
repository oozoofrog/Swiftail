import SwiftailBase
import Testing
@testable import Swiftail

@Suite("computedName: Go display name rules")
struct WhoIsComputedNameTests {
    private static let suffix = "tail0001.ts.net"
    private static let key = NodePublicKey(rawValue: [UInt8](repeating: 0x22, count: 32)) ?? .zero

    private static func computedName(_ name: String, hostname: String = "", suffix: String = suffix) -> String {
        PeerIdentity.computedName(nodeName: name, hostname: hostname, key: key, magicDNSSuffix: suffix)
    }

    @Test("Suffix removal applies only at a label boundary and removes a trailing dot", arguments: [
        ("rd-phone-1a2b3c4d.tail0001.ts.net.", "rd-phone-1a2b3c4d"),
        ("rd-phone-1a2b3c4d.tail0001.ts.net", "rd-phone-1a2b3c4d"),
        ("rd-a.xtail0001.ts.net.", "rd-a.xtail0001.ts.net"),
        ("xtail0001.ts.net.", "xtail0001.ts.net"),
        ("tail0001.ts.net.", "tail0001.ts.net"),
        ("rd-shared.tail0002.ts.net.", "rd-shared.tail0002.ts.net"),
        ("a.b.tail0001.ts.net.", "a.b"),
        ("rd-a.tail0001.ts.net..", "rd-a.tail0001.ts.net."),
        (".", ""),
        ("", ""),
    ])
    func trimmingSuffix(name: String, expected: String) {
        #expect(Self.computedName(name, hostname: "", suffix: Self.suffix) == (expected.isEmpty ? Self.key.description : expected))
    }

    @Test("Suffix spelling ignores one dot at each end", arguments: [".tail0001.ts.net", "tail0001.ts.net.", ".tail0001.ts.net."])
    func suffixSpelling(suffix: String) {
        #expect(Self.computedName("rd-a.tail0001.ts.net.", suffix: suffix) == "rd-a")
    }

    @Test("Removes nothing when the suffix is empty")
    func emptySuffix() {
        #expect(Self.computedName("rd-a.tail0001.ts.net.", suffix: "") == "rd-a.tail0001.ts.net")
    }

    @Test("Uses the sanitized hostname when the name is empty", arguments: [
        ("rd-mac-1a2b3c4d", "rd-mac-1a2b3c4d"),
        ("Alice's MacBook Pro.local", "alices-macbook-pro"),
        ("host.localdomain", "host"),
        ("host.lan", "host"),
        ("host.lan.local", "host"),
        ("host.local.lan", "host-local"),
        ("--my_host@lab--", "my-host-lab"),
        ("_a b_", "a-b"),
        ("호스트a!b", "ab"),
        ("UPPER-case", "upper-case"),
        (String(repeating: "a", count: 70), String(repeating: "a", count: 63)),
        (String(repeating: "a", count: 62) + "_b", String(repeating: "a", count: 62)),
        ("...", ""),
        ("", ""),
    ])
    func sanitizedHostname(hostname: String, expected: String) {
        let computed = Self.computedName("", hostname: hostname)
        #expect(computed == (expected.isEmpty ? Self.key.description : expected))
    }

    @Test("Ignores the hostname when a name is present")
    func nameWinsOverHostname() {
        #expect(Self.computedName("rd-a.tail0001.ts.net.", hostname: "other-host") == "rd-a")
    }

    @Test("Uses the node public key text when the name and hostname are both empty")
    func nodeKeyFallback() {
        let computed = Self.computedName("", hostname: "")
        #expect(computed == "nodekey:" + String(repeating: "22", count: 32))
    }

    @Test("Keeps a name equal to the suffix itself (a local name without dots)")
    func nameEqualToSuffix() {
        #expect(Self.computedName("mac", suffix: "mac") == "mac")
    }
}
