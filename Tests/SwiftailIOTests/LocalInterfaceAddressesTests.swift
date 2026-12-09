import Testing

import SwiftailBase

@testable import SwiftailIO

@Suite("Interface addresses")
struct LocalInterfaceAddressesTests {
    private typealias Interface = LocalInterfaceAddresses.Interface

    private static func address(_ text: String) -> IPAddress { IPAddress(text)! }

    private static func interface(
        _ name: String,
        up: Bool = true,
        loopback: Bool = false,
        _ addresses: String...
    ) -> Interface {
        Interface(name: name, isUp: up, isLoopback: loopback, addresses: addresses.map(address))
    }

    private static func texts(_ addresses: [IPAddress]) -> [String] { addresses.map(\.description) }

    @Test("Separates regular and loopback addresses and returns each in ascending order")
    func splitsAndSorts() {
        let result = LocalInterfaceAddresses.select(from: [
            Self.interface("lo0", loopback: true, "127.0.0.1"),
            Self.interface("en0", "192.168.1.20", "10.0.0.7"),
            Self.interface("en1", "172.16.0.2"),
        ])
        #expect(Self.texts(result.regular) == ["10.0.0.7", "172.16.0.2", "192.168.1.20"])
        #expect(Self.texts(result.loopback) == ["127.0.0.1"])
    }

    @Test("Sorts addresses numerically rather than lexicographically")
    func sortsNumerically() {
        let result = LocalInterfaceAddresses.select(from: [Self.interface("en0", "10.0.0.9", "10.0.0.10", "9.9.9.9", "100.1.1.1")])
        #expect(Self.texts(result.regular) == ["9.9.9.9", "10.0.0.9", "10.0.0.10", "100.1.1.1"])
    }

    @Test("Skips interfaces that are down")
    func skipsDownInterfaces() {
        let result = LocalInterfaceAddresses.select(from: [
            Self.interface("en0", up: false, "192.168.1.20"),
            Self.interface("lo0", up: false, loopback: true, "127.0.0.1"),
            Self.interface("en1", "10.1.1.1"),
        ])
        #expect(Self.texts(result.regular) == ["10.1.1.1"])
        #expect(result.loopback.isEmpty)
    }

    @Test("Skips ZeroTier (zt*) and NetBird (wt0)")
    func skipsProblematicInterfaces() {
        let result = LocalInterfaceAddresses.select(from: [
            Self.interface("ztabcdef", "10.147.17.5"),
            Self.interface("zt", "10.147.17.6"),
            Self.interface("wt0", "10.9.9.9"),
            Self.interface("wt1", "10.8.8.8"),
            Self.interface("en0", "10.0.0.1"),
        ])
        #expect(Self.texts(result.regular) == ["10.0.0.1", "10.8.8.8"])
    }

    @Test("Loopback interface addresses and 127/8 addresses count as loopback")
    func loopbackClassification() {
        let result = LocalInterfaceAddresses.select(from: [
            Self.interface("lo0", loopback: true, "127.0.0.1", "10.99.0.1"),
            Self.interface("en0", "127.0.0.2", "192.168.5.5"),
        ])
        #expect(Self.texts(result.regular) == ["192.168.5.5"])
        #expect(Self.texts(result.loopback) == ["10.99.0.1", "127.0.0.1", "127.0.0.2"])
    }

    @Test("Excludes Tailscale addresses (100.64.0.0/10), honoring the boundaries and the ChromeOS range exception (100.115.92.0/23)")
    func tailscaleRange() {
        let result = LocalInterfaceAddresses.select(from: [Self.interface(
            "en0",
            "100.63.255.255",
            "100.64.0.0",
            "100.100.100.100",
            "100.115.91.255",
            "100.115.92.0",
            "100.115.93.255",
            "100.115.94.0",
            "100.127.255.255",
            "100.128.0.0"
        )])
        #expect(Self.texts(result.regular) == ["100.63.255.255", "100.115.92.0", "100.115.93.255", "100.128.0.0"])
        #expect(result.loopback.isEmpty)
    }

    @Test("Uses link-local (169.254/16) addresses as regular addresses only if there are no regular addresses")
    func linkLocalFallback() {
        let only = LocalInterfaceAddresses.select(from: [Self.interface("en0", "169.254.7.7", "169.254.1.1")])
        #expect(Self.texts(only.regular) == ["169.254.1.1", "169.254.7.7"])

        let mixed = LocalInterfaceAddresses.select(from: [Self.interface("en0", "169.254.7.7"), Self.interface("en1", "192.168.0.4")])
        #expect(Self.texts(mixed.regular) == ["192.168.0.4"])

        let edge = LocalInterfaceAddresses.select(from: [Self.interface("en0", "169.253.0.1", "169.255.0.1")])
        #expect(Self.texts(edge.regular) == ["169.253.0.1", "169.255.0.1"])
    }

    @Test("Falls back to link-local when the only regular addresses are Tailscale addresses")
    func tailscaleOnlyCountsAsNoRegular() {
        let result = LocalInterfaceAddresses.select(from: [Self.interface("utun4", "100.64.0.5"), Self.interface("en0", "169.254.2.2")])
        #expect(Self.texts(result.regular) == ["169.254.2.2"])
    }

    @Test("A link-local address on a loopback interface counts as loopback")
    func loopbackInterfaceWinsOverLinkLocal() {
        let result = LocalInterfaceAddresses.select(from: [Self.interface("lo0", loopback: true, "169.254.9.9")])
        #expect(result.regular.isEmpty)
        #expect(Self.texts(result.loopback) == ["169.254.9.9"])
    }

    @Test("Empty input yields two empty results")
    func emptyInput() {
        let result = LocalInterfaceAddresses.select(from: [])
        #expect(result.regular.isEmpty)
        #expect(result.loopback.isEmpty)
    }

    @Test("Does not select IPv6 addresses")
    func ignoresIPv6() {
        let result = LocalInterfaceAddresses.select(from: [Interface(
            name: "en0",
            isUp: true,
            isLoopback: false,
            addresses: [Self.address("2001:db8::1"), Self.address("10.0.0.3")]
        )])
        #expect(Self.texts(result.regular) == ["10.0.0.3"])
    }

    @Test("Returns only the named interface's IPv4 and non-link-local IPv6 addresses in ascending order")
    func scopedToInterface() {
        let result = LocalInterfaceAddresses.select(from: [
            Self.interface("en0", "192.168.1.20"),
            Self.interface("pdp_ip0", "10.20.30.40"),
            Self.interface("pdp_ip0", "2001:db8::1"),
            Self.interface("pdp_ip0", "10.1.1.1"),
            Self.interface("awdl0", "172.16.0.2"),
        ], forInterfaceNamed: "pdp_ip0")
        #expect(Self.texts(result) == ["10.1.1.1", "10.20.30.40", "2001:db8::1"])
    }

    @Test("A scoped lookup skips IPv6 link-local (fe80::/10) and Tailscale addresses")
    func scopedSkipsLinkLocalAndTailscale() {
        let result = LocalInterfaceAddresses.select(from: [
            Self.interface(
                "pdp_ip0", "fe80::1", "febf::1", "fec0::1", "fd7a:115c:a1e0::5", "100.64.0.9", "2001:db8::2", "10.0.0.5"
            ),
        ], forInterfaceNamed: "pdp_ip0")
        #expect(Self.texts(result) == ["10.0.0.5", "2001:db8::2", "fec0::1"])
    }

    @Test("A scoped lookup uses IPv4 link-local addresses only when the interface has no regular IPv4 address")
    func scopedLinkLocalFallback() {
        let only = LocalInterfaceAddresses.select(from: [Self.interface("en0", "169.254.7.7")], forInterfaceNamed: "en0")
        #expect(Self.texts(only) == ["169.254.7.7"])

        let mixed = LocalInterfaceAddresses.select(from: [
            Self.interface("en0", "169.254.7.7", "192.168.0.4"),
            Self.interface("en1", "10.0.0.1"),
        ], forInterfaceNamed: "en0")
        #expect(Self.texts(mixed) == ["192.168.0.4"])
    }

    @Test("A scoped lookup yields nothing for a missing, down or loopback interface")
    func scopedMissingDownOrLoopback() {
        let interfaces = [
            Self.interface("en0", up: false, "192.168.1.20"),
            Self.interface("lo0", loopback: true, "127.0.0.1"),
            Self.interface("en1", "10.1.1.1"),
        ]
        #expect(LocalInterfaceAddresses.select(from: interfaces, forInterfaceNamed: "en0").isEmpty)
        #expect(LocalInterfaceAddresses.select(from: interfaces, forInterfaceNamed: "lo0").isEmpty)
        #expect(LocalInterfaceAddresses.select(from: interfaces, forInterfaceNamed: "pdp_ip0").isEmpty)
    }

    @Test("A scoped lookup deduplicates repeated addresses")
    func scopedDeduplicates() {
        let result = LocalInterfaceAddresses.select(from: [
            Self.interface("en0", "10.0.0.1", "10.0.0.1"),
            Self.interface("en0", "10.0.0.1"),
        ], forInterfaceNamed: "en0")
        #expect(Self.texts(result) == ["10.0.0.1"])
    }

    @Test("A live scoped lookup of the loopback interface returns nothing")
    func liveScopedLookup() throws {
        #expect(try LocalInterfaceAddresses.addresses(forInterfaceNamed: "lo0").isEmpty)
    }

    @Test("A live call returns loopback addresses separately without crashing")
    func currentReportsLoopback() throws {
        let result = try LocalInterfaceAddresses.current()
        #expect(result.loopback.contains(Self.address("127.0.0.1")))
        #expect(!result.regular.contains(Self.address("127.0.0.1")))
        #expect(result.regular.allSatisfy { $0.isIPv4 })
        #expect(result.regular.map(\.bytes) == result.regular.map(\.bytes).sorted { $0.lexicographicallyPrecedes($1) })
    }
}
