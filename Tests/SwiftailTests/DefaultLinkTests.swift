import SwiftailBase
import Testing
@testable import Swiftail

@Suite("Default interface change decisions")
struct DefaultLinkTests {
    private static func link(_ name: String = "en0", index: Int = 4, addresses: [String] = ["192.168.0.10"]) -> DefaultLink {
        DefaultLink(
            name: name, index: index,
            addresses: addresses.compactMap(IPAddress.init)
        )
    }

    @Test("The first interface notification triggers rebinding")
    func first() {
        #expect(Self.link().change(from: nil, tunnelName: "utun5") == .rebind)
    }

    @Test("The same interface and address trigger only a STUN refresh")
    func same() {
        #expect(Self.link().change(from: Self.link(), tunnelName: "utun5") == .restartSTUN)
    }

    @Test("An address change alone triggers rebinding")
    func addressChanged() {
        #expect(Self.link(addresses: ["192.168.0.11"]).change(from: Self.link(), tunnelName: "utun5") == .rebind)
        #expect(Self.link(addresses: []).change(from: Self.link(), tunnelName: "utun5") == .rebind)
    }

    @Test("A change on another interface leaves this link equal and only restarts STUN")
    func otherInterfaceChanged() {
        let before = Self.link("pdp_ip0", index: 9, addresses: ["10.20.30.40"])
        let after = Self.link("pdp_ip0", index: 9, addresses: ["10.20.30.40"])
        #expect(after.change(from: before, tunnelName: "utun5") == .restartSTUN)
    }

    @Test("A change to the default interface's own IPv4 or IPv6 address triggers rebinding")
    func ownAddressChanged() {
        let before = Self.link("pdp_ip0", index: 9, addresses: ["10.20.30.40", "2001:db8::1"])
        #expect(Self.link("pdp_ip0", index: 9, addresses: ["10.20.30.41", "2001:db8::1"]).change(from: before, tunnelName: "utun5") == .rebind)
        #expect(Self.link("pdp_ip0", index: 9, addresses: ["10.20.30.40", "2001:db8::2"]).change(from: before, tunnelName: "utun5") == .rebind)
        #expect(Self.link("pdp_ip0", index: 9, addresses: ["10.20.30.40"]).change(from: before, tunnelName: "utun5") == .rebind)
    }

    @Test("An interface change (name or number) triggers rebinding")
    func interfaceChanged() {
        #expect(Self.link("pdp_ip0", index: 9).change(from: Self.link(), tunnelName: "utun5") == .rebind)
        #expect(Self.link(index: 5).change(from: Self.link(), tunnelName: "utun5") == .rebind)
    }

    @Test("Ignores an interface with this node's utun name. The memory device applies no such filter")
    func ownTunnel() {
        #expect(Self.link("utun5", index: 20).change(from: Self.link(), tunnelName: "utun5") == .ignore)
        #expect(Self.link("utun5", index: 20).change(from: nil, tunnelName: "utun5") == .ignore)
        #expect(Self.link("utun5", index: 20).change(from: Self.link(), tunnelName: nil) == .rebind)
    }
}
