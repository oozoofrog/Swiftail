import Foundation
import SwiftailBase
import SwiftailControl

public struct PeerIdentity: Sendable, Equatable {
    public var stableID: String
    public var name: String
    public var computedName: String
    public var loginName: String

    public init(stableID: String, name: String, computedName: String, loginName: String) {
        self.stableID = stableID
        self.name = name
        self.computedName = computedName
        self.loginName = loginName
    }
}

extension PeerIdentity {
    init?(address: IPAddress, owners: [IPAddress: Node], in netmap: Netmap) {
        let address = address.unmapped
        let peer = owners[address]
        let isLocal = netmap.selfNode.addresses.contains { $0.address == address && $0.isSingleAddress }
        guard let node = isLocal ? (peer == nil ? netmap.selfNode : nil) : peer,
              !node.stableID.isEmpty, let profile = netmap.userProfiles[node.user]
        else { return nil }
        stableID = node.stableID
        name = node.name.removingSuffix(".")
        computedName = Self.computedName(
            nodeName: node.name,
            hostname: node.hostinfo.hostname,
            key: node.key,
            magicDNSSuffix: Netmap.magicDNSSuffix(ofNodeName: netmap.selfNode.name)
        )
        loginName = profile.loginName
    }

    static func computedName(nodeName: String, hostname: String, key: NodePublicKey, magicDNSSuffix: String) -> String {
        let name = trimmingSuffix(magicDNSSuffix, from: nodeName)
        guard name.isEmpty else { return name }
        let host = sanitizedHostname(hostname)
        return host.isEmpty ? key.description : host
    }

    private static func trimmingSuffix(_ suffix: String, from name: String) -> String {
        let base = name.removingSuffix(".")
        let suffix = suffix.trimmingDots
        if !suffix.isEmpty, base.hasSuffix("." + suffix) {
            return String(base.dropLast(suffix.count + 1))
        }
        return base
    }

    private static func sanitizedHostname(_ hostname: String) -> String {
        sanitizedLabel(hostname.removingSuffix(".local").removingSuffix(".localdomain").removingSuffix(".lan"))
    }

    private static func sanitizedLabel(_ label: String) -> String {
        let bytes = Array(label.utf8)
        var start = 0
        var end = min(bytes.count, 63)
        while start < end, !bytes[start].isASCIIAlphanumeric { start += 1 }
        while start < end, !bytes[end - 1].isASCIIAlphanumeric { end -= 1 }

        var result: [UInt8] = []
        for index in start..<end {
            let byte = bytes[index]
            if index != start && index != end - 1 && " .@_".utf8.contains(byte) {
                result.append(UInt8(ascii: "-"))
            } else if byte.isASCIIAlphanumeric || byte == UInt8(ascii: "-") {
                result.append(byte.asciiLowercased)
            }
        }
        return String(decoding: result, as: UTF8.self)
    }
}

extension Netmap {
    var trimmedSelfName: String? {
        let trimmed = selfNode.name.removingSuffix(".")
        return trimmed.isEmpty ? nil : trimmed
    }

    func address(ofHost host: String) -> IPAddress? {
        if let address = IPAddress(host) { return address }
        let wanted = host.removingSuffix(".").lowercased()
        guard !wanted.isEmpty else { return nil }
        let suffix = Netmap.magicDNSSuffix(ofNodeName: selfNode.name).trimmingDots

        var match: Node?
        for node in [selfNode] + peers.sorted(by: { $0.id < $1.id }) where !node.name.isEmpty {
            let name = node.name.removingSuffix(".").lowercased()
            if name == wanted || (!suffix.isEmpty && name.hasSuffix("." + suffix) && name.count > suffix.count + 1 && String(name.dropLast(suffix.count + 1)) == wanted) {
                match = node
            }
        }
        guard let addresses = match?.addresses.map(\.address) else { return nil }
        return addresses.first(where: \.isIPv4) ?? addresses.first
    }
}

extension TailnetNode {
    public func whoIs(_ address: IPAddress) -> PeerIdentity? {
        lastNetmap.flatMap { PeerIdentity(address: address, owners: addressOwners, in: $0) }
    }
}

extension String {
    func removingSuffix(_ suffix: String) -> String {
        hasSuffix(suffix) ? String(dropLast(suffix.count)) : self
    }

    var trimmingDots: String {
        String(drop { $0 == "." }.reversed().drop { $0 == "." }.reversed())
    }
}

private extension UInt8 {
    var isASCIIAlphanumeric: Bool {
        (UInt8(ascii: "A")...UInt8(ascii: "Z")).contains(self)
            || (UInt8(ascii: "a")...UInt8(ascii: "z")).contains(self)
            || (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(self)
    }
}
