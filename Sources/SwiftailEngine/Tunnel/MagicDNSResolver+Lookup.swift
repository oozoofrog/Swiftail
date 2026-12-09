import SwiftailBase
import SwiftailControl

extension MagicDNSResolver {
    struct HostRecord: Sendable {
        let key: DNSMessage.Name
        let name: DNSMessage.Name
        var addresses: [IPAddress]
    }

    static let fourToSixPrefix: [UInt8] = [0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0xab, 0x12, 0x48, 0x43, 0xcd, 0x96, 0x62]

    static func hostRecords(from records: [DNSRecord]) -> [HostRecord] {
        var hosts: [HostRecord] = []
        for record in records {
            guard let address = record.addressValue, let name = DNSMessage.Name(record.name) else { continue }
            let key = name.lowercased()
            if let index = hosts.firstIndex(where: { $0.key == key }) {
                hosts[index].addresses.append(address)
            } else {
                hosts.append(HostRecord(key: key, name: name, addresses: [address]))
            }
        }
        return hosts
    }

    func addresses(for name: DNSMessage.Name) -> [IPAddress]? {
        if let host = hosts.first(where: { $0.key == name }) { return host.addresses }
        guard let netmap, let node = node(named: name, in: netmap), !node.addresses.isEmpty else { return nil }
        return Self.answerAddresses(of: node, in: netmap)
    }

    func name(for address: IPAddress) -> DNSMessage.Name? {
        if ServiceIP.contains(address) { return Self.symbolicName }
        if let host = hosts.first(where: { $0.addresses.contains(address) }) { return host.name }
        guard let netmap else { return nil }
        let owns = { (node: Node) in node.addresses.contains { $0.address == address && $0.isSingleAddress } }
        guard let node = netmap.peers.last(where: owns) ?? (owns(netmap.selfNode) ? netmap.selfNode : nil) else { return nil }
        return DNSMessage.Name(node.name)
    }

    private func node(named name: DNSMessage.Name, in netmap: Netmap) -> Node? {
        guard netmap.dnsConfig?.proxied == true || name.labels.count > 1 else { return nil }
        let dot = UInt8(ascii: ".")
        let key = Array(name.labels.joined(separator: [dot]))
        let suffix = Netmap.magicDNSSuffix(ofNodeName: netmap.selfNode.name).utf8.map(\.asciiLowercased)
        let qualifiedKey = suffix.isEmpty ? nil : key + [dot] + suffix
        let matches = { (node: Node) -> Bool in
            guard !node.name.isEmpty else { return false }
            let canonical = Self.canonicalKey(of: node.name)
            return canonical.elementsEqual(key) || qualifiedKey.map { canonical.elementsEqual($0) } == true
        }
        return netmap.peers.last(where: matches) ?? (matches(netmap.selfNode) ? netmap.selfNode : nil)
    }

    private static func answerAddresses(of node: Node, in netmap: Netmap) -> [IPAddress] {
        let selfAddresses = netmap.selfNode.addresses
        let selfIPv6Only = !selfAddresses.contains { $0.address.isIPv4 } && selfAddresses.contains { !$0.address.isIPv4 }
        let wantsAAAA = netmap.selfNode.capMap["magicdns-aaaa"] != nil
        let targetHasIPv4 = node.addresses.contains { $0.address.isIPv4 }
        return node.addresses.map(\.address).filter { address in
            selfIPv6Only ? !address.isIPv4 : address.isIPv4 || !targetHasIPv4 || wantsAAAA
        }
    }

    private static func canonicalKey(of name: String) -> some Collection<UInt8> {
        name.utf8.dropLast(name.utf8.last == UInt8(ascii: ".") ? 1 : 0).lazy.map(\.asciiLowercased)
    }

    static func address(fromReverseName name: DNSMessage.Name) -> IPAddress? {
        let labels = name.labels
        guard labels.count > 2 else { return nil }
        let zone = labels.suffix(2)
        let head = labels.dropLast(2)
        if zone.elementsEqual([Array("in-addr".utf8), Array("arpa".utf8)]) {
            let text = String(decoding: Array(head.joined(separator: [UInt8(ascii: ".")])), as: UTF8.self)
            guard let address = IPAddress(text), address.isIPv4 else { return nil }
            return IPAddress(bytes: address.bytes.reversed())
        }
        if zone.elementsEqual([Array("ip6".utf8), Array("arpa".utf8)]),
           head.count == 32, head.allSatisfy({ $0.count == 1 }),
           let bytes = [UInt8](hex: String(decoding: Array(head.reversed().joined()), as: UTF8.self)) {
            return IPAddress(bytes: bytes)
        }
        return nil
    }

    static func ipv4(from4to6 address: IPAddress) -> IPAddress? {
        guard !address.isIPv4, address.bytes.starts(with: fourToSixPrefix) else { return nil }
        return IPAddress(bytes: [100] + address.bytes.suffix(3))
    }
}
