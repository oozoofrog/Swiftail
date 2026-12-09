import SwiftailBase
import SwiftailControl
import SwiftailDERP
import SwiftailMagicsock

extension DERPServer {
    static func servers(of region: DERPRegion?) -> [DERPServer] {
        region?.nodes.compactMap(DERPServer.init) ?? []
    }

    init?(_ node: DERPNode) {
        guard !node.stunOnly, !node.hostName.isEmpty else { return nil }
        guard let port = node.derpPort == 0 ? 443 : UInt16(exactly: node.derpPort) else { return nil }
        var targets: [Target] = []
        for target in [Self.target(node.ipv4, isIPv4: true), Self.target(node.ipv6, isIPv4: false)] {
            if let target, !targets.contains(target) { targets.append(target) }
        }
        guard !targets.isEmpty else { return nil }
        self.init(
            hostName: node.hostName,
            targets: targets,
            port: port,
            verification: Self.verification(of: node)
        )
    }

    private static func verification(of node: DERPNode) -> Verification {
        let pinnedPrefix = "sha256-raw:"
        if node.certName.hasPrefix(pinnedPrefix) {
            return .pinned(sha256Hex: String(node.certName.dropFirst(pinnedPrefix.count)))
        }
        if !node.certName.isEmpty, node.certName != node.hostName { return .named(node.certName) }
        return node.insecureForTests ? .noneForTests : .system
    }

    private static func target(_ text: String, isIPv4: Bool) -> Target? {
        if text.isEmpty { return .hostName }
        guard let address = IPAddress(text), address.isIPv4 == isIPv4 else { return nil }
        return .address(address)
    }
}

extension Magicsock.Region {
    static let defaultSTUNPort = 3478

    static func homeCandidates(in derpMap: DERPMap?) -> [Magicsock.Region] {
        let regions = derpMap?.regions ?? [:]
        let scores = derpMap?.homeParams?.regionScore ?? [:]
        return regions.keys.sorted().compactMap { id in
            guard let region = regions[id], !region.noMeasureNoHome,
                  region.nodes.contains(where: { DERPServer($0) != nil })
            else { return nil }
            return Magicsock.Region(id: id, stunServers: region.nodes.compactMap(stunServer), score: scores[id] ?? 0)
        }
    }

    static func stunServer(of node: DERPNode) -> IPEndpoint? {
        let portNumber = node.stunPort == 0 ? defaultSTUNPort : node.stunPort
        guard let port = UInt16(exactly: portNumber) else { return nil }
        let text = node.stunTestIP.isEmpty ? node.ipv4 : node.stunTestIP
        guard let address = IPAddress(text), address.isIPv4 else { return nil }
        return IPEndpoint(address: address, port: port)
    }
}
