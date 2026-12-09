import Foundation
import Testing

import SwiftailBase
import SwiftailControl
import SwiftailEngine

enum SettingsFixture {
    static let selfAddresses = ["100.64.0.1/32", "fd7a:115c:a1e0::1/128"]
    static let reachable = #","DiscoKey":"\#(discoKeyText)","HomeDERP":1"#

    static func key(_ id: Int64) -> NodePublicKey {
        var bytes = [UInt8](repeating: 0x42, count: 32)
        for index in 0..<8 {
            bytes[index] = UInt8(truncatingIfNeeded: id >> (8 * (7 - index)))
        }
        return NodePublicKey(rawValue: bytes) ?? .zero
    }

    static func node(id: Int64, addresses: [String], name: String? = nil, extra: String = "") -> String {
        let addressList = addresses.map { "\"\($0)\"" }.joined(separator: ",")
        let nodeName = name ?? "node\(id).tail0001.ts.net."
        return #"{"ID":\#(id),"Name":"\#(nodeName)","User":\#(100 + id),"Key":"\#(key(id))","Addresses":[\#(addressList)]\#(extra)}"#
    }

    static func peer(id: Int64, addresses: [String], extra: String = "") -> String {
        node(id: id, addresses: addresses, extra: reachable + extra)
    }

    static func netmap(
        selfAddresses: [String] = selfAddresses, selfName: String? = nil, selfExtra: String = "",
        peers: [String] = [], dns: String? = #"{"Proxied":true}"#
    ) throws -> Netmap {
        let selfNode = node(id: 1, addresses: selfAddresses, name: selfName, extra: selfExtra)
        let dnsField = dns.map { #","DNSConfig":\#($0)"# } ?? ""
        let json = #"{"Node":\#(selfNode),"Peers":[\#(peers.joined(separator: ","))]\#(dnsField)}"#
        let response = try JSONDecoder().decode(MapResponse.self, from: Data(json.utf8))
        var session = MapSession()
        return try #require(try session.apply(response, receivedAt: wallClockStart).netmap)
    }

    static func settings(_ netmap: Netmap, mtu: Int = 1280, at now: Date = wallClockStart) throws -> TunnelNetworkSettings {
        try #require(TunnelNetworkSettings(netmap: netmap, mtu: mtu, at: now))
    }

    static func cgnatAddress(_ n: Int) -> String {
        "100.\(64 + (n >> 16)).\((n >> 8) & 0xFF).\(n & 0xFF)/32"
    }
}
