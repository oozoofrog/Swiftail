import Foundation
import Testing

import SwiftailBase
import SwiftailControl
import SwiftailEngine

func loadGoFixtureData(_ name: String) throws -> Data {
    let url = try #require(
        Bundle.module.url(forResource: name, withExtension: "json", subdirectory: "Fixtures"),
        "Expected the \(name).json resource, got none")
    return try Data(contentsOf: url)
}

struct GoFixtureNode: Sendable {
    var id: Int64
    var name: String
    var addresses: [String]
    var allowedIPs: [String]?
    var expired = false
    var keyExpiry: String?
    var reachable = false
    var capabilities: [String] = []
    var legacyCapabilities: [String] = []

    private var key: NodePublicKey { makeNodeKey(byte: UInt8(truncatingIfNeeded: id &+ 0x40)) }

    var json: String {
        func list(_ values: [String]) -> String { "[" + values.map { "\"\($0)\"" }.joined(separator: ",") + "]" }
        var text = #"{"ID":\#(id),"Name":"\#(name)","User":\#(100 + id),"Key":"\#(key)","Addresses":\#(list(addresses))"#
        if let allowedIPs { text += #","AllowedIPs":\#(list(allowedIPs))"# }
        if expired { text += #","Expired":true"# }
        if let keyExpiry { text += #","KeyExpiry":"\#(keyExpiry)""# }
        if reachable { text += #","DiscoKey":"\#(discoKeyText)","HomeDERP":1"# }
        if !capabilities.isEmpty {
            text += #","CapMap":{"# + capabilities.map { "\"\($0)\":null" }.joined(separator: ",") + "}"
        }
        if !legacyCapabilities.isEmpty { text += #","Capabilities":\#(list(legacyCapabilities))"# }
        return text + "}"
    }
}

func makeGoFixtureNetmap(
    selfNode: GoFixtureNode, peers: [GoFixtureNode], dnsConfigJSON: String?, receivedAt: Date
) throws -> Netmap {
    let dnsField = dnsConfigJSON.map { #","DNSConfig":\#($0)"# } ?? ""
    let json = #"{"Node":\#(selfNode.json),"Peers":[\#(peers.map(\.json).joined(separator: ","))]\#(dnsField)}"#
    let response = try JSONDecoder().decode(MapResponse.self, from: Data(json.utf8))
    var session = MapSession()
    return try #require(try session.apply(response, receivedAt: receivedAt).netmap, "Expected a generated netmap, got nil")
}

func parseGoFixtureDate(_ text: String) throws -> Date {
    let formatter = ISO8601DateFormatter()
    return try #require(formatter.date(from: text), "Expected an RFC 3339 time, got\(text)")
}
