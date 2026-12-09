import SwiftailBase

struct SetDNSRequest: Encodable, Sendable {
    var version = 148
    var nodeKey: NodePublicKey
    var name: String
    var type = "TXT"
    var value: String

    private enum CodingKeys: String, CodingKey {
        case version = "Version"
        case nodeKey = "NodeKey"
        case name = "Name"
        case type = "Type"
        case value = "Value"
    }
}

struct SetDNSResponse: Decodable {
    init(from decoder: any Decoder) throws {
        _ = try decoder.container(keyedBy: JSONKey.self)
    }
}
