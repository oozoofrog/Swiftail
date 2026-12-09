import Foundation
import SwiftailBase

public struct TKAInfo: Decodable, Sendable, Equatable {
    public internal(set) var head: String
    public internal(set) var disabled: Bool

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: JSONKey.self)
        head = try c.decode("Head", default: "")
        disabled = try c.decode("Disabled", default: false)
    }
}

struct TKABootstrapRequest: Encodable, Sendable {
    var version = 148
    var nodeKey: NodePublicKey
    var head: String

    private enum CodingKeys: String, CodingKey {
        case version = "Version"
        case nodeKey = "NodeKey"
        case head = "Head"
    }
}

struct TKABootstrapResponse: Decodable, Sendable {
    var genesisAUM: [UInt8]
    var disablementSecret: [UInt8]

    init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: JSONKey.self)
        genesisAUM = try c.decodeBytesIfPresent(forKey: "GenesisAUM") ?? []
        disablementSecret = try c.decodeBytesIfPresent(forKey: "DisablementSecret") ?? []
    }
}

struct TKASyncOfferRequest: Encodable, Sendable {
    var version = 148
    var nodeKey: NodePublicKey
    var head: String
    var ancestors: [String]

    private enum CodingKeys: String, CodingKey {
        case version = "Version"
        case nodeKey = "NodeKey"
        case head = "Head"
        case ancestors = "Ancestors"
    }
}

struct TKASyncOfferResponse: Decodable, Sendable {
    var head: String
    var ancestors: [String]
    var missingAUMs: [[UInt8]]

    static let maximumMissingAUMCount = 4_096

    init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: JSONKey.self)
        head = try c.decode("Head", default: "")
        ancestors = try c.decode("Ancestors", default: [])
        missingAUMs = []
        guard c.contains("MissingAUMs"), try !c.decodeNil(forKey: "MissingAUMs") else { return }
        var items = try c.nestedUnkeyedContainer(forKey: "MissingAUMs")
        guard let count = items.count, count <= Self.maximumMissingAUMCount else {
            throw DecodingError.dataCorruptedError(
                forKey: JSONKey(stringValue: "MissingAUMs") ?? "MissingAUMs",
                in: c,
                debugDescription: "MissingAUMs exceeds the count limit"
            )
        }
        missingAUMs.reserveCapacity(count)
        while !items.isAtEnd {
            guard let data = Data(base64Encoded: try items.decode(String.self)) else {
                throw DecodingError.dataCorruptedError(
                    forKey: JSONKey(stringValue: "MissingAUMs") ?? "MissingAUMs",
                    in: c,
                    debugDescription: "Expected base64"
                )
            }
            missingAUMs.append([UInt8](data))
        }
    }
}

struct TKASyncSendRequest: Encodable, Sendable {
    var version = 148
    var nodeKey: NodePublicKey
    var head: String
    var missingAUMs: [[UInt8]]
    var interactive = false

    func encode(to encoder: any Encoder) throws {
        var c = encoder.container(keyedBy: JSONKey.self)
        try c.encode(version, forKey: "Version")
        try c.encode(nodeKey, forKey: "NodeKey")
        try c.encode(head, forKey: "Head")
        try c.encode(missingAUMs.map { Data($0).base64EncodedString() }, forKey: "MissingAUMs")
        try c.encode(interactive, forKey: "Interactive")
    }
}

struct TKASyncSendResponse: Decodable, Sendable {
    var head: String

    init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: JSONKey.self)
        head = try c.decode("Head", default: "")
    }
}
