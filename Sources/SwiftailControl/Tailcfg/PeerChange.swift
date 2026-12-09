import Foundation
import SwiftailBase

public struct PeerChange: Decodable, Sendable, Equatable {
    public internal(set) var nodeID: Int64
    public internal(set) var derpRegion: Int64
    public internal(set) var cap: Int
    public internal(set) var capMap: [String: [JSONValue]]?
    public internal(set) var endpoints: [IPEndpoint]?
    public internal(set) var key: NodePublicKey?
    public internal(set) var keySignature: [UInt8]?
    public internal(set) var discoKey: DiscoPublicKey?
    public internal(set) var online: Bool?
    public internal(set) var lastSeen: Date?
    public internal(set) var keyExpiry: Date?

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: JSONKey.self)
        nodeID = try c.decode("NodeID", default: 0)
        derpRegion = try c.decode("DERPRegion", default: 0)
        cap = try c.decode("Cap", default: 0)
        capMap = try c.decodeArrayMapIfPresent(forKey: "CapMap")
        endpoints = try c.decodeIfPresent([IPEndpoint].self, forKey: "Endpoints")
        key = try c.decodeIfPresent(NodePublicKey.self, forKey: "Key")
        keySignature = try c.decodeBytesIfPresent(forKey: "KeySignature")
        discoKey = try c.decodeIfPresent(DiscoPublicKey.self, forKey: "DiscoKey")
        online = try c.decodeIfPresent(Bool.self, forKey: "Online")
        lastSeen = try c.decodeTimeIfPresent(forKey: "LastSeen")
        keyExpiry = try c.decodeTimeIfPresent(forKey: "KeyExpiry")
    }
}
