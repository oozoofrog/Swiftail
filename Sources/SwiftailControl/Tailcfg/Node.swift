import Foundation
import SwiftailBase

public struct Node: Decodable, Sendable, Equatable {
    public internal(set) var id: Int64
    public internal(set) var stableID: String
    public internal(set) var name: String
    public internal(set) var user: Int64
    public internal(set) var sharer: Int64
    public internal(set) var key: NodePublicKey
    public internal(set) var keyExpiry: Date?
    public internal(set) var keySignature: [UInt8]
    public internal(set) var machine: MachinePublicKey
    public internal(set) var discoKey: DiscoPublicKey
    public internal(set) var addresses: [IPPrefix]
    public internal(set) var allowedIPs: [IPPrefix]
    public internal(set) var endpoints: [IPEndpoint]
    public internal(set) var homeDERP: Int64
    public internal(set) var hostinfo: Hostinfo
    public internal(set) var cap: Int
    public internal(set) var tags: [String]
    public internal(set) var primaryRoutes: [IPPrefix]
    public internal(set) var lastSeen: Date?
    public internal(set) var online: Bool?
    public internal(set) var machineAuthorized: Bool
    public internal(set) var capabilities: [String]
    public internal(set) var capMap: [String: [JSONValue]]
    public internal(set) var unsignedPeerAPIOnly: Bool
    public internal(set) var expired: Bool
    public internal(set) var selfNodeV4MasqAddrForThisPeer: IPAddress?
    public internal(set) var selfNodeV6MasqAddrForThisPeer: IPAddress?
    public internal(set) var isWireGuardOnly: Bool
    public internal(set) var isJailed: Bool

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: JSONKey.self)
        id = try c.decode("ID", default: 0)
        stableID = try c.decode("StableID", default: "")
        name = try c.decode("Name", default: "")
        user = try c.decode("User", default: 0)
        sharer = try c.decode("Sharer", default: 0)
        key = try c.decode("Key", default: .zero)
        keyExpiry = try c.decodeTimeIfPresent(forKey: "KeyExpiry").flatMap(GoTime.nonZero)
        keySignature = try c.decodeBytesIfPresent(forKey: "KeySignature") ?? []
        machine = try c.decode("Machine", default: .zero)
        discoKey = try c.decode("DiscoKey", default: .zero)
        let addresses: [IPPrefix] = try c.decode("Addresses", default: [])
        self.addresses = addresses
        allowedIPs = try c.decodeIfPresent([IPPrefix].self, forKey: "AllowedIPs") ?? addresses
        endpoints = try c.decode("Endpoints", default: [])
        homeDERP = try c.decode("HomeDERP", default: 0)
        hostinfo = try c.decode("Hostinfo", default: Hostinfo())
        cap = try c.decode("Cap", default: 0)
        tags = try c.decode("Tags", default: [])
        primaryRoutes = try c.decode("PrimaryRoutes", default: [])
        lastSeen = try c.decodeTimeIfPresent(forKey: "LastSeen")
        online = try c.decodeIfPresent(Bool.self, forKey: "Online")
        machineAuthorized = try c.decode("MachineAuthorized", default: false)
        capabilities = try c.decode("Capabilities", default: [])
        capMap = try c.decodeArrayMapIfPresent(forKey: "CapMap") ?? [:]
        unsignedPeerAPIOnly = try c.decode("UnsignedPeerAPIOnly", default: false)
        expired = try c.decode("Expired", default: false)
        selfNodeV4MasqAddrForThisPeer = try c.decodeIfPresent(IPAddress.self, forKey: "SelfNodeV4MasqAddrForThisPeer")
        selfNodeV6MasqAddrForThisPeer = try c.decodeIfPresent(IPAddress.self, forKey: "SelfNodeV6MasqAddrForThisPeer")
        isWireGuardOnly = try c.decode("IsWireGuardOnly", default: false)
        isJailed = try c.decode("IsJailed", default: false)

        if homeDERP == 0, let legacy = try c.decodeIfPresent(String.self, forKey: "DERP") {
            homeDERP = Self.regionID(fromLegacyDERP: legacy) ?? 0
        }
        if unsignedPeerAPIOnly {
            allowedIPs = addresses
        }
    }

    private static func regionID(fromLegacyDERP text: String) -> Int64? {
        let magicPrefix = "127.3.3.40:"
        guard text.hasPrefix(magicPrefix) else { return nil }
        return Int64(text.dropFirst(magicPrefix.count))
    }
}
