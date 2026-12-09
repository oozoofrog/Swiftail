import Foundation

public struct MapResponse: Decodable, Sendable, Equatable {
    public internal(set) var keepAlive: Bool
    public internal(set) var pingRequest: PingRequest?
    public internal(set) var node: Node?
    public internal(set) var derpMap: DERPMap?
    public internal(set) var peers: [Node]?
    public internal(set) var peersChanged: [Node]?
    public internal(set) var peersRemoved: [Int64]?
    public internal(set) var peersChangedPatch: [PeerChange]?
    public internal(set) var peerSeenChange: [Int64: Bool]?
    public internal(set) var onlineChange: [Int64: Bool]?
    public internal(set) var dnsConfig: DNSConfig?
    public internal(set) var domain: String
    public internal(set) var packetFilter: [FilterRule]?
    public internal(set) var packetFilters: [String: [FilterRule]?]?
    public internal(set) var userProfiles: [UserProfile]?
    public internal(set) var controlTime: Date?
    public internal(set) var tkaInfo: TKAInfo?

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: JSONKey.self)
        keepAlive = try c.decode("KeepAlive", default: false)
        pingRequest = try c.decodeIfPresent(PingRequest.self, forKey: "PingRequest")
        node = try c.decodeIfPresent(Node.self, forKey: "Node")
        derpMap = try c.decodeIfPresent(DERPMap.self, forKey: "DERPMap")
        peers = try c.decodeIfPresent([Node].self, forKey: "Peers")
        peersChanged = try c.decodeIfPresent([Node].self, forKey: "PeersChanged")
        peersRemoved = try c.decodeIfPresent([Int64].self, forKey: "PeersRemoved")
        peersChangedPatch = try c.decodeIfPresent([PeerChange].self, forKey: "PeersChangedPatch")
        peerSeenChange = try c.decodeIntegerKeyedIfPresent(Bool.self, forKey: "PeerSeenChange")
        onlineChange = try c.decodeIntegerKeyedIfPresent(Bool.self, forKey: "OnlineChange")
        dnsConfig = try c.decodeIfPresent(DNSConfig.self, forKey: "DNSConfig")
        domain = try c.decode("Domain", default: "")
        packetFilter = try c.decodeIfPresent([FilterRule].self, forKey: "PacketFilter")
        packetFilters = try c.decodeIfPresent([String: [FilterRule]?].self, forKey: "PacketFilters")
        userProfiles = try c.decodeIfPresent([UserProfile].self, forKey: "UserProfiles")
        controlTime = try c.decodeTimeIfPresent(forKey: "ControlTime").flatMap(GoTime.nonZero)
        tkaInfo = try c.decodeIfPresent(TKAInfo.self, forKey: "TKAInfo")
    }
}
