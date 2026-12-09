public struct NetInfo: Codable, Sendable, Equatable {
    public var mappingVariesByDestIP: Bool?
    public var workingIPv6: Bool?
    public var osHasIPv6: Bool?
    public var workingUDP: Bool?
    public var workingICMPv4: Bool?
    public var havePortMap: Bool
    public var upnp: Bool?
    public var pmp: Bool?
    public var pcp: Bool?
    public var preferredDERP: Int64
    public var linkType: String
    public var derpLatency: [String: Double]

    public init(
        mappingVariesByDestIP: Bool? = nil,
        workingIPv6: Bool? = nil,
        osHasIPv6: Bool? = nil,
        workingUDP: Bool? = nil,
        workingICMPv4: Bool? = nil,
        havePortMap: Bool = false,
        upnp: Bool? = nil,
        pmp: Bool? = nil,
        pcp: Bool? = nil,
        preferredDERP: Int64 = 0,
        linkType: String = "",
        derpLatency: [String: Double] = [:]
    ) {
        self.mappingVariesByDestIP = mappingVariesByDestIP
        self.workingIPv6 = workingIPv6
        self.osHasIPv6 = osHasIPv6
        self.workingUDP = workingUDP
        self.workingICMPv4 = workingICMPv4
        self.havePortMap = havePortMap
        self.upnp = upnp
        self.pmp = pmp
        self.pcp = pcp
        self.preferredDERP = preferredDERP
        self.linkType = linkType
        self.derpLatency = derpLatency
    }

    private enum CodingKeys: String, CodingKey {
        case mappingVariesByDestIP = "MappingVariesByDestIP"
        case workingIPv6 = "WorkingIPv6"
        case osHasIPv6 = "OSHasIPv6"
        case workingUDP = "WorkingUDP"
        case workingICMPv4 = "WorkingICMPv4"
        case havePortMap = "HavePortMap"
        case upnp = "UPnP"
        case pmp = "PMP"
        case pcp = "PCP"
        case preferredDERP = "PreferredDERP"
        case linkType = "LinkType"
        case derpLatency = "DERPLatency"
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        mappingVariesByDestIP = try container.decodeIfPresent(Bool.self, forKey: .mappingVariesByDestIP)
        workingIPv6 = try container.decodeIfPresent(Bool.self, forKey: .workingIPv6)
        osHasIPv6 = try container.decodeIfPresent(Bool.self, forKey: .osHasIPv6)
        workingUDP = try container.decodeIfPresent(Bool.self, forKey: .workingUDP)
        workingICMPv4 = try container.decodeIfPresent(Bool.self, forKey: .workingICMPv4)
        havePortMap = try container.decodeIfPresent(Bool.self, forKey: .havePortMap) ?? false
        upnp = try container.decodeIfPresent(Bool.self, forKey: .upnp)
        pmp = try container.decodeIfPresent(Bool.self, forKey: .pmp)
        pcp = try container.decodeIfPresent(Bool.self, forKey: .pcp)
        preferredDERP = try container.decodeIfPresent(Int64.self, forKey: .preferredDERP) ?? 0
        linkType = try container.decodeIfPresent(String.self, forKey: .linkType) ?? ""
        derpLatency = try container.decodeIfPresent([String: Double].self, forKey: .derpLatency) ?? [:]
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encodeIfPresent(mappingVariesByDestIP, forKey: .mappingVariesByDestIP)
        try container.encodeIfPresent(workingIPv6, forKey: .workingIPv6)
        try container.encodeIfPresent(osHasIPv6, forKey: .osHasIPv6)
        try container.encodeIfPresent(workingUDP, forKey: .workingUDP)
        try container.encodeIfPresent(workingICMPv4, forKey: .workingICMPv4)
        try container.encodeUnlessEmpty(havePortMap, forKey: .havePortMap)
        try container.encodeIfPresent(upnp, forKey: .upnp)
        try container.encodeIfPresent(pmp, forKey: .pmp)
        try container.encodeIfPresent(pcp, forKey: .pcp)
        try container.encodeUnlessEmpty(preferredDERP, forKey: .preferredDERP)
        try container.encodeUnlessEmpty(linkType, forKey: .linkType)
        try container.encodeUnlessEmpty(derpLatency, forKey: .derpLatency)
    }
}
