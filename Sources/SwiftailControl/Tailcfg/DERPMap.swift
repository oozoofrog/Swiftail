public struct DERPMap: Decodable, Sendable, Equatable {
    public internal(set) var homeParams: DERPHomeParams?
    public internal(set) var regions: [Int64: DERPRegion]?
    public internal(set) var omitDefaultRegions: Bool

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: JSONKey.self)
        homeParams = try c.decodeIfPresent(DERPHomeParams.self, forKey: "HomeParams")
        regions = try c.decodeIntegerKeyedIfPresent(DERPRegion?.self, forKey: "Regions")?.compactMapValues { $0 }
        omitDefaultRegions = try c.decode("omitDefaultRegions", default: false)
    }
}

public struct DERPHomeParams: Decodable, Sendable, Equatable {
    public internal(set) var regionScore: [Int64: Double]?

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: JSONKey.self)
        regionScore = try c.decodeIntegerKeyedIfPresent(Double.self, forKey: "RegionScore")
    }
}

public struct DERPRegion: Decodable, Sendable, Equatable {
    public internal(set) var regionID: Int64
    public internal(set) var regionCode: String
    public internal(set) var regionName: String
    public internal(set) var noMeasureNoHome: Bool
    public internal(set) var nodes: [DERPNode]

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: JSONKey.self)
        regionID = try c.decode("RegionID", default: 0)
        regionCode = try c.decode("RegionCode", default: "")
        regionName = try c.decode("RegionName", default: "")
        noMeasureNoHome = try c.decode("NoMeasureNoHome", default: false)
        nodes = try c.decode("Nodes", default: [])
    }
}

public struct DERPNode: Decodable, Sendable, Equatable {
    public internal(set) var name: String
    public internal(set) var regionID: Int64
    public internal(set) var hostName: String
    public internal(set) var certName: String
    public internal(set) var ipv4: String
    public internal(set) var ipv6: String
    public internal(set) var stunPort: Int
    public internal(set) var stunOnly: Bool
    public internal(set) var derpPort: Int
    public internal(set) var insecureForTests: Bool
    public internal(set) var stunTestIP: String
    public internal(set) var canPort80: Bool

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: JSONKey.self)
        name = try c.decode("Name", default: "")
        regionID = try c.decode("RegionID", default: 0)
        hostName = try c.decode("HostName", default: "")
        certName = try c.decode("CertName", default: "")
        ipv4 = try c.decode("IPv4", default: "")
        ipv6 = try c.decode("IPv6", default: "")
        stunPort = try c.decode("STUNPort", default: 0)
        stunOnly = try c.decode("STUNOnly", default: false)
        derpPort = try c.decode("DERPPort", default: 0)
        insecureForTests = try c.decode("InsecureForTests", default: false)
        stunTestIP = try c.decode("STUNTestIP", default: "")
        canPort80 = try c.decode("CanPort80", default: false)
    }
}
