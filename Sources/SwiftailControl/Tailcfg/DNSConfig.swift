import SwiftailBase

public struct DNSConfig: Decodable, Sendable, Equatable {
    public internal(set) var resolvers: [DNSResolver]
    public internal(set) var routes: [String: [DNSResolver]]
    public internal(set) var fallbackResolvers: [DNSResolver]
    public internal(set) var domains: [String]
    public internal(set) var proxied: Bool
    public internal(set) var certDomains: [String]
    public internal(set) var extraRecords: [DNSRecord]

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: JSONKey.self)
        resolvers = try c.decode("Resolvers", default: [])
        routes = try c.decodeArrayMapIfPresent(forKey: "Routes") ?? [:]
        fallbackResolvers = try c.decode("FallbackResolvers", default: [])
        domains = try c.decode("Domains", default: [])
        proxied = try c.decode("Proxied", default: false)
        certDomains = try c.decode("CertDomains", default: [])
        extraRecords = try c.decode("ExtraRecords", default: [])
    }
}

public struct DNSResolver: Decodable, Sendable, Equatable {
    public internal(set) var addr: String
    public internal(set) var bootstrapResolution: [IPAddress]

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: JSONKey.self)
        addr = try c.decode("Addr", default: "")
        bootstrapResolution = try c.decode("BootstrapResolution", default: [])
    }
}

public struct DNSRecord: Decodable, Sendable, Equatable {
    public internal(set) var name: String
    public internal(set) var type: String
    public internal(set) var value: String

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: JSONKey.self)
        name = try c.decode("Name", default: "")
        type = try c.decode("Type", default: "")
        value = try c.decode("Value", default: "")
    }
}
