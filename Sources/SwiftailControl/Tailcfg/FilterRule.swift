import SwiftailBase

public struct FilterRule: Decodable, Sendable, Equatable {
    public internal(set) var srcIPs: [String]
    public internal(set) var srcBits: [Int]
    public internal(set) var dstPorts: [NetPortRange]
    public internal(set) var ipProto: [Int]
    public internal(set) var capGrant: [CapGrant]

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: JSONKey.self)
        srcIPs = try c.decode("SrcIPs", default: [])
        srcBits = try c.decode("SrcBits", default: [])
        dstPorts = try c.decode("DstPorts", default: [])
        ipProto = try c.decode("IPProto", default: [])
        capGrant = try c.decode("CapGrant", default: [])
    }
}

public struct NetPortRange: Decodable, Sendable, Equatable {
    public internal(set) var ip: String
    public internal(set) var bits: Int?
    public internal(set) var ports: PortRange

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: JSONKey.self)
        ip = try c.decode("IP", default: "")
        bits = try c.decodeIfPresent(Int.self, forKey: "Bits")
        ports = try c.decode("Ports", default: PortRange(first: 0, last: 0))
    }
}

public struct PortRange: Sendable, Equatable {
    public internal(set) var first: UInt16 = 0
    public internal(set) var last: UInt16 = 0
}

extension PortRange: Decodable {
    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: JSONKey.self)
        first = try c.decode("First", default: 0)
        last = try c.decode("Last", default: 0)
    }
}

public struct CapGrant: Decodable, Sendable, Equatable {
    public internal(set) var dsts: [IPPrefix]
    public internal(set) var caps: [String]
    public internal(set) var capMap: [String: [JSONValue]]

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: JSONKey.self)
        dsts = try c.decode("Dsts", default: [])
        caps = try c.decode("Caps", default: [])
        capMap = try c.decodeArrayMapIfPresent(forKey: "CapMap") ?? [:]
    }
}
