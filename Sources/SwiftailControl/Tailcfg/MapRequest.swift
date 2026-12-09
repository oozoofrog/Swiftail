import SwiftailBase

public struct MapRequest: Encodable, Sendable, Equatable {
    public var version: Int
    public var compress: String
    public var keepAlive: Bool
    public var nodeKey: NodePublicKey
    public var discoKey: DiscoPublicKey
    public var stream: Bool
    public var hostinfo: Hostinfo?
    public var endpoints: [IPEndpoint]
    public var endpointTypes: [EndpointType]
    public var omitPeers: Bool
    public var tkaHead: String

    public init(
        version: Int = 148,
        compress: String = "",
        keepAlive: Bool = false,
        nodeKey: NodePublicKey,
        discoKey: DiscoPublicKey,
        stream: Bool = false,
        hostinfo: Hostinfo?,
        endpoints: [IPEndpoint] = [],
        endpointTypes: [EndpointType] = [],
        omitPeers: Bool = false,
        tkaHead: String = ""
    ) {
        self.version = version
        self.compress = compress
        self.keepAlive = keepAlive
        self.nodeKey = nodeKey
        self.discoKey = discoKey
        self.stream = stream
        self.hostinfo = hostinfo
        self.endpoints = endpoints
        self.endpointTypes = endpointTypes
        self.omitPeers = omitPeers
        self.tkaHead = tkaHead
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.container(keyedBy: JSONKey.self)
        try c.encode(version, forKey: "Version")
        try c.encodeUnlessEmpty(compress, forKey: "Compress")
        try c.encodeUnlessEmpty(keepAlive, forKey: "KeepAlive")
        try c.encode(nodeKey, forKey: "NodeKey")
        try c.encode(discoKey, forKey: "DiscoKey")
        try c.encodeUnlessEmpty(stream, forKey: "Stream")
        try c.encode(hostinfo, forKey: "Hostinfo")
        try c.encodeUnlessEmpty(endpoints, forKey: "Endpoints")
        try c.encodeUnlessEmpty(endpointTypes, forKey: "EndpointTypes")
        try c.encodeUnlessEmpty(omitPeers, forKey: "OmitPeers")
        try c.encodeUnlessEmpty(tkaHead, forKey: "TKAHead")
    }
}

public enum EndpointType: Int, Encodable, Sendable {
    case unknown = 0
    case local = 1
    case stun = 2
    case portmapped = 3
    case stun4LocalPort = 4
    case explicitConfiguration = 5
}
