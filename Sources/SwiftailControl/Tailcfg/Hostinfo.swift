public struct Hostinfo: Codable, Sendable, Equatable {
    public var ipnVersion: String
    public var frontendLogID: String
    public var backendLogID: String
    public var os: String
    public var osVersion: String
    public var hostname: String
    public var app: String
    public var userspace: Bool?
    public var userspaceRouter: Bool?
    public var netInfo: NetInfo?

    public init(
        ipnVersion: String = "",
        frontendLogID: String = "",
        backendLogID: String = "",
        os: String = "",
        osVersion: String = "",
        hostname: String = "",
        app: String = "",
        userspace: Bool? = nil,
        userspaceRouter: Bool? = nil,
        netInfo: NetInfo? = nil
    ) {
        self.ipnVersion = ipnVersion
        self.frontendLogID = frontendLogID
        self.backendLogID = backendLogID
        self.os = os
        self.osVersion = osVersion
        self.hostname = hostname
        self.app = app
        self.userspace = userspace
        self.userspaceRouter = userspaceRouter
        self.netInfo = netInfo
    }

    private enum CodingKeys: String, CodingKey {
        case ipnVersion = "IPNVersion"
        case frontendLogID = "FrontendLogID"
        case backendLogID = "BackendLogID"
        case os = "OS"
        case osVersion = "OSVersion"
        case hostname = "Hostname"
        case app = "App"
        case userspace = "Userspace"
        case userspaceRouter = "UserspaceRouter"
        case netInfo = "NetInfo"
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        ipnVersion = try container.decodeIfPresent(String.self, forKey: .ipnVersion) ?? ""
        frontendLogID = try container.decodeIfPresent(String.self, forKey: .frontendLogID) ?? ""
        backendLogID = try container.decodeIfPresent(String.self, forKey: .backendLogID) ?? ""
        os = try container.decodeIfPresent(String.self, forKey: .os) ?? ""
        osVersion = try container.decodeIfPresent(String.self, forKey: .osVersion) ?? ""
        hostname = try container.decodeIfPresent(String.self, forKey: .hostname) ?? ""
        app = try container.decodeIfPresent(String.self, forKey: .app) ?? ""
        userspace = try container.decodeIfPresent(Bool.self, forKey: .userspace)
        userspaceRouter = try container.decodeIfPresent(Bool.self, forKey: .userspaceRouter)
        netInfo = try container.decodeIfPresent(NetInfo.self, forKey: .netInfo)
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encodeUnlessEmpty(ipnVersion, forKey: .ipnVersion)
        try container.encodeUnlessEmpty(frontendLogID, forKey: .frontendLogID)
        try container.encodeUnlessEmpty(backendLogID, forKey: .backendLogID)
        try container.encodeUnlessEmpty(os, forKey: .os)
        try container.encodeUnlessEmpty(osVersion, forKey: .osVersion)
        try container.encodeUnlessEmpty(hostname, forKey: .hostname)
        try container.encodeUnlessEmpty(app, forKey: .app)
        try container.encodeIfPresent(userspace, forKey: .userspace)
        try container.encodeIfPresent(userspaceRouter, forKey: .userspaceRouter)
        try container.encodeIfPresent(netInfo, forKey: .netInfo)
    }
}
