import SwiftailBase

public struct PingRequest: Decodable, Sendable, Equatable {
    public internal(set) var url: String
    public internal(set) var urlIsNoise: Bool
    public internal(set) var log: Bool
    public internal(set) var types: String
    public internal(set) var ip: IPAddress?
    public internal(set) var payload: [UInt8]

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: JSONKey.self)
        url = try c.decode("URL", default: "")
        urlIsNoise = try c.decode("URLIsNoise", default: false)
        log = try c.decode("Log", default: false)
        types = try c.decode("Types", default: "")
        ip = try c.decodeIfPresent(IPAddress.self, forKey: "IP")
        payload = try c.decodeBytesIfPresent(forKey: "Payload") ?? []
    }
}
