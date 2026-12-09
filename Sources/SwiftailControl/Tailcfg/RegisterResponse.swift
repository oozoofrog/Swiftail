import Foundation

public struct RegisterResponse: Decodable, Sendable, Equatable {
    public internal(set) var user: User
    public internal(set) var login: Login
    public internal(set) var nodeKeyExpired: Bool
    public internal(set) var machineAuthorized: Bool
    public internal(set) var authURL: String
    public internal(set) var nodeKeySignature: [UInt8]
    public internal(set) var error: String

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: JSONKey.self)
        user = try c.decode("User", default: User())
        login = try c.decode("Login", default: Login())
        nodeKeyExpired = try c.decode("NodeKeyExpired", default: false)
        machineAuthorized = try c.decode("MachineAuthorized", default: false)
        authURL = try c.decode("AuthURL", default: "")
        nodeKeySignature = try c.decodeBytesIfPresent(forKey: "NodeKeySignature") ?? []
        error = try c.decode("Error", default: "")
    }
}

public struct User: Sendable, Equatable {
    public internal(set) var id: Int64 = 0
    public internal(set) var displayName: String = ""
    public internal(set) var profilePicURL: String = ""
    public internal(set) var created: Date? = nil
}

extension User: Decodable {
    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: JSONKey.self)
        id = try c.decode("ID", default: 0)
        displayName = try c.decode("DisplayName", default: "")
        profilePicURL = try c.decode("ProfilePicURL", default: "")
        created = try c.decodeTimeIfPresent(forKey: "Created").flatMap(GoTime.nonZero)
    }
}

public struct Login: Sendable, Equatable {
    public internal(set) var id: Int64 = 0
    public internal(set) var provider: String = ""
    public internal(set) var loginName: String = ""
    public internal(set) var displayName: String = ""
    public internal(set) var profilePicURL: String = ""
}

extension Login: Decodable {
    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: JSONKey.self)
        id = try c.decode("ID", default: 0)
        provider = try c.decode("Provider", default: "")
        loginName = try c.decode("LoginName", default: "")
        displayName = try c.decode("DisplayName", default: "")
        profilePicURL = try c.decode("ProfilePicURL", default: "")
    }
}
