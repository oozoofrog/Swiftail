public struct UserProfile: Decodable, Sendable, Equatable {
    public internal(set) var id: Int64
    public internal(set) var loginName: String
    public internal(set) var displayName: String
    public internal(set) var profilePicURL: String

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: JSONKey.self)
        id = try c.decode("ID", default: 0)
        loginName = try c.decode("LoginName", default: "")
        displayName = try c.decode("DisplayName", default: "")
        profilePicURL = try c.decode("ProfilePicURL", default: "")
    }
}
