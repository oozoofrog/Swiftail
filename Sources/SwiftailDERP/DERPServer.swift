import SwiftailBase

public struct DERPServer: Sendable, Equatable {
    public var hostName: String
    public var targets: [Target]
    public var port: UInt16
    public var verification: Verification

    public enum Target: Sendable, Equatable {
        case hostName
        case address(IPAddress)
    }

    public enum Verification: Sendable, Equatable {
        case system
        case named(String)
        case pinned(sha256Hex: String)
        case noneForTests
    }

    public init(hostName: String, targets: [Target] = [.hostName], port: UInt16 = 443, verification: Verification = .system) {
        self.hostName = hostName
        self.targets = targets
        self.port = port
        self.verification = verification
    }
}
