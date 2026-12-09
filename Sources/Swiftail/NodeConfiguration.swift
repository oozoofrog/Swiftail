import Foundation

public struct NodeConfiguration: Sendable {
    public static let defaultControlURL: URL = {
        guard let url = URL(string: "https://controlplane.tailscale.com") else {
            preconditionFailure("The fixed control server URL must be valid")
        }
        return url
    }()

    public var stateDirectory: URL
    public var hostname: String
    public var controlURL: URL
    public var authKey: String?
    public var ephemeral: Bool

    public init(
        stateDirectory: URL,
        hostname: String,
        controlURL: URL = Self.defaultControlURL,
        authKey: String? = nil,
        ephemeral: Bool = false
    ) {
        self.stateDirectory = stateDirectory
        self.hostname = hostname
        self.controlURL = controlURL
        self.authKey = authKey
        self.ephemeral = ephemeral
    }

    func validate() throws(NodeError) {
        guard stateDirectory.isFileURL else { throw .invalidConfiguration("State directory must be a file URL") }
        guard let scheme = controlURL.scheme?.lowercased(), scheme == "http" || scheme == "https" else {
            throw .invalidConfiguration("Control server URL must use http:// or https://")
        }
        guard controlURL.host(percentEncoded: false)?.isEmpty == false else {
            throw .invalidConfiguration("Control server URL has no host")
        }
        guard !hostname.isEmpty else { throw .invalidConfiguration("Hostname is empty") }
    }
}

extension NodeConfiguration: CustomStringConvertible, CustomReflectable {
    public var description: String {
        "NodeConfiguration(hostname: \(hostname), controlURL: \(controlURL), authKey: \(redactedAuthKey), ephemeral: \(ephemeral))"
    }

    public var customMirror: Mirror {
        Mirror(self, children: [
            "stateDirectory": stateDirectory,
            "hostname": hostname,
            "controlURL": controlURL,
            "authKey": redactedAuthKey,
            "ephemeral": ephemeral,
        ])
    }

    private var redactedAuthKey: String { authKey == nil ? "none" : "<redacted>" }
}
