import Foundation
import SwiftailBase

public struct RegisterRequest: Encodable, Sendable {
    public var version: Int
    public var nodeKey: NodePublicKey
    public var oldNodeKey: NodePublicKey
    public var nlKey: NLPublicKey
    public var auth: RegisterResponseAuth?
    public var expiry: Date?
    public var followup: String
    public var hostinfo: Hostinfo?
    public var ephemeral: Bool
    public var nodeKeySignature: [UInt8]

    public init(
        version: Int = 148,
        nodeKey: NodePublicKey,
        oldNodeKey: NodePublicKey = .zero,
        nlKey: NLPublicKey = .zero,
        auth: RegisterResponseAuth? = nil,
        expiry: Date? = nil,
        followup: String = "",
        hostinfo: Hostinfo?,
        ephemeral: Bool = false,
        nodeKeySignature: [UInt8] = []
    ) {
        self.version = version
        self.nodeKey = nodeKey
        self.oldNodeKey = oldNodeKey
        self.nlKey = nlKey
        self.auth = auth
        self.expiry = expiry
        self.followup = followup
        self.hostinfo = hostinfo
        self.ephemeral = ephemeral
        self.nodeKeySignature = nodeKeySignature
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.container(keyedBy: JSONKey.self)
        try c.encode(version, forKey: "Version")
        try c.encode(nodeKey, forKey: "NodeKey")
        try c.encode(oldNodeKey, forKey: "OldNodeKey")
        try c.encode(nlKey, forKey: "NLKey")
        try c.encodeIfPresent(auth, forKey: "Auth")
        try c.encodeTime(expiry, forKey: "Expiry")
        try c.encode(followup, forKey: "Followup")
        try c.encode(hostinfo, forKey: "Hostinfo")
        try c.encodeUnlessEmpty(ephemeral, forKey: "Ephemeral")
        try c.encodeBytesOrNull(nodeKeySignature, forKey: "NodeKeySignature")
    }
}

public struct RegisterResponseAuth: Encodable, Sendable {
    public var authKey: String

    public init(authKey: String) {
        self.authKey = authKey
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.container(keyedBy: JSONKey.self)
        try c.encodeUnlessEmpty(authKey, forKey: "AuthKey")
    }
}

extension RegisterResponseAuth: CustomStringConvertible, CustomReflectable {
    public var description: String { "RegisterResponseAuth(authKey: <\(authKey.count) characters>)" }

    public var customMirror: Mirror {
        Mirror(self, children: ["authKey": "<\(authKey.count) characters>"])
    }
}
