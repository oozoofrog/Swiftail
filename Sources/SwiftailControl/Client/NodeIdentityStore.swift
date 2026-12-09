import CryptoKit
import Foundation
import SwiftailBase

public struct NodeIdentityStore: Sendable {
    static let fileName = "identity.json"
    static let maximumFileSize = 64 * 1_024
    private static let keyPrefix = "privkey:"
    private static let lockKeyPrefix = "nlpriv:"

    private let directory: URL

    public init(directory: URL) {
        self.directory = directory
    }

    var fileURL: URL { directory.appending(path: Self.fileName, directoryHint: .notDirectory) }

    public func load() throws(ControlError) -> NodeIdentity? {
        try read()?.identity
    }

    func loadOrCreate() throws(ControlError) -> NodeIdentity {
        guard let stored = try read() else {
            let identity = NodeIdentity()
            try save(identity)
            return identity
        }
        if !stored.hasLockKey { try save(stored.identity) }
        return stored.identity
    }

    private func read() throws(ControlError) -> (identity: NodeIdentity, hasLockKey: Bool)? {
        guard let data = try ControlError.readFile(at: fileURL, limit: Self.maximumFileSize, label: "identity file") else { return nil }
        guard let file = try? JSONDecoder().decode(IdentityFile.self, from: data),
              let machineKey = Self.privateKey(file.machineKey)
        else { throw .storage("Identity file is corrupted") }
        var nodeKey: Curve25519.KeyAgreement.PrivateKey?
        if let text = file.nodeKey {
            guard let key = Self.privateKey(text) else { throw .storage("Identity file is corrupted") }
            nodeKey = key
        }
        guard let text = file.lockKey else {
            return (NodeIdentity(machineKey: machineKey, nodeKey: nodeKey), false)
        }
        guard let lockKey = Self.lockKey(text) else { throw .storage("NL key in the identity file is corrupted") }
        return (NodeIdentity(machineKey: machineKey, nodeKey: nodeKey, lockKey: lockKey), true)
    }

    public func save(_ identity: NodeIdentity) throws(ControlError) {
        let file = IdentityFile(
            machineKey: Self.text(identity.machineKey),
            nodeKey: identity.nodeKey.map(Self.text),
            lockKey: Self.text(identity.lockKey)
        )
        let data: Data
        do {
            data = try JSONEncoder().encode(file)
        } catch {
            throw .storage("Could not prepare the identity file (code \((error as NSError).code))")
        }
        try ControlError.writeFile(data, to: fileURL, label: "the identity file")
    }

    private static func text(_ key: Curve25519.KeyAgreement.PrivateKey) -> String {
        keyPrefix + [UInt8](key.rawRepresentation).hex
    }

    private static func privateKey(_ text: String) -> Curve25519.KeyAgreement.PrivateKey? {
        guard text.hasPrefix(keyPrefix),
              let bytes = [UInt8](hex: String(text.dropFirst(keyPrefix.count))),
              bytes.count == 32
        else { return nil }
        return try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: bytes)
    }

    static func text(_ key: Curve25519.Signing.PrivateKey) -> String {
        lockKeyPrefix + ([UInt8](key.rawRepresentation) + [UInt8](key.publicKey.rawRepresentation)).hex
    }

    static func lockKey(_ text: String) -> Curve25519.Signing.PrivateKey? {
        guard text.hasPrefix(lockKeyPrefix),
              let bytes = [UInt8](hex: String(text.dropFirst(lockKeyPrefix.count))),
              bytes.count == 64,
              let key = try? Curve25519.Signing.PrivateKey(rawRepresentation: bytes[..<32]),
              [UInt8](key.publicKey.rawRepresentation) == Array(bytes[32...])
        else { return nil }
        return key
    }
}

private struct IdentityFile: Codable {
    var machineKey: String
    var nodeKey: String?
    var lockKey: String?

    enum CodingKeys: String, CodingKey {
        case machineKey = "MachineKey"
        case nodeKey = "NodeKey"
        case lockKey = "NLKey"
    }
}
