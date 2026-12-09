import CryptoKit
import SwiftailBase

public struct NodeIdentity: Sendable {
    public var machineKey: Curve25519.KeyAgreement.PrivateKey
    public var nodeKey: Curve25519.KeyAgreement.PrivateKey?
    public var lockKey: Curve25519.Signing.PrivateKey

    public init() {
        self.init(machineKey: .init(), nodeKey: nil)
    }

    init(
        machineKey: Curve25519.KeyAgreement.PrivateKey,
        nodeKey: Curve25519.KeyAgreement.PrivateKey?,
        lockKey: Curve25519.Signing.PrivateKey = .init()
    ) {
        self.machineKey = machineKey
        self.nodeKey = nodeKey
        self.lockKey = lockKey
    }

    public var machinePublicKey: MachinePublicKey { PrefixedKey(machineKey.publicKey) }

    public var nodePublicKey: NodePublicKey? { nodeKey.map { PrefixedKey($0.publicKey) } }

    public var lockPublicKey: NLPublicKey { PrefixedKey(lockKey.publicKey) }
}

extension NodeIdentity: CustomStringConvertible, CustomReflectable {
    public var description: String {
        "NodeIdentity(machine: \(machinePublicKey), node: \(nodePublicKey?.description ?? "none"), lock: \(lockPublicKey))"
    }

    public var customMirror: Mirror {
        Mirror(self, children: [
            "machinePublicKey": machinePublicKey,
            "nodePublicKey": nodePublicKey as Any,
            "lockPublicKey": lockPublicKey,
        ])
    }
}
