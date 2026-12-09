import CryptoKit
import SwiftailBase
import SwiftailCrypto

enum NoiseMessageType {
    static let initiation: UInt8 = 1
    static let response: UInt8 = 2
    static let error: UInt8 = 3
    static let record: UInt8 = 4
}

struct HandshakeResponse: Equatable {
    static let payloadSize = 48
    static let size = 3 + payloadSize

    var ephemeralPublicKey: [UInt8]
    var tag: [UInt8]

    init?(parsingPrefixOf bytes: [UInt8]) throws(ControlTransportError) {
        guard bytes.count >= 3 else { return nil }
        switch bytes[0] {
        case NoiseMessageType.response:
            guard UInt16(bigEndianBytes: bytes[1..<3]) == Self.payloadSize else { throw .malformed }
            guard bytes.count >= Self.size else { return nil }
            ephemeralPublicKey = Array(bytes[3..<35])
            tag = Array(bytes[35..<Self.size])
        case NoiseMessageType.error:
            throw .handshakeFailed
        default:
            throw .malformed
        }
    }
}

enum NoiseIK {
    static let protocolName = "Noise_IK_25519_ChaChaPoly_BLAKE2s"

    static func prologue(protocolVersion: UInt16) -> [UInt8] {
        Array("Tailscale Control Protocol v\(protocolVersion)".utf8)
    }

    static func makeInitiation(
        machineKey: Curve25519.KeyAgreement.PrivateKey,
        serverKey: MachinePublicKey,
        protocolVersion: UInt16,
        ephemeral: Curve25519.KeyAgreement.PrivateKey
    ) -> (initiation: [UInt8], pending: PendingHandshake)? {
        var state = SymmetricState(protocolName: protocolName)
        state.mixHash(prologue(protocolVersion: protocolVersion))
        state.mixHash(serverKey.rawValue)

        let ephemeralPublic = Array(ephemeral.publicKey.rawRepresentation)
        state.mixHash(ephemeralPublic)
        guard let esKey = state.mixDH(ephemeral, serverKey.rawValue) else { return nil }
        let encryptedMachineKey = state.encryptAndHash(Array(machineKey.publicKey.rawRepresentation), key: esKey)

        guard let ssKey = state.mixDH(machineKey, serverKey.rawValue) else { return nil }
        let tag = state.encryptAndHash([], key: ssKey)

        let bytes = protocolVersion.bigEndianBytes + [NoiseMessageType.initiation] + UInt16(96).bigEndianBytes
            + ephemeralPublic + encryptedMachineKey + tag
        return (bytes, PendingHandshake(state: state, machineKey: machineKey, ephemeral: ephemeral))
    }

    static func consumeResponse(_ response: HandshakeResponse, pending: PendingHandshake) -> TransportKeys? {
        var state = pending.state
        state.mixHash(response.ephemeralPublicKey)
        guard state.mixDH(pending.ephemeral, response.ephemeralPublicKey) != nil,
              let seKey = state.mixDH(pending.machineKey, response.ephemeralPublicKey),
              state.decryptAndHash(response.tag, key: seKey) != nil
        else { return nil }
        let (send, receive) = state.split()
        return TransportKeys(send: send, receive: receive)
    }
}

struct PendingHandshake: Sendable {
    let state: SymmetricState
    let machineKey: Curve25519.KeyAgreement.PrivateKey
    let ephemeral: Curve25519.KeyAgreement.PrivateKey
}

struct TransportKeys: Sendable {
    let send: SymmetricKey
    let receive: SymmetricKey
}
