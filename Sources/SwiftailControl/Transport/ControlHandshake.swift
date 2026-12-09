import CryptoKit
import SwiftailBase

public struct ControlHandshake: Sendable, CustomReflectable {
    public let initiation: [UInt8]

    private var pending: PendingHandshake?
    private var received: [UInt8] = []

    public init(
        machineKey: Curve25519.KeyAgreement.PrivateKey,
        serverKey: MachinePublicKey,
        protocolVersion: UInt16 = 148
    ) throws(ControlTransportError) {
        try self.init(machineKey: machineKey, serverKey: serverKey, protocolVersion: protocolVersion, ephemeral: Curve25519.KeyAgreement.PrivateKey())
    }

    init(
        machineKey: Curve25519.KeyAgreement.PrivateKey,
        serverKey: MachinePublicKey,
        protocolVersion: UInt16,
        ephemeral: Curve25519.KeyAgreement.PrivateKey
    ) throws(ControlTransportError) {
        guard let (bytes, pending) = NoiseIK.makeInitiation(
            machineKey: machineKey,
            serverKey: serverKey,
            protocolVersion: protocolVersion,
            ephemeral: ephemeral
        ) else { throw .handshakeFailed }
        initiation = bytes
        self.pending = pending
    }

    public mutating func receive(_ bytes: [UInt8]) throws(ControlTransportError) -> (session: ControlSession, remainder: [UInt8])? {
        guard let pending else { throw .closed }

        received += bytes
        do throws(ControlTransportError) {
            guard let response = try HandshakeResponse(parsingPrefixOf: received) else { return nil }
            guard let keys = NoiseIK.consumeResponse(response, pending: pending) else { throw .handshakeFailed }
            let remainder = Array(received[HandshakeResponse.size...])
            self.pending = nil
            received = []
            return (ControlSession(keys: keys), remainder)
        } catch {
            self.pending = nil
            received = []
            throw error
        }
    }

    public var customMirror: Mirror { Mirror(self, children: [:]) }
}
