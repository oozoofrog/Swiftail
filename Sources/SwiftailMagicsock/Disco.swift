import CryptoKit
import SwiftailBase
import SwiftailCrypto

struct TransactionID: Hashable, Sendable {
    static let byteCount = 12

    let bytes: [UInt8]

    init?(_ bytes: some Collection<UInt8>) {
        guard bytes.count == Self.byteCount else { return nil }
        self.bytes = Array(bytes)
    }

    static func random(using generator: inout some RandomNumberGenerator) -> TransactionID {
        TransactionID(storage: [UInt8].random(count: byteCount, using: &generator))
    }

    private init(storage: [UInt8]) {
        bytes = storage
    }
}

enum DiscoError: Error, Sendable, Equatable {
    case malformed
    case unknownType(UInt8)
    case authenticationFailed
    case invalidKey
}

struct DiscoSharedKey: Sendable, OpaqueReflectable {
    private let key: [UInt8]

    init(privateKey: Curve25519.KeyAgreement.PrivateKey, peerPublicKey: DiscoPublicKey) throws(DiscoError) {
        do {
            key = try NaClBox.sharedKey(privateKey: Array(privateKey.rawRepresentation), peerPublicKey: peerPublicKey.rawValue)
        } catch {
            throw .invalidKey
        }
    }

    func seal(_ plaintext: [UInt8], nonce: [UInt8]) -> [UInt8] {
        guard let sealed = try? NaClSecretBox.seal(plaintext, nonce: nonce, key: key) else {
            preconditionFailure("The disco nonce must be \(NaClSecretBox.nonceByteCount) bytes long")
        }
        return sealed
    }

    func open(_ box: ArraySlice<UInt8>, nonce: [UInt8]) throws(DiscoError) -> [UInt8] {
        do {
            return try NaClSecretBox.open(box, nonce: nonce, key: key)
        } catch {
            switch error {
            case .invalidLength: throw .malformed
            case .authenticationFailed, .invalidKey: throw .authenticationFailed
            }
        }
    }
}

enum DiscoMessage: Sendable, Equatable {
    case ping(TransactionID, nodeKey: NodePublicKey?)
    case pong(TransactionID, source: IPEndpoint)
    case callMeMaybe([IPEndpoint])

    private enum Kind: UInt8 {
        case ping = 0x01
        case pong = 0x02
        case callMeMaybe = 0x03
    }

    private static let headerLength = 2
    private static let transactionIDLength = TransactionID.byteCount
    private static let pongBodyLength = transactionIDLength + endpointLength
    private static let endpointLength = 18

    init(parsing plaintext: [UInt8]) throws(DiscoError) {
        guard plaintext.count >= Self.headerLength else { throw .malformed }
        guard let kind = Kind(rawValue: plaintext[0]) else { throw .unknownType(plaintext[0]) }
        let version = plaintext[1]
        let body = plaintext[Self.headerLength...]

        switch kind {
        case .ping:
            guard let txID = TransactionID(body.prefix(Self.transactionIDLength)) else { throw .malformed }
            let extra = body.dropFirst(Self.transactionIDLength)
            let nodeKey = NodePublicKey(rawValue: extra.prefix(NodePublicKey.byteCount)).flatMap { $0.isZero ? nil : $0 }
            self = .ping(txID, nodeKey: nodeKey)
        case .pong:
            guard body.count >= Self.pongBodyLength,
                  let txID = TransactionID(body.prefix(Self.transactionIDLength)),
                  let source = Self.endpoint(from: body.dropFirst(Self.transactionIDLength).prefix(Self.endpointLength))
            else { throw .malformed }
            self = .pong(txID, source: source)
        case .callMeMaybe:
            guard version == 0, !body.isEmpty, body.count.isMultiple(of: Self.endpointLength) else {
                self = .callMeMaybe([])
                return
            }
            var endpoints: [IPEndpoint] = []
            endpoints.reserveCapacity(body.count / Self.endpointLength)
            var offset = body.startIndex
            while offset < body.endIndex {
                let end = offset + Self.endpointLength
                guard let endpoint = Self.endpoint(from: body[offset..<end]) else { throw .malformed }
                endpoints.append(endpoint)
                offset = end
            }
            self = .callMeMaybe(endpoints)
        }
    }

    var plaintext: [UInt8] {
        switch self {
        case .ping(let txID, let nodeKey):
            [Kind.ping.rawValue, 0] + txID.bytes + (nodeKey.flatMap { $0.isZero ? nil : $0.rawValue } ?? [])
        case .pong(let txID, let source):
            [Kind.pong.rawValue, 0] + txID.bytes + Self.wireBytes(of: source)
        case .callMeMaybe(let endpoints):
            [Kind.callMeMaybe.rawValue, 0] + endpoints.flatMap(Self.wireBytes(of:))
        }
    }

    private static func endpoint(from bytes: ArraySlice<UInt8>) -> IPEndpoint? {
        guard bytes.count == endpointLength,
              let address = IPAddress(bytes: bytes.prefix(16))?.unmapped
        else { return nil }
        return IPEndpoint(address: address, port: bytes.bigEndianUInt16(at: 16))
    }

    private static func wireBytes(of endpoint: IPEndpoint) -> [UInt8] {
        endpoint.address.mappedIPv6Bytes + endpoint.port.bigEndianBytes
    }
}

enum DiscoPacket {
    static let magic: [UInt8] = [0x54, 0x53, 0xF0, 0x9F, 0x92, 0xAC]
    static let classificationLength = 38

    private static let senderKeyRange = 6..<38
    private static let nonceRange = 38..<62
    private static let sealedStart = 62
    private static let minimumOpenableLength = sealedStart + NaClSecretBox.overhead

    static func isDisco(_ bytes: [UInt8]) -> Bool {
        bytes.count >= classificationLength && bytes.starts(with: magic)
    }

    static func senderKey(of bytes: [UInt8]) -> DiscoPublicKey? {
        guard isDisco(bytes) else { return nil }
        return DiscoPublicKey(rawValue: bytes[senderKeyRange])
    }

    static func seal(_ message: DiscoMessage, sender: DiscoPublicKey, sharedKey: DiscoSharedKey, nonce: [UInt8]) -> [UInt8] {
        magic + sender.rawValue + nonce + sharedKey.seal(message.plaintext, nonce: nonce)
    }

    static func open(_ bytes: [UInt8], sharedKey: DiscoSharedKey) throws(DiscoError) -> DiscoMessage {
        guard isDisco(bytes), bytes.count >= minimumOpenableLength else { throw .malformed }
        let plaintext = try sharedKey.open(bytes[sealedStart...], nonce: Array(bytes[nonceRange]))
        return try DiscoMessage(parsing: plaintext)
    }
}
