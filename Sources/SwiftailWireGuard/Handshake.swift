import CryptoKit
import SwiftailBase
import SwiftailCrypto

struct TAI64N: Comparable {
    static let size = 12
    private static let base: UInt64 = 0x4000_0000_0000_000a
    private static let whitenerMask: UInt32 = 0x0100_0000 - 1

    let bytes: [UInt8]

    init(sinceUnixEpoch elapsed: Duration) {
        let (seconds, attoseconds) = elapsed.components
        let tai = Self.base + UInt64(clamping: seconds)
        let nanoseconds = UInt32(clamping: attoseconds / 1_000_000_000) & ~Self.whitenerMask
        bytes = tai.bigEndianBytes + nanoseconds.bigEndianBytes
    }

    init?(bytes: [UInt8]) {
        guard bytes.count == Self.size else { return nil }
        self.bytes = bytes
    }

    static func < (lhs: TAI64N, rhs: TAI64N) -> Bool {
        lhs.bytes.lexicographicallyPrecedes(rhs.bytes)
    }
}

struct SymmetricState {
    private(set) var chainingKey: [UInt8]
    private(set) var hash: [UInt8]

    static let initial: SymmetricState = {
        let chainingKey = BLAKE2s.hash(Array("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s".utf8))
        let hash = BLAKE2s.hash(chainingKey + Array("WireGuard v1 zx2c4 Jason@zx2c4.com".utf8))
        return SymmetricState(chainingKey: chainingKey, hash: hash)
    }()

    mutating func mixHash(_ data: [UInt8]) {
        hash = BLAKE2s.hash(hash + data)
    }

    mutating func mixKey(_ input: [UInt8]) {
        chainingKey = HKDFBLAKE2s.derive(chainingKey: chainingKey, input: input, outputCount: 1)[0]
    }

    mutating func mixKeyAndDeriveKey(_ input: [UInt8]) -> SymmetricKey {
        let outputs = HKDFBLAKE2s.derive(chainingKey: chainingKey, input: input, outputCount: 2)
        chainingKey = outputs[0]
        return SymmetricKey(data: outputs[1])
    }

    mutating func mixPresharedKey(_ presharedKey: [UInt8]) -> SymmetricKey {
        let outputs = HKDFBLAKE2s.derive(chainingKey: chainingKey, input: presharedKey, outputCount: 3)
        chainingKey = outputs[0]
        mixHash(outputs[1])
        return SymmetricKey(data: outputs[2])
    }

    mutating func encryptAndHash(_ plaintext: [UInt8], key: SymmetricKey) -> [UInt8] {
        let ciphertext = CounterAEAD.seal(plaintext, key: key, counter: 0, littleEndian: true, authenticating: hash)
        mixHash(ciphertext)
        return ciphertext
    }

    mutating func decryptAndHash(_ ciphertext: [UInt8], key: SymmetricKey) -> [UInt8]? {
        guard let plaintext = CounterAEAD.open(ciphertext, key: key, counter: 0, littleEndian: true, authenticating: hash) else { return nil }
        mixHash(ciphertext)
        return plaintext
    }

    func split() -> (first: SymmetricKey, second: SymmetricKey) {
        let outputs = HKDFBLAKE2s.derive(chainingKey: chainingKey, input: [], outputCount: 2)
        return (SymmetricKey(data: outputs[0]), SymmetricKey(data: outputs[1]))
    }
}

enum Handshake {
    private static let presharedKey = [UInt8](repeating: 0, count: 32)

    static func makeInitiation(
        localStatic: Curve25519.KeyAgreement.PrivateKey,
        remoteStatic: PublicKey,
        staticStaticSecret: [UInt8],
        timestamp: TAI64N,
        localIndex: UInt32,
        ephemeral: Curve25519.KeyAgreement.PrivateKey
    ) -> (Initiation, PendingHandshake)? {
        var state = SymmetricState.initial
        state.mixHash(remoteStatic.rawValue)

        let ephemeralPublic = Array(ephemeral.publicKey.rawRepresentation)
        state.mixKey(ephemeralPublic)
        state.mixHash(ephemeralPublic)

        guard let es = X25519.sharedSecret(ephemeral, remoteStatic.rawValue) else { return nil }
        let staticKey = state.mixKeyAndDeriveKey(es)
        let encryptedStatic = state.encryptAndHash(Array(localStatic.publicKey.rawRepresentation), key: staticKey)

        let timestampKey = state.mixKeyAndDeriveKey(staticStaticSecret)
        let encryptedTimestamp = state.encryptAndHash(timestamp.bytes, key: timestampKey)

        let message = Initiation(
            sender: localIndex,
            ephemeral: ephemeralPublic,
            encryptedStatic: encryptedStatic,
            encryptedTimestamp: encryptedTimestamp
        )
        return (message, PendingHandshake(localIndex: localIndex, state: state, ephemeral: ephemeral))
    }

    static func openInitiation(_ message: Initiation, localStatic: Curve25519.KeyAgreement.PrivateKey) -> OpenedInitiation? {
        var state = SymmetricState.initial
        state.mixHash(Array(localStatic.publicKey.rawRepresentation))
        state.mixHash(message.ephemeral)
        state.mixKey(message.ephemeral)

        guard let es = X25519.sharedSecret(localStatic, message.ephemeral) else { return nil }
        let staticKey = state.mixKeyAndDeriveKey(es)
        guard let staticBytes = state.decryptAndHash(message.encryptedStatic, key: staticKey),
              let initiator = PublicKey(rawValue: staticBytes)
        else { return nil }
        return OpenedInitiation(initiator: initiator, message: message, state: state)
    }

    static func authenticate(_ opened: OpenedInitiation, staticStaticSecret: [UInt8]) -> AuthenticatedInitiation? {
        var state = opened.state
        let timestampKey = state.mixKeyAndDeriveKey(staticStaticSecret)
        guard let timestampBytes = state.decryptAndHash(opened.message.encryptedTimestamp, key: timestampKey),
              let timestamp = TAI64N(bytes: timestampBytes)
        else { return nil }
        return AuthenticatedInitiation(
            initiator: opened.initiator,
            sender: opened.message.sender,
            ephemeral: opened.message.ephemeral,
            timestamp: timestamp,
            state: state
        )
    }

    static func makeResponse(
        to initiation: AuthenticatedInitiation,
        localIndex: UInt32,
        ephemeral: Curve25519.KeyAgreement.PrivateKey
    ) -> (Response, SessionKeys)? {
        var state = initiation.state
        let ephemeralPublic = Array(ephemeral.publicKey.rawRepresentation)
        state.mixHash(ephemeralPublic)
        state.mixKey(ephemeralPublic)

        guard let ee = X25519.sharedSecret(ephemeral, initiation.ephemeral),
              let se = X25519.sharedSecret(ephemeral, initiation.initiator.rawValue)
        else { return nil }
        state.mixKey(ee)
        state.mixKey(se)

        let key = state.mixPresharedKey(presharedKey)
        let encryptedNothing = state.encryptAndHash([], key: key)

        let message = Response(
            sender: localIndex,
            receiver: initiation.sender,
            ephemeral: ephemeralPublic,
            encryptedNothing: encryptedNothing
        )
        let (receive, send) = state.split()
        return (message, SessionKeys(send: send, receive: receive))
    }

    static func consumeResponse(
        _ message: Response,
        pending: PendingHandshake,
        localStatic: Curve25519.KeyAgreement.PrivateKey
    ) -> SessionKeys? {
        var state = pending.state
        state.mixHash(message.ephemeral)
        state.mixKey(message.ephemeral)

        guard let ee = X25519.sharedSecret(pending.ephemeral, message.ephemeral),
              let se = X25519.sharedSecret(localStatic, message.ephemeral)
        else { return nil }
        state.mixKey(ee)
        state.mixKey(se)

        let key = state.mixPresharedKey(presharedKey)
        guard state.decryptAndHash(message.encryptedNothing, key: key) != nil else { return nil }
        let (send, receive) = state.split()
        return SessionKeys(send: send, receive: receive)
    }
}

struct PendingHandshake {
    let localIndex: UInt32
    let state: SymmetricState
    let ephemeral: Curve25519.KeyAgreement.PrivateKey
}

struct OpenedInitiation {
    let initiator: PublicKey
    let message: Initiation
    let state: SymmetricState
}

struct AuthenticatedInitiation {
    let initiator: PublicKey
    let sender: UInt32
    let ephemeral: [UInt8]
    let timestamp: TAI64N
    let state: SymmetricState
}

struct SessionKeys {
    let send: SymmetricKey
    let receive: SymmetricKey
}
