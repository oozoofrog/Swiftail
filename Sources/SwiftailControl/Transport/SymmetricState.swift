import CryptoKit
import SwiftailCrypto

struct SymmetricState {
    private(set) var hash: [UInt8]
    private(set) var chainingKey: [UInt8]

    init(protocolName: String) {
        hash = BLAKE2s.hash(Array(protocolName.utf8))
        chainingKey = hash
    }

    mutating func mixHash(_ data: [UInt8]) {
        hash = BLAKE2s.hash(hash + data)
    }

    mutating func mixDH(_ privateKey: Curve25519.KeyAgreement.PrivateKey, _ publicKey: [UInt8]) -> SymmetricKey? {
        guard let secret = X25519.sharedSecret(privateKey, publicKey) else { return nil }
        let outputs = HKDFBLAKE2s.derive(chainingKey: chainingKey, input: secret, outputCount: 2)
        chainingKey = outputs[0]
        return SymmetricKey(data: outputs[1])
    }

    mutating func encryptAndHash(_ plaintext: [UInt8], key: SymmetricKey) -> [UInt8] {
        let ciphertext = CounterAEAD.seal(plaintext, key: key, counter: 0, littleEndian: false, authenticating: hash)
        mixHash(ciphertext)
        return ciphertext
    }

    mutating func decryptAndHash(_ ciphertext: [UInt8], key: SymmetricKey) -> [UInt8]? {
        guard let plaintext = CounterAEAD.open(ciphertext, key: key, counter: 0, littleEndian: false, authenticating: hash) else { return nil }
        mixHash(ciphertext)
        return plaintext
    }

    func split() -> (first: SymmetricKey, second: SymmetricKey) {
        let outputs = HKDFBLAKE2s.derive(chainingKey: chainingKey, input: [], outputCount: 2)
        return (SymmetricKey(data: outputs[0]), SymmetricKey(data: outputs[1]))
    }
}
