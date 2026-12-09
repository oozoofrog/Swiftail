import CryptoKit
import Foundation

public enum NaClSecretBox {
    public static let keyByteCount = 32
    public static let nonceByteCount = 24
    public static let overhead = 16

    public static func seal(_ plaintext: some DataProtocol, nonce: [UInt8], key: [UInt8]) throws(CryptoError) -> [UInt8] {
        guard key.count == keyByteCount, nonce.count == nonceByteCount else { throw CryptoError.invalidLength }
        let message = Array(plaintext)
        let stream = Salsa20.xsalsa20Keystream(key: key, nonce: nonce, count: 32 + message.count)
        let ciphertext = zip(message, stream.dropFirst(32)).map(^)
        let tag = Poly1305.authenticate(ciphertext, key: Array(stream[0..<32]))
        return tag + ciphertext
    }

    public static func open(_ box: some DataProtocol, nonce: [UInt8], key: [UInt8]) throws(CryptoError) -> [UInt8] {
        guard key.count == keyByteCount, nonce.count == nonceByteCount else { throw CryptoError.invalidLength }
        let bytes = Array(box)
        guard bytes.count >= overhead else { throw CryptoError.invalidLength }
        let tag = Array(bytes[0..<overhead])
        let ciphertext = Array(bytes[overhead...])
        let stream = Salsa20.xsalsa20Keystream(key: key, nonce: nonce, count: 32 + ciphertext.count)
        let expected = Poly1305.authenticate(ciphertext, key: Array(stream[0..<32]))
        guard constantTimeEqual(tag, expected) else { throw CryptoError.authenticationFailed }
        return zip(ciphertext, stream.dropFirst(32)).map(^)
    }
}

public enum NaClBox {
    public static func sharedKey(privateKey: [UInt8], peerPublicKey: [UInt8]) throws(CryptoError) -> [UInt8] {
        guard privateKey.count == 32, peerPublicKey.count == 32 else { throw CryptoError.invalidLength }
        guard let priv = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKey),
              let secret = X25519.sharedSecret(priv, peerPublicKey)
        else { throw CryptoError.invalidKey }
        return Salsa20.hsalsa20(key: secret, input: [UInt8](repeating: 0, count: 16))
    }
}

public enum XChaCha20Poly1305 {
    public static let keyByteCount = 32
    public static let nonceByteCount = 24

    private static func subkeyAndNonce(key: [UInt8], nonce: [UInt8]) throws(CryptoError) -> (SymmetricKey, ChaChaPoly.Nonce) {
        guard key.count == keyByteCount, nonce.count == nonceByteCount else { throw .invalidLength }
        let subkey = hchacha20(key: key, input: Array(nonce[0..<16]))
        guard let chachaNonce = try? ChaChaPoly.Nonce(data: [UInt8](repeating: 0, count: 4) + nonce[16..<24]) else {
            throw .invalidLength
        }
        return (SymmetricKey(data: subkey), chachaNonce)
    }

    public static func seal(_ plaintext: some DataProtocol, key: [UInt8], nonce: [UInt8], authenticating aad: some DataProtocol) throws(CryptoError) -> [UInt8] {
        let (subkey, chachaNonce) = try subkeyAndNonce(key: key, nonce: nonce)
        guard let box = try? ChaChaPoly.seal(plaintext, using: subkey, nonce: chachaNonce, authenticating: aad) else {
            throw .invalidLength
        }
        return Array(box.ciphertext) + Array(box.tag)
    }

    public static func open(_ sealed: some DataProtocol, key: [UInt8], nonce: [UInt8], authenticating aad: some DataProtocol) throws(CryptoError) -> [UInt8] {
        let (subkey, chachaNonce) = try subkeyAndNonce(key: key, nonce: nonce)
        let bytes = Array(sealed)
        guard bytes.count >= 16 else { throw CryptoError.invalidLength }
        guard let box = try? ChaChaPoly.SealedBox(
            nonce: chachaNonce,
            ciphertext: bytes[0..<(bytes.count - 16)],
            tag: bytes[(bytes.count - 16)...]
        ) else { throw .invalidLength }
        guard let plaintext = try? ChaChaPoly.open(box, using: subkey, authenticating: aad) else {
            throw .authenticationFailed
        }
        return Array(plaintext)
    }
}
