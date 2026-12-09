import CryptoKit
import SwiftailBase

package struct WrappedAuthKey: Sendable {
    package let controlValue: String
    let credential: NodeKeySignature
    private let wrappingKey: Curve25519.Signing.PrivateKey

    static let maximumByteCount = 16 * 1_024
    static let wrappedPrivateKeyByteCount = 64

    package init?(parsing authKey: String) throws(TKAError) {
        let text = Array(authKey.utf8)
        guard let marker = text.firstRange(of: Array("--TL".utf8)) else { return nil }
        let suffix = text[marker.upperBound...]
        guard text.count <= Self.maximumByteCount,
            let dash = suffix.firstIndex(of: UInt8(ascii: "-")),
            let credentialBytes = Self.decodeRawBase64(suffix[..<dash]),
            let privateKey = Self.decodeRawBase64(suffix[(dash + 1)...]),
            let credential = try? NodeKeySignature(decoding: credentialBytes),
            credential.kind == NodeKeySignature.Kind.credential,
            credential.wrappingPublicKey.count == 32,
            privateKey.count == Self.wrappedPrivateKeyByteCount,
            let wrappingKey = try? Curve25519.Signing.PrivateKey(rawRepresentation: privateKey[..<32])
        else { throw .invalidAuthKey }
        let publicKey = Array(wrappingKey.publicKey.rawRepresentation)
        guard publicKey == Array(privateKey[32...]), publicKey == credential.wrappingPublicKey else { throw .invalidAuthKey }
        controlValue = String(decoding: text[..<marker.lowerBound], as: UTF8.self)
        self.credential = credential
        self.wrappingKey = wrappingKey
    }

    package func keySignature(for nodeKey: NodePublicKey) throws(TKAError) -> [UInt8] {
        var signature = NodeKeySignature(kind: NodeKeySignature.Kind.rotation, publicKey: nodeKey.binaryForm, nested: credential)
        try signature.sign(with: wrappingKey)
        return signature.serialized()
    }

    private static func decodeRawBase64(_ text: ArraySlice<UInt8>) -> [UInt8]? {
        var bytes: [UInt8] = []
        var buffer: UInt32 = 0
        var bitCount: UInt32 = 0
        for character in text {
            let value: UInt8
            switch character {
            case UInt8(ascii: "A")...UInt8(ascii: "Z"): value = character - UInt8(ascii: "A")
            case UInt8(ascii: "a")...UInt8(ascii: "z"): value = character - UInt8(ascii: "a") + 26
            case UInt8(ascii: "0")...UInt8(ascii: "9"): value = character - UInt8(ascii: "0") + 52
            case UInt8(ascii: "+"): value = 62
            case UInt8(ascii: "/"): value = 63
            default: return nil
            }
            buffer = buffer << 6 | UInt32(value)
            bitCount += 6
            if bitCount >= 8 {
                bitCount -= 8
                bytes.append(UInt8(truncatingIfNeeded: buffer >> bitCount))
                buffer &= (1 << bitCount) - 1
            }
        }
        guard bitCount < 6, buffer == 0 else { return nil }
        return bytes
    }
}

extension WrappedAuthKey: CustomStringConvertible, CustomReflectable {
    package var description: String { "WrappedAuthKey(<redacted>)" }

    package var customMirror: Mirror { Mirror(self, children: []) }
}

extension NodeKeySignature {
    mutating func sign(with key: Curve25519.Signing.PrivateKey) throws(TKAError) {
        do {
            signature = Array(try key.signature(for: signatureHash))
        } catch {
            throw .signingFailed
        }
    }
}
