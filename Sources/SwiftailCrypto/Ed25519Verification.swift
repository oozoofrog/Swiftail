import CryptoKit

public enum Ed25519Verification {
    public static func isValidZIP215(signature: [UInt8], message: [UInt8], publicKey: [UInt8]) -> Bool {
        guard let input = Input(signature: signature, message: message, publicKey: publicKey),
              let r = EdwardsPoint(encoding: Array(signature[0..<32]))
        else { return false }
        return (input.computedR - r).multipliedByCofactor().isIdentity
    }

    public static func isValidStandard(signature: [UInt8], message: [UInt8], publicKey: [UInt8]) -> Bool {
        guard let input = Input(signature: signature, message: message, publicKey: publicKey) else { return false }
        return input.computedR.encoding == Array(signature[0..<32])
    }

    private struct Input {
        let computedR: EdwardsPoint

        init?(signature: [UInt8], message: [UInt8], publicKey: [UInt8]) {
            guard signature.count == 64, publicKey.count == 32, signature[63] & 0b1110_0000 == 0,
                  let a = EdwardsPoint(encoding: publicKey),
                  let s = Scalar(canonicalBytes: Array(signature[32..<64]))
            else { return nil }
            var hash = SHA512()
            hash.update(data: signature[0..<32])
            hash.update(data: publicKey)
            hash.update(data: message)
            let k = Scalar(reducing: Array(hash.finalize()))
            computedR = EdwardsPoint.varTimeDoubleScalarBaseMultiply(k, -a, s)
        }
    }
}
