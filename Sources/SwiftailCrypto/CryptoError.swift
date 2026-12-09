import CryptoKit
import Foundation

public enum CryptoError: Error, Sendable, Equatable {
    case invalidLength
    case authenticationFailed
    case invalidKey
}

public func constantTimeEqual(_ a: [UInt8], _ b: [UInt8]) -> Bool {
    guard a.count == b.count else { return false }
    var diff: UInt8 = 0
    for i in 0..<a.count { diff |= a[i] ^ b[i] }
    return diff == 0
}

package enum X25519 {
    package static func sharedSecret(_ privateKey: Curve25519.KeyAgreement.PrivateKey, _ publicKey: [UInt8]) -> [UInt8]? {
        guard let peer = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: publicKey),
              let secret = try? privateKey.sharedSecretFromKeyAgreement(with: peer).withUnsafeBytes({ Array($0) }),
              !constantTimeEqual(secret, [UInt8](repeating: 0, count: 32))
        else { return nil }
        return secret
    }
}

package enum CounterAEAD {
    package static let tagSize = 16

    package static func seal(_ plaintext: [UInt8], key: SymmetricKey, counter: UInt64, littleEndian: Bool = true, authenticating aad: [UInt8] = []) -> [UInt8] {
        var sealed: [UInt8] = []
        sealed.reserveCapacity(plaintext.count + tagSize)
        seal(plaintext, key: key, counter: counter, littleEndian: littleEndian, authenticating: aad, appendingTo: &sealed)
        return sealed
    }

    package static func seal(_ plaintext: [UInt8], key: SymmetricKey, counter: UInt64, littleEndian: Bool = true, authenticating aad: [UInt8] = [], appendingTo output: inout [UInt8]) {
        do {
            let box = try ChaChaPoly.seal(plaintext, using: key, nonce: nonce(counter, littleEndian: littleEndian), authenticating: aad)
            output.append(contentsOf: box.ciphertext)
            output.append(contentsOf: box.tag)
        } catch {
            preconditionFailure("ChaChaPoly.seal cannot fail with a fixed-length key and nonce: \(type(of: error))")
        }
    }

    package static func open(_ sealed: some DataProtocol, key: SymmetricKey, counter: UInt64, littleEndian: Bool = true, authenticating aad: [UInt8] = []) -> [UInt8]? {
        guard sealed.count >= tagSize,
              let box = try? ChaChaPoly.SealedBox(nonce: nonce(counter, littleEndian: littleEndian), ciphertext: sealed.dropLast(tagSize), tag: sealed.suffix(tagSize)),
              let plaintext = try? ChaChaPoly.open(box, using: key, authenticating: aad)
        else { return nil }
        return Array(plaintext)
    }

    private static func nonce(_ counter: UInt64, littleEndian: Bool) throws -> ChaChaPoly.Nonce {
        var bytes = Data(count: 12)
        for offset in 0..<8 {
            bytes[4 + offset] = UInt8(truncatingIfNeeded: counter >> UInt64(8 * (littleEndian ? offset : 7 - offset)))
        }
        return try ChaChaPoly.Nonce(data: bytes)
    }
}

extension FixedWidthInteger {
    @inline(__always) func rotatedRight(_ n: Self) -> Self { (self >> n) | (self << (Self(Self.bitWidth) - n)) }
    @inline(__always) func rotatedLeft(_ n: Self) -> Self { (self << n) | (self >> (Self(Self.bitWidth) - n)) }

    init(littleEndianBytes bytes: [UInt8], at offset: Int) {
        self = (0..<(Self.bitWidth / 8)).reduce(0) { $0 | Self(bytes[offset + $1]) << (8 * $1) }
    }

    var littleEndianBytes: [UInt8] {
        (0..<(Self.bitWidth / 8)).map { UInt8(truncatingIfNeeded: self >> (8 * $0)) }
    }

    func appendLittleEndian(to output: inout [UInt8]) {
        for i in 0..<(Self.bitWidth / 8) { output.append(UInt8(truncatingIfNeeded: self >> (8 * i))) }
    }

    func writeLittleEndian(to output: inout [UInt8], at offset: Int) {
        for i in 0..<(Self.bitWidth / 8) { output[offset + i] = UInt8(truncatingIfNeeded: self >> (8 * i)) }
    }
}
