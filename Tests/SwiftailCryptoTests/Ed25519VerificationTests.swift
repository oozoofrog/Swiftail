import CryptoKit
import Foundation
import Testing

@testable import SwiftailCrypto

private struct RFC8032Vector: Decodable {
    let name: String
    let publicKey: String
    let message: String
    let signature: String
}

private struct GoVerdicts: Decodable {
    let go: String
    let ed25519consensus: String
    let caseCount: Int
    let cases: [GoCase]
}

private struct GoCase: Decodable {
    let kind: String
    let index: Int
    let publicKey: String
    let signature: String
    let message: String
    let zip215: Bool
    let standard: Bool
}

private func loadJSON<T: Decodable>(_ name: String, as type: T.Type) throws -> T {
    let url = try #require(Bundle.module.url(forResource: name, withExtension: "json", subdirectory: "Vectors"))
    return try JSONDecoder().decode(type, from: Data(contentsOf: url))
}

private func hexString(_ bytes: [UInt8]) -> String {
    bytes.map { String(format: "%02x", $0) }.joined()
}

private func disagreements(_ cases: [GoCase]) -> [String] {
    cases.flatMap { c -> [String] in
        let signature = bytes(c.signature), message = bytes(c.message), publicKey = bytes(c.publicKey)
        var found: [String] = []
        if Ed25519Verification.isValidZIP215(signature: signature, message: message, publicKey: publicKey) != c.zip215 {
            found.append("\(c.kind)#\(c.index): zip215(Go \(c.zip215))")
        }
        if Ed25519Verification.isValidStandard(signature: signature, message: message, publicKey: publicKey) != c.standard {
            found.append("\(c.kind)#\(c.index): standard(Go \(c.standard))")
        }
        return found
    }
}

private let fixtureTool = ProcessInfo.processInfo.environment["SWIFTAIL_ED25519FIXTURES"].flatMap { $0.isEmpty ? nil : $0 }

@Suite("Ed25519 verification")
struct Ed25519VerificationTests {
    @Test("RFC 8032 §7.1 vectors pass both rules, and flipping one bit yields false")
    func rfc8032() throws {
        let vectors = try loadJSON("rfc8032-ed25519", as: [RFC8032Vector].self)
        #expect(vectors.count == 5)
        for v in vectors {
            let signature = bytes(v.signature), message = bytes(v.message), publicKey = bytes(v.publicKey)
            #expect(Ed25519Verification.isValidZIP215(signature: signature, message: message, publicKey: publicKey), "TEST \(v.name)")
            #expect(Ed25519Verification.isValidStandard(signature: signature, message: message, publicKey: publicKey), "TEST \(v.name)")
            var tampered = signature
            tampered[0] ^= 1
            #expect(!Ed25519Verification.isValidZIP215(signature: tampered, message: message, publicKey: publicKey))
            #expect(!Ed25519Verification.isValidStandard(signature: tampered, message: message, publicKey: publicKey))
        }
    }

    @Test("Both rules match the Go verdict for every reference case")
    func goVerdicts() throws {
        let verdicts = try loadJSON("ed25519-verify", as: GoVerdicts.self)
        #expect(verdicts.cases.count == verdicts.caseCount)
        let found = disagreements(verdicts.cases)
        #expect(found.isEmpty, "\(found.count) verdicts differ from Go: \(found.prefix(20))")
    }

    @Test("All 196 ZIP-215 vectors pass ZIP-215, and the standard accepts the same set as Go's standard rule")
    func zip215Vectors() throws {
        let zip215 = try loadJSON("ed25519-verify", as: GoVerdicts.self).cases.filter { $0.kind == "zip215" }
        #expect(zip215.count == 196)
        var acceptedByStandard: [Int] = []
        for c in zip215 {
            let signature = bytes(c.signature), message = bytes(c.message), publicKey = bytes(c.publicKey)
            #expect(message == Array("Zcash".utf8))
            #expect(Ed25519Verification.isValidZIP215(signature: signature, message: message, publicKey: publicKey), "ZIP-215 #\(c.index)")
            if Ed25519Verification.isValidStandard(signature: signature, message: message, publicKey: publicKey) {
                acceptedByStandard.append(c.index)
            }
        }
        #expect(acceptedByStandard == zip215.filter(\.standard).map(\.index))
    }

    @Test("CryptoKit signatures pass both rules")
    func cryptoKitSignatures() throws {
        for length in [0, 1, 31, 32, 33, 64, 127, 128, 129, 1000] {
            let key = Curve25519.Signing.PrivateKey()
            let message = (0..<length).map { UInt8(truncatingIfNeeded: $0 &* 7 &+ length) }
            let signature = Array(try key.signature(for: message))
            let publicKey = Array(key.publicKey.rawRepresentation)
            #expect(Ed25519Verification.isValidZIP215(signature: signature, message: message, publicKey: publicKey))
            #expect(Ed25519Verification.isValidStandard(signature: signature, message: message, publicKey: publicKey))
            let other = Array(Curve25519.Signing.PrivateKey().publicKey.rawRepresentation)
            #expect(!Ed25519Verification.isValidZIP215(signature: signature, message: message, publicKey: other))
            #expect(!Ed25519Verification.isValidStandard(signature: signature, message: message, publicKey: other))
        }
    }

    @Test("Inputs of the wrong length return false without trapping")
    func wrongLengths() throws {
        let v = try #require(try loadJSON("rfc8032-ed25519", as: [RFC8032Vector].self).first)
        let signature = bytes(v.signature), publicKey = bytes(v.publicKey)
        for n in [0, 1, 32, 63, 65, 128] {
            let s = Array((signature + signature).prefix(n))
            #expect(!Ed25519Verification.isValidZIP215(signature: s, message: [], publicKey: publicKey))
            #expect(!Ed25519Verification.isValidStandard(signature: s, message: [], publicKey: publicKey))
        }
        for n in [0, 1, 31, 33, 64] {
            let k = Array((publicKey + publicKey).prefix(n))
            #expect(!Ed25519Verification.isValidZIP215(signature: signature, message: [], publicKey: k))
            #expect(!Ed25519Verification.isValidStandard(signature: signature, message: [], publicKey: k))
        }
    }

    @Test("Matches fresh reference values from the Go tool", .enabled(if: fixtureTool != nil))
    func freshGoVerdicts() throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: try #require(fixtureTool))
        let output = Pipe()
        process.standardOutput = output
        try process.run()
        let data = try output.fileHandleForReading.readToEnd() ?? Data()
        process.waitUntilExit()
        #expect(process.terminationStatus == 0)
        let verdicts = try JSONDecoder().decode(GoVerdicts.self, from: data)
        #expect(verdicts.cases.count == verdicts.caseCount && verdicts.caseCount > 0)
        let found = disagreements(verdicts.cases)
        #expect(found.isEmpty, "Verdicts differing from Go (\(verdicts.go), ed25519consensus \(verdicts.ed25519consensus)): \(found.count) total, \(found.prefix(20))")
    }

    @Test("Verification speed (prints the average time per signature)")
    func speed() throws {
        let v = try #require(try loadJSON("rfc8032-ed25519", as: [RFC8032Vector].self).last)
        let signature = bytes(v.signature), message = bytes(v.message), publicKey = bytes(v.publicKey)
        let rounds = 200
        let clock = ContinuousClock()
        var accepted = 0
        let zip215 = clock.measure {
            for _ in 0..<rounds where Ed25519Verification.isValidZIP215(signature: signature, message: message, publicKey: publicKey) { accepted += 1 }
        }
        let standard = clock.measure {
            for _ in 0..<rounds where Ed25519Verification.isValidStandard(signature: signature, message: message, publicKey: publicKey) { accepted += 1 }
        }
        #expect(accepted == 2 * rounds)
        print("Average Ed25519 verification time: ZIP-215 \(zip215 / rounds), standard \(standard / rounds)")
    }
}

@Suite("edwards25519 components")
struct Edwards25519PartsTests {
    private static func pPlus(_ n: UInt8) -> [UInt8] {
        var b = [UInt8](repeating: 0xff, count: 32)
        b[0] = 0xed + n
        b[31] = 0x7f
        return b
    }

    private static func small(_ n: UInt8) -> [UInt8] { [n] + [UInt8](repeating: 0, count: 31) }

    @Test("Field element decoding boundaries include 0, 1, p−1, p, p+1, 2^255−1, and the top bit")
    func fieldBoundaries() {
        let pMinusOne = [0xec] + [UInt8](repeating: 0xff, count: 30) + [0x7f]
        #expect(FieldElement(bytes: Self.small(0)).bytes == Self.small(0))
        #expect(FieldElement(bytes: Self.small(1)).bytes == Self.small(1))
        #expect(FieldElement(bytes: pMinusOne).bytes == pMinusOne)
        #expect(FieldElement(bytes: Self.pPlus(0)).bytes == Self.small(0))
        #expect(FieldElement(bytes: Self.pPlus(1)).bytes == Self.small(1))
        #expect(FieldElement(bytes: Self.pPlus(18)).bytes == Self.small(18))
        var topBit = Self.small(5)
        topBit[31] = 0x80
        #expect(FieldElement(bytes: topBit) == FieldElement(bytes: Self.small(5)))
    }

    @Test("Field arithmetic covers overflow, inverses, and square roots")
    func fieldArithmetic() {
        let pMinusOne = FieldElement(bytes: [0xec] + [UInt8](repeating: 0xff, count: 30) + [0x7f])
        #expect(pMinusOne + .one == .zero)
        #expect(FieldElement.zero - .one == pMinusOne)
        #expect(-FieldElement.one == pMinusOne)
        #expect(pMinusOne * pMinusOne == .one)
        #expect(pMinusOne.squared() == .one)
        #expect(FieldElement.zero.inverted() == .zero)
        let x = FieldElement(bytes: (0..<32).map { UInt8(truncatingIfNeeded: $0 &* 37 &+ 11) & ($0 == 31 ? 0x7f : 0xff) })
        #expect(x * x.inverted() == .one)
        #expect(FieldElement.sqrtMinusOne.squared() == pMinusOne)
        let root = FieldElement.squareRootOfRatio(pMinusOne, .one)
        #expect(root?.squared() == pMinusOne && root?.isNegative == false)
        #expect(FieldElement.squareRootOfRatio(FieldElement(bytes: Self.small(2)), .one) == nil)
        #expect(FieldElement.squareRootOfRatio(.zero, .zero) == .zero)
        #expect(FieldElement.squareRootOfRatio(.one, .zero) == nil)
        let four = FieldElement(bytes: Self.small(4))
        #expect(FieldElement.squareRootOfRatio(four, .one) == FieldElement(bytes: Self.small(2)))
    }

    @Test("Scalar canonicality check accepts L−1 and rejects L, L+1, and 2^256−1")
    func scalarCanonical() {
        let order = bytes("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
        var orderMinusOne = order
        orderMinusOne[0] -= 1
        var orderPlusOne = order
        orderPlusOne[0] += 1
        #expect(Scalar(canonicalBytes: Self.small(0)) == .zero)
        #expect(Scalar(canonicalBytes: orderMinusOne) != nil)
        #expect(Scalar(canonicalBytes: order) == nil)
        #expect(Scalar(canonicalBytes: orderPlusOne) == nil)
        #expect(Scalar(canonicalBytes: [UInt8](repeating: 0xff, count: 32)) == nil)
        #expect(Scalar(canonicalBytes: Self.small(0) + [0]) == nil)
    }

    @Test("64-byte scalar reduction of L, L+1, 2^256, and 2^512−1")
    func scalarReduction() throws {
        let order = bytes("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
        let zeros = [UInt8](repeating: 0, count: 32)
        #expect(Scalar(reducing: order + zeros) == .zero)
        var orderPlusOne = order
        orderPlusOne[0] += 1
        #expect(Scalar(reducing: orderPlusOne + zeros) == Scalar(canonicalBytes: Self.small(1)))
        let twoTo256 = try #require(Scalar(canonicalBytes: bytes("1d95988d7431ecd670cf7d73f45befc6feffffffffffffffffffffffffffff0f")))
        #expect(Scalar(reducing: zeros + Self.small(1)) == twoTo256)
        let allOnes = try #require(Scalar(canonicalBytes: bytes("000f9c44e31106a447938568a71b0ed065bef517d273ecce3d9a307c1b419903")))
        #expect(Scalar(reducing: [UInt8](repeating: 0xff, count: 64)) == allOnes)
    }

    @Test("Base point encoding round trip and [L−1]B + B = identity")
    func basepoint() throws {
        let encoding = [0x58] + [UInt8](repeating: 0x66, count: 31)
        #expect(EdwardsPoint.basepoint.encoding == encoding)
        #expect(EdwardsPoint(encoding: encoding)?.encoding == encoding)
        var orderMinusOne = bytes("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
        orderMinusOne[0] -= 1
        let scalar = try #require(Scalar(canonicalBytes: orderMinusOne))
        let point = EdwardsPoint.varTimeDoubleScalarBaseMultiply(.zero, .identity, scalar)
        #expect(point.encoding == (-EdwardsPoint.basepoint).encoding)
        #expect((point + .basepoint).isIdentity)
        #expect(!EdwardsPoint.basepoint.isIdentity)
        #expect((EdwardsPoint.basepoint - .basepoint).isIdentity)
        #expect(EdwardsPoint.basepoint.doubled().encoding == (EdwardsPoint.basepoint + .basepoint).encoding)
    }

    @Test("Point decoding accepts noncanonical encodings and rejects off-curve points and invalid lengths")
    func pointDecoding() throws {
        var signedIdentity = Self.small(1)
        signedIdentity[31] = 0x80
        for e in [Self.small(1), signedIdentity, Self.pPlus(1)] {
            let point = try #require(EdwardsPoint(encoding: e))
            #expect(point.isIdentity)
            #expect(point.encoding == Self.small(1))
        }
        #expect(EdwardsPoint(encoding: Self.pPlus(0))?.encoding == Self.small(0))
        #expect(EdwardsPoint(encoding: Self.pPlus(0))?.multipliedByCofactor().isIdentity == true)
        #expect(EdwardsPoint(encoding: Self.small(2)) == nil)
        #expect(EdwardsPoint(encoding: Self.pPlus(2)) == nil)
        #expect(EdwardsPoint(encoding: Self.small(1) + [0]) == nil)
        #expect(EdwardsPoint(encoding: Array(Self.small(1).prefix(31))) == nil)
    }
}
