import Foundation

private protocol BLAKE2Parameters {
    associatedtype Word: FixedWidthInteger & UnsignedInteger & Sendable
    static var iv: [Word] { get }
    static var rotations: (Word, Word, Word, Word) { get }
}

private enum BLAKE2Constants {
    static let sigma: [[Int]] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    ]
    static let lanes = [(0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
                        (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)]
}

private struct BLAKE2Core<Parameters: BLAKE2Parameters>: Sendable {
    typealias Word = Parameters.Word
    private static var blockBytes: Int { Word.bitWidth * 2 }
    private static var maxOutputBytes: Int { Word.bitWidth }

    private var h: [Word]
    private var buffer: [UInt8] = []
    private var compressed: UInt64 = 0
    private let outputByteCount: Int

    init(outputByteCount: Int, key: [UInt8], name: String) {
        precondition((1...Self.maxOutputBytes).contains(outputByteCount), "\(name) output length must be in 1...\(Self.maxOutputBytes)")
        precondition(key.count <= Self.maxOutputBytes, "\(name) keys can be at most \(Self.maxOutputBytes) bytes")
        self.outputByteCount = outputByteCount
        h = Parameters.iv
        h[0] ^= Word(0x0101_0000) ^ (Word(key.count) << 8) ^ Word(outputByteCount)
        if !key.isEmpty { buffer = key + [UInt8](repeating: 0, count: Self.blockBytes - key.count) }
    }

    mutating func update(_ data: some DataProtocol) {
        for byte in data {
            if buffer.count == Self.blockBytes {
                compressed += UInt64(Self.blockBytes)
                Self.compress(&h, block: buffer, counter: compressed, isLast: false)
                buffer.removeAll(keepingCapacity: true)
            }
            buffer.append(byte)
        }
    }

    func finalize() -> [UInt8] {
        var state = h
        let block = buffer + [UInt8](repeating: 0, count: Self.blockBytes - buffer.count)
        Self.compress(&state, block: block, counter: compressed + UInt64(buffer.count), isLast: true)
        return Array(state.flatMap(\.littleEndianBytes)[0..<outputByteCount])
    }

    private static func compress(_ h: inout [Word], block: [UInt8], counter: UInt64, isLast: Bool) {
        let m = (0..<16).map { Word(littleEndianBytes: block, at: $0 * (Word.bitWidth / 8)) }
        var v = h + Parameters.iv
        v[12] ^= Word(truncatingIfNeeded: counter)
        if Word.bitWidth == 32 { v[13] ^= Word(truncatingIfNeeded: counter >> 32) }
        if isLast { v[14] = ~v[14] }
        let (r1, r2, r3, r4) = Parameters.rotations
        let roundCount = Word.bitWidth == 32 ? 10 : 12

        for round in 0..<roundCount {
            let s = BLAKE2Constants.sigma[round % 10]
            for (step, (a, b, c, d)) in BLAKE2Constants.lanes.enumerated() {
                v[a] = v[a] &+ v[b] &+ m[s[2 * step]]
                v[d] = (v[d] ^ v[a]).rotatedRight(r1)
                v[c] = v[c] &+ v[d]
                v[b] = (v[b] ^ v[c]).rotatedRight(r2)
                v[a] = v[a] &+ v[b] &+ m[s[2 * step + 1]]
                v[d] = (v[d] ^ v[a]).rotatedRight(r3)
                v[c] = v[c] &+ v[d]
                v[b] = (v[b] ^ v[c]).rotatedRight(r4)
            }
        }
        for i in 0..<8 { h[i] ^= v[i] ^ v[i + 8] }
    }
}

private enum BLAKE2sParameters: BLAKE2Parameters {
    static let iv: [UInt32] = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
    static let rotations: (UInt32, UInt32, UInt32, UInt32) = (16, 12, 8, 7)
}

private enum BLAKE2bParameters: BLAKE2Parameters {
    static let iv: [UInt64] = [
        0x6A09_E667_F3BC_C908, 0xBB67_AE85_84CA_A73B, 0x3C6E_F372_FE94_F82B, 0xA54F_F53A_5F1D_36F1,
        0x510E_527F_ADE6_82D1, 0x9B05_688C_2B3E_6C1F, 0x1F83_D9AB_FB41_BD6B, 0x5BE0_CD19_137E_2179,
    ]
    static let rotations: (UInt64, UInt64, UInt64, UInt64) = (32, 24, 16, 63)
}

public struct BLAKE2s: Sendable {
    private var core: BLAKE2Core<BLAKE2sParameters>

    public init(outputByteCount: Int = 32, key: [UInt8] = []) {
        core = BLAKE2Core(outputByteCount: outputByteCount, key: key, name: "BLAKE2s")
    }

    public mutating func update(_ data: some DataProtocol) { core.update(data) }

    public func finalize() -> [UInt8] { core.finalize() }

    public static func hash(_ data: some DataProtocol, outputByteCount: Int = 32, key: [UInt8] = []) -> [UInt8] {
        var hasher = BLAKE2s(outputByteCount: outputByteCount, key: key)
        hasher.update(data)
        return hasher.finalize()
    }
}

public struct BLAKE2b: Sendable {
    private var core: BLAKE2Core<BLAKE2bParameters>

    public init(outputByteCount: Int = 64, key: [UInt8] = []) {
        core = BLAKE2Core(outputByteCount: outputByteCount, key: key, name: "BLAKE2b")
    }

    public mutating func update(_ data: some DataProtocol) { core.update(data) }

    public func finalize() -> [UInt8] { core.finalize() }

    public static func hash(_ data: some DataProtocol, outputByteCount: Int = 64, key: [UInt8] = []) -> [UInt8] {
        var hasher = BLAKE2b(outputByteCount: outputByteCount, key: key)
        hasher.update(data)
        return hasher.finalize()
    }
}

public enum HMACBLAKE2s {
    public static func authenticationCode(for data: some DataProtocol, key: [UInt8]) -> [UInt8] {
        var block = key.count > 64 ? BLAKE2s.hash(key) : key
        block += [UInt8](repeating: 0, count: 64 - block.count)
        var inner = BLAKE2s()
        inner.update(block.map { $0 ^ 0x36 })
        inner.update(data)
        var outer = BLAKE2s()
        outer.update(block.map { $0 ^ 0x5c })
        outer.update(inner.finalize())
        return outer.finalize()
    }
}

public enum HKDFBLAKE2s {
    public static func derive(chainingKey: [UInt8], input: some DataProtocol, outputCount: Int) -> [[UInt8]] {
        precondition((1...3).contains(outputCount), "HKDF output count must be in 1...3")
        let prk = HMACBLAKE2s.authenticationCode(for: input, key: chainingKey)
        var previous: [UInt8] = []
        return (1...outputCount).map { counter in
            previous = HMACBLAKE2s.authenticationCode(for: previous + [UInt8(counter)], key: prk)
            return previous
        }
    }
}
