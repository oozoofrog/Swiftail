enum Salsa20 {
    fileprivate static let sigma: [UInt32] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]

    private static func quarterRound(_ x: inout [UInt32], _ a: Int, _ b: Int, _ c: Int, _ d: Int) {
        x[b] ^= (x[a] &+ x[d]).rotatedLeft(7)
        x[c] ^= (x[b] &+ x[a]).rotatedLeft(9)
        x[d] ^= (x[c] &+ x[b]).rotatedLeft(13)
        x[a] ^= (x[d] &+ x[c]).rotatedLeft(18)
    }

    private static func makeState(key: [UInt8], nonceWords: Int, input: [UInt8]) -> [UInt32] {
        var state = [UInt32](repeating: 0, count: 16)
        state[0] = sigma[0]; state[5] = sigma[1]; state[10] = sigma[2]; state[15] = sigma[3]
        for i in 0..<4 {
            state[1 + i] = UInt32(littleEndianBytes: key, at: 4 * i)
            state[11 + i] = UInt32(littleEndianBytes: key, at: 16 + 4 * i)
        }
        for i in 0..<nonceWords {
            state[6 + i] = UInt32(littleEndianBytes: input, at: 4 * i)
        }
        return state
    }

    private static func rounds(_ input: [UInt32]) -> [UInt32] {
        var x = input
        for _ in 0..<10 {
            quarterRound(&x, 0, 4, 8, 12)
            quarterRound(&x, 5, 9, 13, 1)
            quarterRound(&x, 10, 14, 2, 6)
            quarterRound(&x, 15, 3, 7, 11)
            quarterRound(&x, 0, 1, 2, 3)
            quarterRound(&x, 5, 6, 7, 4)
            quarterRound(&x, 10, 11, 8, 9)
            quarterRound(&x, 15, 12, 13, 14)
        }
        return x
    }

    static func core(_ input: [UInt32]) -> [UInt8] {
        precondition(input.count == 16)
        let x = rounds(input)
        var out: [UInt8] = []
        out.reserveCapacity(64)
        for i in 0..<16 { (x[i] &+ input[i]).appendLittleEndian(to: &out) }
        return out
    }

    static func hsalsa20(key: [UInt8], input: [UInt8]) -> [UInt8] {
        precondition(key.count == 32 && input.count == 16)
        let x = rounds(makeState(key: key, nonceWords: 4, input: input))
        return [0, 5, 10, 15, 6, 7, 8, 9].flatMap { x[$0].littleEndianBytes }
    }

    static func keystream(key: [UInt8], nonce: [UInt8], count: Int) -> [UInt8] {
        precondition(key.count == 32 && nonce.count == 8)
        var state = makeState(key: key, nonceWords: 2, input: nonce)
        var out: [UInt8] = []
        out.reserveCapacity(count + 64)
        var counter: UInt64 = 0
        while out.count < count {
            state[8] = UInt32(truncatingIfNeeded: counter)
            state[9] = UInt32(truncatingIfNeeded: counter >> 32)
            out += core(state)
            counter += 1
        }
        return Array(out[0..<count])
    }

    static func xsalsa20Keystream(key: [UInt8], nonce: [UInt8], count: Int) -> [UInt8] {
        precondition(key.count == 32 && nonce.count == 24)
        let subkey = hsalsa20(key: key, input: Array(nonce[0..<16]))
        return keystream(key: subkey, nonce: Array(nonce[16..<24]), count: count)
    }
}

func hchacha20(key: [UInt8], input: [UInt8]) -> [UInt8] {
    precondition(key.count == 32 && input.count == 16)
    var x = Salsa20.sigma
        + (0..<8).map { UInt32(littleEndianBytes: key, at: 4 * $0) }
        + (0..<4).map { UInt32(littleEndianBytes: input, at: 4 * $0) }

    func quarterRound(_ a: Int, _ b: Int, _ c: Int, _ d: Int) {
        x[a] = x[a] &+ x[b]; x[d] = (x[d] ^ x[a]).rotatedLeft(16)
        x[c] = x[c] &+ x[d]; x[b] = (x[b] ^ x[c]).rotatedLeft(12)
        x[a] = x[a] &+ x[b]; x[d] = (x[d] ^ x[a]).rotatedLeft(8)
        x[c] = x[c] &+ x[d]; x[b] = (x[b] ^ x[c]).rotatedLeft(7)
    }
    for _ in 0..<10 {
        quarterRound(0, 4, 8, 12)
        quarterRound(1, 5, 9, 13)
        quarterRound(2, 6, 10, 14)
        quarterRound(3, 7, 11, 15)
        quarterRound(0, 5, 10, 15)
        quarterRound(1, 6, 11, 12)
        quarterRound(2, 7, 8, 13)
        quarterRound(3, 4, 9, 14)
    }
    return [0, 1, 2, 3, 12, 13, 14, 15].flatMap { x[$0].littleEndianBytes }
}
