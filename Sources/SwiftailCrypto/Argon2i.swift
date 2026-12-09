public enum Argon2i {
    private static let wordsPerBlock = 128
    private static let syncPoints = 4
    private static let version: UInt32 = 0x13
    private static let type: UInt32 = 1

    public static func derive(
        password: [UInt8], salt: [UInt8], iterations: UInt32, memoryKiB: UInt32, parallelism: UInt8, outputByteCount: Int
    ) throws(CryptoError) -> [UInt8] {
        try derive(
            password: password, salt: salt, secret: [], associatedData: [],
            iterations: iterations, memoryKiB: memoryKiB, parallelism: parallelism, outputByteCount: outputByteCount
        )
    }

    static func derive(
        password: [UInt8], salt: [UInt8], secret: [UInt8], associatedData: [UInt8],
        iterations: UInt32, memoryKiB: UInt32, parallelism: UInt8, outputByteCount: Int
    ) throws(CryptoError) -> [UInt8] {
        let maxLength = Int(UInt32.max)
        guard parallelism >= 1, iterations >= 1, memoryKiB >= 8 * UInt32(parallelism),
              (4...maxLength).contains(outputByteCount),
              [password, salt, secret, associatedData].allSatisfy({ $0.count <= maxLength })
        else {
            throw .invalidLength
        }

        let lanes = Int(parallelism)
        let initial = initialHash(
            password: password, salt: salt, secret: secret, associatedData: associatedData,
            iterations: iterations, memoryKiB: memoryKiB, parallelism: parallelism, outputByteCount: outputByteCount
        )
        var memory = Memory(memoryKiB: Int(memoryKiB), lanes: lanes)

        for lane in 0..<lanes {
            for column in 0..<2 {
                let seed = initial + UInt32(column).littleEndianBytes + UInt32(lane).littleEndianBytes
                memory.store(variableLengthHash(seed, outputByteCount: 1024), atBlock: lane * memory.laneLength + column)
            }
        }

        for pass in 0..<Int(iterations) {
            for slice in 0..<syncPoints {
                for lane in 0..<lanes {
                    fillSegment(&memory, pass: pass, slice: slice, lane: lane, iterations: Int(iterations))
                }
            }
        }

        var final = [UInt64](repeating: 0, count: wordsPerBlock)
        for lane in 0..<lanes {
            let base = (lane * memory.laneLength + memory.laneLength - 1) * wordsPerBlock
            for i in 0..<wordsPerBlock {
                final[i] ^= memory.words[base + i]
            }
        }
        return variableLengthHash(final.flatMap(\.littleEndianBytes), outputByteCount: outputByteCount)
    }

    static func initialHash(
        password: [UInt8], salt: [UInt8], secret: [UInt8], associatedData: [UInt8],
        iterations: UInt32, memoryKiB: UInt32, parallelism: UInt8, outputByteCount: Int
    ) -> [UInt8] {
        var hasher = BLAKE2b(outputByteCount: 64)
        for field in [UInt32(parallelism), UInt32(outputByteCount), memoryKiB, iterations, version, type] {
            hasher.update(field.littleEndianBytes)
        }
        for field in [password, salt, secret, associatedData] {
            hasher.update(UInt32(field.count).littleEndianBytes)
            hasher.update(field)
        }
        return hasher.finalize()
    }

    static func variableLengthHash(_ input: [UInt8], outputByteCount: Int) -> [UInt8] {
        let prefixed = UInt32(outputByteCount).littleEndianBytes + input
        guard outputByteCount > 64 else {
            return BLAKE2b.hash(prefixed, outputByteCount: outputByteCount)
        }
        let r = (outputByteCount + 31) / 32 - 2
        var v = BLAKE2b.hash(prefixed)
        var out = Array(v[0..<32])
        out.reserveCapacity(outputByteCount)
        for _ in 1..<r {
            v = BLAKE2b.hash(v)
            out += v[0..<32]
        }
        out += BLAKE2b.hash(v, outputByteCount: outputByteCount - 32 * r)
        return out
    }

    private struct Memory {
        let lanes: Int
        let laneLength: Int
        let segmentLength: Int
        let blockCount: Int
        var words: [UInt64]

        init(memoryKiB: Int, lanes: Int) {
            self.lanes = lanes
            blockCount = memoryKiB / (syncPoints * lanes) * (syncPoints * lanes)
            laneLength = blockCount / lanes
            segmentLength = laneLength / syncPoints
            words = [UInt64](repeating: 0, count: blockCount * wordsPerBlock)
        }

        mutating func store(_ block: [UInt8], atBlock index: Int) {
            let base = index * wordsPerBlock
            for i in 0..<wordsPerBlock {
                words[base + i] = UInt64(littleEndianBytes: block, at: 8 * i)
            }
        }
    }

    private static func fillSegment(_ memory: inout Memory, pass: Int, slice: Int, lane: Int, iterations: Int) {
        var input = [UInt64](repeating: 0, count: wordsPerBlock)
        input[0] = UInt64(pass)
        input[1] = UInt64(lane)
        input[2] = UInt64(slice)
        input[3] = UInt64(memory.blockCount)
        input[4] = UInt64(iterations)
        input[5] = UInt64(type)
        var addresses: [UInt64] = []
        var scratch = [UInt64](repeating: 0, count: wordsPerBlock)

        let start = pass == 0 && slice == 0 ? 2 : 0
        for index in start..<memory.segmentLength {
            if index == start || index % wordsPerBlock == 0 {
                input[6] += 1
                addresses = addressBlock(input)
            }
            let column = slice * memory.segmentLength + index
            let current = lane * memory.laneLength + column
            let previous = column == 0 ? current + memory.laneLength - 1 : current - 1
            let reference = referenceIndex(
                pseudoRandom: addresses[index % wordsPerBlock], memory: memory,
                pass: pass, slice: slice, lane: lane, index: index
            )
            mix(&memory.words, current: current, previous: previous, reference: reference, scratch: &scratch)
        }
    }

    private static func referenceIndex(
        pseudoRandom: UInt64, memory: Memory, pass: Int, slice: Int, lane: Int, index: Int
    ) -> Int {
        let j1 = pseudoRandom & 0xFFFF_FFFF
        let j2 = pseudoRandom >> 32
        let referenceLane = pass == 0 && slice == 0 ? lane : Int(j2 % UInt64(memory.lanes))
        let sameLane = referenceLane == lane

        let finishedSegments = pass == 0 ? slice : syncPoints - 1
        var areaSize = finishedSegments * memory.segmentLength
        if sameLane {
            areaSize += index - 1
        } else if index == 0 {
            areaSize -= 1
        }
        let areaStart = pass == 0 ? 0 : (slice + 1) % syncPoints * memory.segmentLength

        let x = (j1 * j1) >> 32
        let y = (UInt64(areaSize) * x) >> 32
        let zz = areaSize - 1 - Int(y)
        return referenceLane * memory.laneLength + (areaStart + zz) % memory.laneLength
    }

    private static func addressBlock(_ input: [UInt64]) -> [UInt64] {
        var block = input
        for _ in 0..<2 {
            let before = block
            permute(&block)
            for i in 0..<wordsPerBlock {
                block[i] ^= before[i]
            }
        }
        return block
    }

    private static func mix(_ words: inout [UInt64], current: Int, previous: Int, reference: Int, scratch r: inout [UInt64]) {
        let out = current * wordsPerBlock
        let x = previous * wordsPerBlock
        let y = reference * wordsPerBlock
        for i in 0..<wordsPerBlock {
            let value = words[x + i] ^ words[y + i]
            r[i] = value
            words[out + i] ^= value
        }
        permute(&r)
        for i in 0..<wordsPerBlock {
            words[out + i] ^= r[i]
        }
    }

    private static func permute(_ block: inout [UInt64]) {
        for row in 0..<8 {
            round(&block, base: 16 * row, pairStride: 2)
        }
        for column in 0..<8 {
            round(&block, base: 2 * column, pairStride: 16)
        }
    }

    private static func round(_ block: inout [UInt64], base: Int, pairStride: Int) {
        let i0 = base, i1 = base + pairStride, i2 = base + 2 * pairStride, i3 = base + 3 * pairStride
        let i4 = base + 4 * pairStride, i5 = base + 5 * pairStride, i6 = base + 6 * pairStride, i7 = base + 7 * pairStride
        var v0 = block[i0], v1 = block[i0 + 1], v2 = block[i1], v3 = block[i1 + 1]
        var v4 = block[i2], v5 = block[i2 + 1], v6 = block[i3], v7 = block[i3 + 1]
        var v8 = block[i4], v9 = block[i4 + 1], v10 = block[i5], v11 = block[i5 + 1]
        var v12 = block[i6], v13 = block[i6 + 1], v14 = block[i7], v15 = block[i7 + 1]

        mixColumn(&v0, &v4, &v8, &v12)
        mixColumn(&v1, &v5, &v9, &v13)
        mixColumn(&v2, &v6, &v10, &v14)
        mixColumn(&v3, &v7, &v11, &v15)
        mixColumn(&v0, &v5, &v10, &v15)
        mixColumn(&v1, &v6, &v11, &v12)
        mixColumn(&v2, &v7, &v8, &v13)
        mixColumn(&v3, &v4, &v9, &v14)

        block[i0] = v0; block[i0 + 1] = v1; block[i1] = v2; block[i1 + 1] = v3
        block[i2] = v4; block[i2 + 1] = v5; block[i3] = v6; block[i3 + 1] = v7
        block[i4] = v8; block[i4 + 1] = v9; block[i5] = v10; block[i5 + 1] = v11
        block[i6] = v12; block[i6 + 1] = v13; block[i7] = v14; block[i7 + 1] = v15
    }

    @inline(__always)
    private static func mixColumn(_ a: inout UInt64, _ b: inout UInt64, _ c: inout UInt64, _ d: inout UInt64) {
        a = multiplyAdd(a, b); d = (d ^ a).rotatedRight(32)
        c = multiplyAdd(c, d); b = (b ^ c).rotatedRight(24)
        a = multiplyAdd(a, b); d = (d ^ a).rotatedRight(16)
        c = multiplyAdd(c, d); b = (b ^ c).rotatedRight(63)
    }

    @inline(__always)
    private static func multiplyAdd(_ x: UInt64, _ y: UInt64) -> UInt64 {
        x &+ y &+ 2 &* (x & 0xFFFF_FFFF) &* (y & 0xFFFF_FFFF)
    }
}
