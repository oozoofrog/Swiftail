struct FieldElement: Equatable {
    private var l0, l1, l2, l3, l4: UInt64

    private static let maskLow51Bits: UInt64 = (1 << 51) - 1

    static let zero = FieldElement()
    static let one = FieldElement(l0: 1)

    static let d = FieldElement(bytes: [
        0xa3, 0x78, 0x59, 0x13, 0xca, 0x4d, 0xeb, 0x75, 0xab, 0xd8, 0x41, 0x41, 0x4d, 0x0a, 0x70, 0x00,
        0x98, 0xe8, 0x79, 0x77, 0x79, 0x40, 0xc7, 0x8c, 0x73, 0xfe, 0x6f, 0x2b, 0xee, 0x6c, 0x03, 0x52,
    ])

    static let sqrtMinusOne = FieldElement(
        l0: 1_718_705_420_411_056, l1: 234_908_883_556_509, l2: 2_233_514_472_574_048,
        l3: 2_117_202_627_021_982, l4: 765_476_049_583_133)

    private init(l0: UInt64 = 0, l1: UInt64 = 0, l2: UInt64 = 0, l3: UInt64 = 0, l4: UInt64 = 0) {
        self.l0 = l0; self.l1 = l1; self.l2 = l2; self.l3 = l3; self.l4 = l4
    }

    init(bytes: [UInt8]) {
        precondition(bytes.count == 32, "Field elements are 32 bytes")
        let mask = Self.maskLow51Bits
        self.init(
            l0: UInt64(littleEndianBytes: bytes, at: 0) & mask,
            l1: (UInt64(littleEndianBytes: bytes, at: 6) >> 3) & mask,
            l2: (UInt64(littleEndianBytes: bytes, at: 12) >> 6) & mask,
            l3: (UInt64(littleEndianBytes: bytes, at: 19) >> 1) & mask,
            l4: (UInt64(littleEndianBytes: bytes, at: 24) >> 12) & mask)
    }

    var bytes: [UInt8] {
        var t = self
        t.reduce()
        return [
            t.l1 << 51 | t.l0,
            t.l2 << (102 - 64) | t.l1 >> (64 - 51),
            t.l3 << (153 - 128) | t.l2 >> (128 - 102),
            t.l4 << (204 - 192) | t.l3 >> (192 - 153),
        ].flatMap(\.littleEndianBytes)
    }

    var isNegative: Bool { bytes[0] & 1 == 1 }

    static func == (a: FieldElement, b: FieldElement) -> Bool { a.bytes == b.bytes }

    static func + (a: FieldElement, b: FieldElement) -> FieldElement {
        var v = FieldElement(l0: a.l0 + b.l0, l1: a.l1 + b.l1, l2: a.l2 + b.l2, l3: a.l3 + b.l3, l4: a.l4 + b.l4)
        v.carryPropagate()
        return v
    }

    static func - (a: FieldElement, b: FieldElement) -> FieldElement {
        var v = FieldElement(
            l0: (a.l0 + 0xF_FFFF_FFFF_FFDA) - b.l0,
            l1: (a.l1 + 0xF_FFFF_FFFF_FFFE) - b.l1,
            l2: (a.l2 + 0xF_FFFF_FFFF_FFFE) - b.l2,
            l3: (a.l3 + 0xF_FFFF_FFFF_FFFE) - b.l3,
            l4: (a.l4 + 0xF_FFFF_FFFF_FFFE) - b.l4)
        v.carryPropagate()
        return v
    }

    static prefix func - (a: FieldElement) -> FieldElement { zero - a }

    static func * (a: FieldElement, b: FieldElement) -> FieldElement {
        let r0 = wide(a.l0, b.l0) + wide19(a.l1, b.l4) + wide19(a.l2, b.l3) + wide19(a.l3, b.l2) + wide19(a.l4, b.l1)
        let r1 = wide(a.l0, b.l1) + wide(a.l1, b.l0) + wide19(a.l2, b.l4) + wide19(a.l3, b.l3) + wide19(a.l4, b.l2)
        let r2 = wide(a.l0, b.l2) + wide(a.l1, b.l1) + wide(a.l2, b.l0) + wide19(a.l3, b.l4) + wide19(a.l4, b.l3)
        let r3 = wide(a.l0, b.l3) + wide(a.l1, b.l2) + wide(a.l2, b.l1) + wide(a.l3, b.l0) + wide19(a.l4, b.l4)
        let r4 = wide(a.l0, b.l4) + wide(a.l1, b.l3) + wide(a.l2, b.l2) + wide(a.l3, b.l1) + wide(a.l4, b.l0)
        return carried(r0, r1, r2, r3, r4)
    }

    func squared() -> FieldElement {
        let r0 = Self.wide(l0, l0) + Self.wide19(l1, 2 * l4) + Self.wide19(l2, 2 * l3)
        let r1 = Self.wide(2 * l0, l1) + Self.wide19(l2, 2 * l4) + Self.wide19(l3, l3)
        let r2 = Self.wide(2 * l0, l2) + Self.wide(l1, l1) + Self.wide19(l3, 2 * l4)
        let r3 = Self.wide(2 * l0, l3) + Self.wide(2 * l1, l2) + Self.wide19(l4, l4)
        let r4 = Self.wide(2 * l0, l4) + Self.wide(2 * l1, l3) + Self.wide(l2, l2)
        return Self.carried(r0, r1, r2, r3, r4)
    }

    func squared(times n: Int) -> FieldElement {
        var v = self
        for _ in 0..<n { v = v.squared() }
        return v
    }

    private static func wide(_ a: UInt64, _ b: UInt64) -> UInt128 { UInt128(a) * UInt128(b) }

    private static func wide19(_ a: UInt64, _ b: UInt64) -> UInt128 { UInt128(19 * a) * UInt128(b) }

    private static func carried(_ r0: UInt128, _ r1: UInt128, _ r2: UInt128, _ r3: UInt128, _ r4: UInt128) -> FieldElement {
        let mask = maskLow51Bits
        func low(_ r: UInt128) -> UInt64 { UInt64(truncatingIfNeeded: r) & mask }
        func carry(_ r: UInt128) -> UInt64 { UInt64(truncatingIfNeeded: r >> 51) }

        var v = FieldElement(
            l0: low(r0) + 19 * carry(r4),
            l1: low(r1) + carry(r0),
            l2: low(r2) + carry(r1),
            l3: low(r3) + carry(r2),
            l4: low(r4) + carry(r3))
        v.carryPropagate()
        return v
    }

    private func pow250() -> (z2_250_0: FieldElement, z11: FieldElement) {
        let z2 = squared()
        let z9 = z2.squared(times: 2) * self
        let z11 = z9 * z2
        let z2_5_0 = z11.squared() * z9
        let z2_10_0 = z2_5_0.squared(times: 5) * z2_5_0
        let z2_20_0 = z2_10_0.squared(times: 10) * z2_10_0
        let z2_40_0 = z2_20_0.squared(times: 20) * z2_20_0
        let z2_50_0 = z2_40_0.squared(times: 10) * z2_10_0
        let z2_100_0 = z2_50_0.squared(times: 50) * z2_50_0
        let z2_200_0 = z2_100_0.squared(times: 100) * z2_100_0
        return (z2_200_0.squared(times: 50) * z2_50_0, z11)
    }

    func inverted() -> FieldElement {
        let (p, z11) = pow250()
        return p.squared(times: 5) * z11
    }

    private func pow22523() -> FieldElement {
        pow250().z2_250_0.squared(times: 2) * self
    }

    static func squareRootOfRatio(_ u: FieldElement, _ v: FieldElement) -> FieldElement? {
        let v3 = v.squared() * v
        let uv3 = u * v3
        let uv7 = uv3 * v3 * v
        var r = uv3 * uv7.pow22523()

        let check = v * r.squared()
        if check == -u {
            r = r * sqrtMinusOne
        } else if check != u {
            return nil
        }
        return r.isNegative ? -r : r
    }

    private mutating func carryPropagate() {
        let mask = Self.maskLow51Bits
        let c0 = l0 >> 51, c1 = l1 >> 51, c2 = l2 >> 51, c3 = l3 >> 51, c4 = l4 >> 51
        l0 = l0 & mask + 19 * c4
        l1 = l1 & mask + c0
        l2 = l2 & mask + c1
        l3 = l3 & mask + c2
        l4 = l4 & mask + c3
    }

    private mutating func reduce() {
        carryPropagate()
        var c = (l0 + 19) >> 51
        c = (l1 + c) >> 51
        c = (l2 + c) >> 51
        c = (l3 + c) >> 51
        c = (l4 + c) >> 51
        let mask = Self.maskLow51Bits
        l0 += 19 * c
        l1 += l0 >> 51; l0 &= mask
        l2 += l1 >> 51; l1 &= mask
        l3 += l2 >> 51; l2 &= mask
        l4 += l3 >> 51; l3 &= mask
        l4 &= mask
    }
}
