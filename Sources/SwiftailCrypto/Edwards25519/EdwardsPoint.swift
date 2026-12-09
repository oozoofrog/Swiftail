struct EdwardsPoint {
    private var x, y, z, t: FieldElement

    private static let d2 = FieldElement.d + FieldElement.d

    static let identity = EdwardsPoint(x: .zero, y: .one, z: .one, t: .zero)

    static let basepoint = EdwardsPoint(encoding: [0x58] + [UInt8](repeating: 0x66, count: 31)) ?? .identity

    private init(x: FieldElement, y: FieldElement, z: FieldElement, t: FieldElement) {
        self.x = x; self.y = y; self.z = z; self.t = t
    }

    init?(encoding: [UInt8]) {
        guard encoding.count == 32 else { return nil }
        let y = FieldElement(bytes: encoding)
        let y2 = y.squared()
        guard let root = FieldElement.squareRootOfRatio(y2 - .one, FieldElement.d * y2 + .one) else { return nil }
        let x = encoding[31] >> 7 == 1 ? -root : root
        self.init(x: x, y: y, z: .one, t: x * y)
    }

    var encoding: [UInt8] {
        let zInverse = z.inverted()
        var bytes = (y * zInverse).bytes
        if (x * zInverse).isNegative { bytes[31] |= 0x80 }
        return bytes
    }

    var isIdentity: Bool { x == .zero && y == z }

    static func + (p: EdwardsPoint, q: EdwardsPoint) -> EdwardsPoint {
        let pp = (p.y + p.x) * (q.y + q.x)
        let mm = (p.y - p.x) * (q.y - q.x)
        let tt2d = p.t * (q.t * d2)
        let zz = p.z * q.z
        let zz2 = zz + zz
        return completed(x: pp - mm, y: pp + mm, z: zz2 + tt2d, t: zz2 - tt2d)
    }

    static prefix func - (p: EdwardsPoint) -> EdwardsPoint {
        EdwardsPoint(x: -p.x, y: p.y, z: p.z, t: -p.t)
    }

    static func - (p: EdwardsPoint, q: EdwardsPoint) -> EdwardsPoint { p + -q }

    func doubled() -> EdwardsPoint {
        let xx = x.squared()
        let yy = y.squared()
        let zz = z.squared()
        let zz2 = zz + zz
        let yPlusXX = yy + xx
        let yMinusXX = yy - xx
        return Self.completed(x: (x + y).squared() - yPlusXX, y: yPlusXX, z: yMinusXX, t: zz2 - yMinusXX)
    }

    func multipliedByCofactor() -> EdwardsPoint { doubled().doubled().doubled() }

    private static func completed(x: FieldElement, y: FieldElement, z: FieldElement, t: FieldElement) -> EdwardsPoint {
        EdwardsPoint(x: x * t, y: y * z, z: z * t, t: x * y)
    }

    static func varTimeDoubleScalarBaseMultiply(_ a: Scalar, _ point: EdwardsPoint, _ b: Scalar) -> EdwardsPoint {
        let sum = point + basepoint
        var result = identity
        for i in (0..<256).reversed() {
            result = result.doubled()
            switch (a.bit(i), b.bit(i)) {
            case (true, true): result = result + sum
            case (true, false): result = result + point
            case (false, true): result = result + basepoint
            case (false, false): break
            }
        }
        return result
    }
}

struct Scalar: Equatable {
    private var words: [UInt64]

    private static let order: [UInt64] = [0x5812_631A_5CF5_D3ED, 0x14DE_F9DE_A2F7_9CD6, 0, 0x1000_0000_0000_0000]

    static let zero = Scalar(words: [0, 0, 0, 0])

    private init(words: [UInt64]) { self.words = words }

    init?(canonicalBytes bytes: [UInt8]) {
        guard bytes.count == 32 else { return nil }
        let words = (0..<4).map { UInt64(littleEndianBytes: bytes, at: 8 * $0) }
        guard Self.isLess(words, Self.order) else { return nil }
        self.init(words: words)
    }

    init(reducing bytes: [UInt8]) {
        precondition(bytes.count == 64, "Input to reduce must be 64 bytes")
        var r: [UInt64] = [0, 0, 0, 0]
        for bitIndex in (0..<512).reversed() {
            let bit = UInt64(bytes[bitIndex / 8] >> (bitIndex % 8) & 1)
            r = [r[0] << 1 | bit, r[1] << 1 | r[0] >> 63, r[2] << 1 | r[1] >> 63, r[3] << 1 | r[2] >> 63]
            if !Self.isLess(r, Self.order) { r = Self.subtract(r, Self.order) }
        }
        self.init(words: r)
    }

    func bit(_ i: Int) -> Bool { words[i / 64] >> (i % 64) & 1 == 1 }

    private static func isLess(_ a: [UInt64], _ b: [UInt64]) -> Bool {
        for i in (0..<4).reversed() where a[i] != b[i] { return a[i] < b[i] }
        return false
    }

    private static func subtract(_ a: [UInt64], _ b: [UInt64]) -> [UInt64] {
        var result: [UInt64] = []
        var borrow = false
        for i in 0..<4 {
            let (d1, o1) = a[i].subtractingReportingOverflow(b[i])
            let (d2, o2) = d1.subtractingReportingOverflow(borrow ? 1 : 0)
            result.append(d2)
            borrow = o1 || o2
        }
        return result
    }
}
