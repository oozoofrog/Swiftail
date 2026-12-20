import Foundation

package extension FixedWidthInteger {
    @inlinable
    var bigEndianBytes: [UInt8] {
        var result: [UInt8] = []
        result.reserveCapacity(Self.bitWidth / 8)
        var shift = Self.bitWidth - 8
        while shift >= 0 {
            result.append(UInt8(truncatingIfNeeded: self &>> shift))
            shift -= 8
        }
        return result
    }

    @inlinable
    var littleEndianBytes: [UInt8] {
        var result: [UInt8] = []
        result.reserveCapacity(Self.bitWidth / 8)
        var shift = 0
        while shift < Self.bitWidth {
            result.append(UInt8(truncatingIfNeeded: self &>> shift))
            shift += 8
        }
        return result
    }

    @inlinable
    init(bigEndianBytes bytes: some Collection<UInt8>) {
        var value: Self = 0
        for byte in bytes {
            value = (value &<< 8) | Self(truncatingIfNeeded: byte)
        }
        self = value
    }

    @inlinable
    init(littleEndianBytes bytes: some Collection<UInt8>) {
        var value: Self = 0
        var shift = 0
        for byte in bytes.prefix(Self.bitWidth / 8) {
            value |= Self(truncatingIfNeeded: byte) &<< shift
            shift += 8
        }
        self = value
    }
}

package extension Collection where Element == UInt8, Index == Int {
    @inlinable
    func bigEndianUInt16(at offset: Int) -> UInt16 {
        let index = startIndex + offset
        return UInt16(self[index]) << 8 | UInt16(self[index + 1])
    }

    @inlinable
    func bigEndianUInt32(at offset: Int) -> UInt32 {
        let index = startIndex + offset
        return UInt32(self[index]) << 24 | UInt32(self[index + 1]) << 16
            | UInt32(self[index + 2]) << 8 | UInt32(self[index + 3])
    }
}

package extension Array where Element == UInt8 {
    @inlinable
    mutating func appendBigEndian<Value: FixedWidthInteger>(_ value: Value) {
        var shift = Value.bitWidth - 8
        while shift >= 0 {
            append(UInt8(truncatingIfNeeded: value &>> shift))
            shift -= 8
        }
    }

    @inlinable
    mutating func appendLittleEndian<Value: FixedWidthInteger>(_ value: Value) {
        var shift = 0
        while shift < Value.bitWidth {
            append(UInt8(truncatingIfNeeded: value &>> shift))
            shift += 8
        }
    }

    @inlinable
    mutating func replaceBigEndian(_ value: UInt16, at offset: Int) {
        self[offset] = UInt8(truncatingIfNeeded: value >> 8)
        self[offset + 1] = UInt8(truncatingIfNeeded: value)
    }

    static func random(count: Int, using generator: inout some RandomNumberGenerator) -> [UInt8] {
        (0..<count).map { _ in UInt8.random(in: .min ... .max, using: &generator) }
    }

    static func random(count: Int) -> [UInt8] {
        var generator = SystemRandomNumberGenerator()
        return random(count: count, using: &generator)
    }
}

package struct ByteReader: Sendable {
    @usableFromInline let bytes: ArraySlice<UInt8>
    @usableFromInline var offset: Int

    @inlinable
    package init(_ bytes: some Collection<UInt8>) {
        let slice = ArraySlice(bytes)
        self.bytes = slice
        offset = slice.startIndex
    }

    @inlinable
    package mutating func littleEndian<Value: FixedWidthInteger>(_ type: Value.Type = Value.self) -> Value? {
        let width = Value.bitWidth / 8
        guard bytes.endIndex - offset >= width else { return nil }
        let value = Value(littleEndianBytes: bytes[offset..<(offset + width)])
        offset += width
        return value
    }

    @inlinable
    package mutating func takeBytes(_ count: Int) -> [UInt8]? {
        guard count >= 0, bytes.endIndex - offset >= count else { return nil }
        defer { offset += count }
        return Array(bytes[offset..<(offset + count)])
    }

    @inlinable
    package mutating func rest() -> ArraySlice<UInt8> {
        defer { offset = bytes.endIndex }
        return bytes[offset...]
    }
}

package protocol OpaqueReflectable: CustomReflectable {}

package extension OpaqueReflectable {
    var customMirror: Mirror { Mirror(self, children: [:], displayStyle: .struct) }
}

package extension Duration {
    var clampedNanoseconds: Int64 {
        guard self > .zero else { return 0 }
        let (seconds, attoseconds) = components
        let secondNanos = seconds.multipliedReportingOverflow(by: 1_000_000_000)
        guard !secondNanos.overflow else { return .max }
        let total = secondNanos.partialValue.addingReportingOverflow(attoseconds / 1_000_000_000)
        return total.overflow ? .max : total.partialValue
    }

    var timeIntervalSeconds: Double {
        let (seconds, attoseconds) = components
        return Double(seconds) + Double(attoseconds) / 1e18
    }
}

package extension Optional where Wrapped == ContinuousClock.Instant {
    @inlinable
    func earlier(_ other: ContinuousClock.Instant?) -> ContinuousClock.Instant? {
        switch (self, other) {
        case (nil, let right): right
        case (let left, nil): left
        case (let left?, let right?): Swift.min(left, right)
        }
    }
}

package extension UInt8 {
    var asciiLowercased: UInt8 {
        (UInt8(ascii: "A")...UInt8(ascii: "Z")).contains(self) ? self + 32 : self
    }
}
