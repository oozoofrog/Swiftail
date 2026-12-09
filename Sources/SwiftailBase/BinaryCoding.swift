import Foundation

package extension FixedWidthInteger {
    var bigEndianBytes: [UInt8] {
        stride(from: Self.bitWidth - 8, through: 0, by: -8).map { UInt8(truncatingIfNeeded: self >> $0) }
    }

    var littleEndianBytes: [UInt8] {
        stride(from: 0, to: Self.bitWidth, by: 8).map { UInt8(truncatingIfNeeded: self >> $0) }
    }

    init(bigEndianBytes bytes: some Collection<UInt8>) {
        self = bytes.reduce(0) { ($0 << 8) | Self($1) }
    }

    init(littleEndianBytes bytes: some Collection<UInt8>) {
        self = bytes.reversed().reduce(0) { ($0 << 8) | Self($1) }
    }
}

package extension Collection where Element == UInt8, Index == Int {
    func bigEndianUInt16(at offset: Int) -> UInt16 {
        let index = startIndex + offset
        return UInt16(self[index]) << 8 | UInt16(self[index + 1])
    }

    func bigEndianUInt32(at offset: Int) -> UInt32 {
        let index = startIndex + offset
        return UInt32(self[index]) << 24 | UInt32(self[index + 1]) << 16
            | UInt32(self[index + 2]) << 8 | UInt32(self[index + 3])
    }
}

package extension Array where Element == UInt8 {
    mutating func appendBigEndian<Value: FixedWidthInteger>(_ value: Value) {
        append(contentsOf: value.bigEndianBytes)
    }

    mutating func appendLittleEndian<Value: FixedWidthInteger>(_ value: Value) {
        append(contentsOf: value.littleEndianBytes)
    }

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
    private let bytes: ArraySlice<UInt8>
    private var offset: Int

    package init(_ bytes: some Collection<UInt8>) {
        let slice = ArraySlice(bytes)
        self.bytes = slice
        offset = slice.startIndex
    }

    package mutating func littleEndian<Value: FixedWidthInteger>(_ type: Value.Type = Value.self) -> Value? {
        takeBytes(Value.bitWidth / 8).map(Value.init(littleEndianBytes:))
    }

    package mutating func takeBytes(_ count: Int) -> [UInt8]? {
        guard count >= 0, bytes.endIndex - offset >= count else { return nil }
        defer { offset += count }
        return Array(bytes[offset..<(offset + count)])
    }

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
}

package extension Optional where Wrapped == ContinuousClock.Instant {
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
