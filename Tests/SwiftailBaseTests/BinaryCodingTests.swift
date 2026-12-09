import Testing

import SwiftailBase

@Suite("Binary coding")
struct BinaryCodingTests {
    @Test("Appending integers writes big-endian and little-endian bytes in place")
    func appendEndianness() {
        var bytes: [UInt8] = [0xEE]
        bytes.appendBigEndian(UInt16(0x0102))
        bytes.appendBigEndian(UInt32(0x0304_0506))
        bytes.appendBigEndian(UInt64(0x0708_090A_0B0C_0D0E))
        bytes.appendBigEndian(UInt8(0x0F))
        #expect(bytes == [0xEE, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15])

        bytes = [0xEE]
        bytes.appendLittleEndian(UInt16(0x0102))
        bytes.appendLittleEndian(UInt32(0x0304_0506))
        bytes.appendLittleEndian(UInt64(0x0708_090A_0B0C_0D0E))
        bytes.appendLittleEndian(UInt8(0x0F))
        #expect(bytes == [0xEE, 2, 1, 6, 5, 4, 3, 14, 13, 12, 11, 10, 9, 8, 7, 15])
    }

    @Test("Appending extreme values matches the byte arrays")
    func appendExtremes() {
        for value in [UInt64.min, 1, 0x00FF, 0xFF00, .max] {
            var big: [UInt8] = []
            big.appendBigEndian(value)
            #expect(big == value.bigEndianBytes)
            var little: [UInt8] = []
            little.appendLittleEndian(value)
            #expect(little == value.littleEndianBytes)
            #expect(big == little.reversed())
        }
    }

    @Test("Byte arrays and integer initializers round-trip", arguments: [UInt64.min, 1, 0x0102_0304_0506_0708, .max])
    func roundTrip(value: UInt64) {
        #expect(UInt64(bigEndianBytes: value.bigEndianBytes) == value)
        #expect(UInt64(littleEndianBytes: value.littleEndianBytes) == value)
        #expect(UInt32(bigEndianBytes: UInt32(truncatingIfNeeded: value).bigEndianBytes[...]) == UInt32(truncatingIfNeeded: value))
        #expect(UInt16(littleEndianBytes: UInt16(truncatingIfNeeded: value).littleEndianBytes[...]) == UInt16(truncatingIfNeeded: value))
    }

    @Test("Integer initializers handle empty and short inputs")
    func initializerShortInputs() {
        #expect(UInt32(bigEndianBytes: [UInt8]()) == 0)
        #expect(UInt32(littleEndianBytes: [UInt8]()) == 0)
        #expect(UInt32(bigEndianBytes: [0x12, 0x34] as [UInt8]) == 0x1234)
        #expect(UInt32(littleEndianBytes: [0x12, 0x34] as [UInt8]) == 0x3412)
    }

    @Test("Collection readers and replaceBigEndian honor slice offsets")
    func collectionReaders() {
        let bytes: [UInt8] = [0xFF, 0x12, 0x34, 0x56, 0x78, 0x9A]
        let slice = bytes[1...]
        #expect(slice.bigEndianUInt16(at: 0) == 0x1234)
        #expect(slice.bigEndianUInt32(at: 1) == 0x3456_789A)
        var mutable = bytes
        mutable.replaceBigEndian(0xABCD, at: 2)
        #expect(mutable == [0xFF, 0x12, 0xAB, 0xCD, 0x78, 0x9A])
    }

    @Test("ByteReader decodes little-endian integers and advances")
    func byteReaderLittleEndian() {
        var reader = ByteReader([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15] as [UInt8])
        #expect(reader.littleEndian(UInt16.self) == 0x0201)
        #expect(reader.littleEndian(UInt32.self) == 0x0605_0403)
        #expect(reader.littleEndian(UInt64.self) == 0x0E0D_0C0B_0A09_0807)
        #expect(reader.littleEndian(UInt16.self) == nil)
        #expect(reader.rest().elementsEqual([15]))
    }

    @Test("ByteReader on a slice starts at the slice's first element")
    func byteReaderSlice() {
        let bytes: [UInt8] = [9, 9, 0x34, 0x12, 0x78, 0x56]
        var reader = ByteReader(bytes[2...])
        let first: UInt16? = reader.littleEndian()
        #expect(first == 0x1234)
        #expect(reader.takeBytes(2) == [0x78, 0x56])
        #expect(reader.takeBytes(1) == nil)
    }

    @Test("ByteReader returns nil without consuming for empty and short inputs")
    func byteReaderShort() {
        var empty = ByteReader([UInt8]())
        #expect(empty.littleEndian(UInt16.self) == nil)
        #expect(empty.rest().isEmpty)
        var short = ByteReader([1, 2, 3] as [UInt8])
        #expect(short.littleEndian(UInt32.self) == nil)
        #expect(short.littleEndian(UInt16.self) == 0x0201)
        #expect(short.littleEndian(UInt8.self) == 3)
        #expect(short.littleEndian(UInt8.self) == nil)
    }
}
