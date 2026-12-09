import CryptoKit
import SwiftailBase
import SwiftailCrypto

public struct ControlSession: Sendable, CustomReflectable {
    private static let headerSize = 3
    private static let maximumRecordSize = 4096
    private static let maximumPlaintextSize = maximumRecordSize - headerSize - CounterAEAD.tagSize

    private var sender: RecordCipher?
    private var receiver: RecordCipher?
    private var buffer: [UInt8] = []

    init(keys: TransportKeys) {
        sender = RecordCipher(key: keys.send)
        receiver = RecordCipher(key: keys.receive)
    }

    public mutating func seal(_ plaintext: [UInt8]) throws(ControlTransportError) -> [UInt8] {
        guard var sender else { throw .closed }
        var records: [UInt8] = []
        var start = 0
        while start < plaintext.count {
            let end = min(start + Self.maximumPlaintextSize, plaintext.count)
            guard let sealed = sender.seal(Array(plaintext[start..<end])) else {
                close()
                throw .closed
            }
            records += [NoiseMessageType.record] + UInt16(sealed.count).bigEndianBytes + sealed
            start = end
        }
        self.sender = sender
        return records
    }

    public mutating func receive(_ bytes: [UInt8]) throws(ControlTransportError) -> [UInt8] {
        guard var receiver else { throw .closed }
        buffer += bytes

        var plaintext: [UInt8] = []
        var offset = 0
        do throws(ControlTransportError) {
            while buffer.count - offset >= Self.headerSize {
                guard buffer[offset] == NoiseMessageType.record else { throw .malformed }
                let length = Int(buffer.bigEndianUInt16(at: offset + 1))
                let recordSize = Self.headerSize + length
                guard recordSize <= Self.maximumRecordSize else { throw .messageTooLarge }
                guard buffer.count - offset >= recordSize else { break }

                plaintext += try receiver.open(buffer[(offset + Self.headerSize)..<(offset + recordSize)])
                offset += recordSize
            }
        } catch {
            close()
            throw error
        }

        buffer.removeFirst(offset)
        self.receiver = receiver
        return plaintext
    }

    private mutating func close() {
        sender = nil
        receiver = nil
        buffer = []
    }

    public var customMirror: Mirror { Mirror(self, children: [:]) }
}

private struct RecordCipher: Sendable {
    let key: SymmetricKey
    private var counter: UInt64 = 0

    mutating func seal(_ plaintext: [UInt8]) -> [UInt8]? {
        guard counter != .max else { return nil }
        defer { counter += 1 }
        return CounterAEAD.seal(plaintext, key: key, counter: counter, littleEndian: false)
    }

    mutating func open(_ sealed: ArraySlice<UInt8>) throws(ControlTransportError) -> [UInt8] {
        guard counter != .max else { throw .closed }
        defer { counter += 1 }
        guard let plaintext = CounterAEAD.open(sealed, key: key, counter: counter, littleEndian: false) else { throw .authenticationFailed }
        return plaintext
    }
}
