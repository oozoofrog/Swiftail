import SwiftailCrypto

package struct AUMHash: Sendable, Hashable {
    package let bytes: [UInt8]

    package init?(_ bytes: [UInt8]) {
        guard bytes.count == 32 else { return nil }
        self.bytes = bytes
    }

    init(hashing content: [UInt8]) {
        bytes = BLAKE2s.hash(content)
    }

    package init?(text: String) {
        let characters = Array(text.utf8)
        guard characters.count == Self.textLength else { return nil }
        var result: [UInt8] = []
        result.reserveCapacity(32)
        var buffer: UInt32 = 0
        var bitCount = 0
        for character in characters {
            guard let value = Self.alphabetValue(character) else { return nil }
            buffer = buffer << 5 | UInt32(value)
            bitCount += 5
            if bitCount >= 8 {
                bitCount -= 8
                result.append(UInt8(truncatingIfNeeded: buffer >> UInt32(bitCount)))
            }
        }
        bytes = result
    }

    package var text: String {
        var characters: [UInt8] = []
        characters.reserveCapacity(Self.textLength)
        var buffer: UInt32 = 0
        var bitCount = 0
        for byte in bytes {
            buffer = buffer << 8 | UInt32(byte)
            bitCount += 8
            while bitCount >= 5 {
                bitCount -= 5
                characters.append(Self.alphabet[Int(buffer >> UInt32(bitCount) & 0x1f)])
            }
        }
        characters.append(Self.alphabet[Int(buffer << UInt32(5 - bitCount) & 0x1f)])
        return String(decoding: characters, as: UTF8.self)
    }

    private static let textLength = 52
    private static let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".utf8)

    private static func alphabetValue(_ character: UInt8) -> UInt8? {
        switch character {
        case UInt8(ascii: "A")...UInt8(ascii: "Z"): character - UInt8(ascii: "A")
        case UInt8(ascii: "2")...UInt8(ascii: "7"): character - UInt8(ascii: "2") + 26
        default: nil
        }
    }
}
