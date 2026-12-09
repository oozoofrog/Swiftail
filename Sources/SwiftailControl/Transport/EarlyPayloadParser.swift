import Foundation
import SwiftailBase

public struct EarlyPayloadParser: Sendable {
    public struct EarlyPayload: Sendable, Equatable {
        public var nodeKeyChallenge: ChallengePublicKey?
    }

    static let magic: [UInt8] = [0xFF, 0xFF, 0xFF, 0x54, 0x53]
    static let headerSize = 9
    static let maximumPayloadSize = 10 << 20

    private var buffer: [UInt8] = []
    private var isDone = false

    public init() {}

    public mutating func receive(_ plaintext: [UInt8]) throws(ControlTransportError) -> (payload: EarlyPayload?, remainder: [UInt8])? {
        guard !isDone else { throw .closed }
        buffer += plaintext
        guard buffer.count >= Self.headerSize else { return nil }

        guard buffer.starts(with: Self.magic) else {
            return finish(payload: nil, consumed: 0)
        }
        let length = Int(UInt32(bigEndianBytes: buffer[Self.magic.count..<Self.headerSize]))
        guard length <= Self.maximumPayloadSize else { throw fail(.messageTooLarge) }
        let end = Self.headerSize + length
        guard buffer.count >= end else { return nil }

        let decoded: EarlyNoise?
        do {
            decoded = try JSONDecoder().decode(EarlyNoise?.self, from: Data(buffer[Self.headerSize..<end]))
        } catch {
            throw fail(.malformed)
        }
        let payload = decoded.map { EarlyPayload(nodeKeyChallenge: $0.nodeKeyChallenge.flatMap { $0.isZero ? nil : $0 }) }
        return finish(payload: payload, consumed: end)
    }

    private mutating func finish(payload: EarlyPayload?, consumed: Int) -> (payload: EarlyPayload?, remainder: [UInt8]) {
        isDone = true
        let remainder = Array(buffer[consumed...])
        buffer = []
        return (payload, remainder)
    }

    private mutating func fail(_ error: ControlTransportError) -> ControlTransportError {
        isDone = true
        buffer = []
        return error
    }
}

private struct EarlyNoise: Decodable {
    var nodeKeyChallenge: ChallengePublicKey?
}
