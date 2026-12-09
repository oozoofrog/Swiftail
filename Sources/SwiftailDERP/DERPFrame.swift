import SwiftailBase

struct DERPFrame: Sendable, Equatable {
    enum Kind: UInt8, Sendable {
        case serverKey = 0x01
        case clientInfo = 0x02
        case serverInfo = 0x03
        case sendPacket = 0x04
        case recvPacket = 0x05
        case keepAlive = 0x06
        case notePreferred = 0x07
        case peerGone = 0x08
        case peerPresent = 0x09
        case ping = 0x12
        case pong = 0x13
        case health = 0x14
        case restarting = 0x15
    }

    static let headerSize = 5
    static let keySize = 32
    static let maximumBody = 1 << 20

    let type: UInt8
    let body: [UInt8]

    var kind: Kind? { Kind(rawValue: type) }

    static func encoded(_ kind: Kind, body: [UInt8]) -> [UInt8] {
        [kind.rawValue] + UInt32(clamping: body.count).bigEndianBytes + body
    }
}

struct DERPFrameReader: Sendable {
    private var buffer: [UInt8] = []
    private var start = 0

    mutating func append(_ bytes: [UInt8]) {
        buffer += bytes
    }

    mutating func nextFrame(maximumBody: Int) throws(DERPError) -> DERPFrame? {
        guard buffer.count - start >= DERPFrame.headerSize else { return nil }
        let length = Int(buffer.bigEndianUInt32(at: start + 1))
        guard length <= maximumBody else { throw .frameTooLarge }
        let end = start + DERPFrame.headerSize + length
        guard buffer.count >= end else { return nil }
        let frame = DERPFrame(type: buffer[start], body: Array(buffer[(start + DERPFrame.headerSize)..<end]))
        start = end
        return frame
    }

    mutating func compact() {
        buffer.removeSubrange(..<start)
        start = 0
    }

    mutating func discard() {
        buffer = []
        start = 0
    }
}
