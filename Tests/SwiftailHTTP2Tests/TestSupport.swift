import Testing

@testable import SwiftailHTTP2

func hex(_ string: String) -> [UInt8] {
    let digits = string.filter { !$0.isWhitespace }
    var bytes: [UInt8] = []
    var index = digits.startIndex
    while index < digits.endIndex {
        let next = digits.index(index, offsetBy: 2)
        bytes.append(UInt8(digits[index..<next], radix: 16) ?? 0)
        index = next
    }
    return bytes
}

func frameBytes(_ type: UInt8, flags: UInt8 = 0, stream: UInt32 = 0, payload: [UInt8] = []) -> [UInt8] {
    let length = payload.count
    return [UInt8(length >> 16 & 0xff), UInt8(length >> 8 & 0xff), UInt8(length & 0xff), type, flags] + stream.bigEndianBytes + payload
}

func settingsBytes(_ settings: [(UInt16, UInt32)] = []) -> [UInt8] {
    frameBytes(4, payload: settings.flatMap { [UInt8($0.0 >> 8), UInt8($0.0 & 0xff)] + $0.1.bigEndianBytes })
}

func windowUpdateBytes(stream: UInt32, increment: UInt32) -> [UInt8] {
    frameBytes(8, stream: stream, payload: increment.bigEndianBytes)
}

func rstStreamBytes(stream: UInt32, code: UInt32) -> [UInt8] {
    frameBytes(3, stream: stream, payload: code.bigEndianBytes)
}

func goAwayBytes(lastStream: UInt32, code: UInt32) -> [UInt8] {
    frameBytes(7, payload: lastStream.bigEndianBytes + code.bigEndianBytes)
}

func responseHeadBytes(stream: UInt32, status: String = "200", headers: [HeaderField] = [], endStream: Bool = false) -> [UInt8] {
    let block = HPACKEncoder.encode([HeaderField(":status", status)] + headers)
    return frameBytes(1, flags: 0x4 | (endStream ? 0x1 : 0), stream: stream, payload: block)
}

func dataBytes(stream: UInt32, _ payload: [UInt8], endStream: Bool = false) -> [UInt8] {
    frameBytes(0, flags: endStream ? 0x1 : 0, stream: stream, payload: payload)
}

private extension UInt32 {
    var bigEndianBytes: [UInt8] {
        [UInt8(self >> 24), UInt8((self >> 16) & 0xff), UInt8((self >> 8) & 0xff), UInt8(self & 0xff)]
    }
}

func parseFrames(_ bytes: [UInt8], maximumPayloadLength: Int = FrameBuffer.defaultMaximumPayloadLength) throws -> [Frame] {
    var buffer = FrameBuffer(maximumPayloadLength: maximumPayloadLength)
    buffer.append(bytes)
    var frames: [Frame] = []
    while let frame = try buffer.nextFrame() { frames.append(frame) }
    return frames
}

extension HTTP2ClientConnection {
    mutating func takeOutboundFrames() throws -> [Frame] {
        var bytes = takeOutboundBytes()
        if bytes.starts(with: HTTP2ClientConnection.preface) { bytes.removeFirst(HTTP2ClientConnection.preface.count) }
        return try parseFrames(bytes, maximumPayloadLength: 1 << 24)
    }

    static func established(serverSettings: [(UInt16, UInt32)] = []) throws -> HTTP2ClientConnection {
        var connection = HTTP2ClientConnection()
        _ = connection.takeOutboundBytes()
        _ = try connection.receive(settingsBytes(serverSettings))
        _ = connection.takeOutboundBytes()
        return connection
    }
}

let getRequest = HTTP2ClientConnection.Request(method: "GET", path: "/key?v=148", authority: "tail0001")

struct SplitMix64 {
    var state: UInt64

    mutating func next() -> UInt64 {
        state &+= 0x9e37_79b9_7f4a_7c15
        var z = state
        z = (z ^ (z >> 30)) &* 0xbf58_476d_1ce4_e5b9
        z = (z ^ (z >> 27)) &* 0x94d0_49bb_1331_11eb
        return z ^ (z >> 31)
    }

    mutating func bytes(count: Int) -> [UInt8] {
        (0..<count).map { _ in UInt8(truncatingIfNeeded: next()) }
    }
}
