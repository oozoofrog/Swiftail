enum Frame: Equatable {
    struct Setting: Equatable {
        var identifier: UInt16
        var value: UInt32
    }

    case data(HTTP2StreamID, [UInt8], endStream: Bool, flowControlledLength: Int)
    case headers(HTTP2StreamID, blockFragment: [UInt8], endStream: Bool, endHeaders: Bool)
    case priority
    case rstStream(HTTP2StreamID, code: UInt32)
    case settings([Setting])
    case settingsAcknowledgement
    case pushPromise
    case ping(ack: Bool, data: [UInt8])
    case goAway(lastStreamID: HTTP2StreamID, code: UInt32)
    case windowUpdate(HTTP2StreamID, increment: UInt32)
    case continuation(HTTP2StreamID, blockFragment: [UInt8], endHeaders: Bool)
    case unknown(type: UInt8)
}

struct FrameHeader: Equatable {
    static let size = 9

    var payloadLength: Int
    var type: UInt8
    var flags: UInt8
    var streamID: HTTP2StreamID

    init?(parsing bytes: ArraySlice<UInt8>) {
        var reader = ByteReader(bytes)
        guard let high = reader.uint8(), let low = reader.uint16(), let type = reader.uint8(),
              let flags = reader.uint8(), let streamID = reader.uint32()
        else { return nil }
        payloadLength = Int(high) << 16 | Int(low)
        self.type = type
        self.flags = flags
        self.streamID = HTTP2StreamID(streamID & 0x7fff_ffff)
    }

    init(payloadLength: Int, type: FrameType, flags: UInt8 = 0, streamID: HTTP2StreamID) {
        self.payloadLength = payloadLength
        self.type = type.rawValue
        self.flags = flags
        self.streamID = streamID
    }

    var bytes: [UInt8] {
        let length = UInt32(truncatingIfNeeded: payloadLength)
        return [UInt8(truncatingIfNeeded: length >> 16), UInt8(truncatingIfNeeded: length >> 8), UInt8(truncatingIfNeeded: length), type, flags]
            + streamID.rawValue.bigEndianBytes
    }
}

enum FrameType: UInt8 {
    case data = 0x0, headers = 0x1, priority = 0x2, rstStream = 0x3, settings = 0x4
    case pushPromise = 0x5, ping = 0x6, goAway = 0x7, windowUpdate = 0x8, continuation = 0x9
}

enum FrameFlag {
    static let endStream: UInt8 = 0x1
    static let acknowledgement: UInt8 = 0x1
    static let endHeaders: UInt8 = 0x4
    static let padded: UInt8 = 0x8
    static let priority: UInt8 = 0x20
}

extension Frame {
    init(header: FrameHeader, payload: ArraySlice<UInt8>) throws(HTTP2Error) {
        let stream = header.streamID
        let flags = header.flags
        var reader = ByteReader(payload)
        guard let type = FrameType(rawValue: header.type) else {
            self = .unknown(type: header.type)
            return
        }
        switch type {
        case .data:
            guard stream != .connection else { throw .connection(.protocolError) }
            let data = try Self.removingPadding(from: payload, flags: flags)
            self = .data(stream, Array(data), endStream: flags & FrameFlag.endStream != 0, flowControlledLength: payload.count)
        case .headers:
            guard stream != .connection else { throw .connection(.protocolError) }
            let hasPriority = flags & FrameFlag.priority != 0
            let content = try Self.removingPadding(from: payload, flags: flags, prefixSize: hasPriority ? 5 : 0)
            let fragment = content.dropFirst(hasPriority ? 5 : 0)
            self = .headers(stream, blockFragment: Array(fragment), endStream: flags & FrameFlag.endStream != 0, endHeaders: flags & FrameFlag.endHeaders != 0)
        case .priority:
            guard stream != .connection else { throw .connection(.protocolError) }
            guard payload.count == 5 else { throw .connection(.frameSizeError) }
            self = .priority
        case .rstStream:
            guard stream != .connection else { throw .connection(.protocolError) }
            guard payload.count == 4, let code = reader.uint32() else { throw .connection(.frameSizeError) }
            self = .rstStream(stream, code: code)
        case .settings:
            guard stream == .connection else { throw .connection(.protocolError) }
            if flags & FrameFlag.acknowledgement != 0 {
                guard payload.isEmpty else { throw .connection(.frameSizeError) }
                self = .settingsAcknowledgement
                return
            }
            guard payload.count % 6 == 0 else { throw .connection(.frameSizeError) }
            var settings: [Setting] = []
            while let identifier = reader.uint16(), let value = reader.uint32() {
                settings.append(Setting(identifier: identifier, value: value))
            }
            self = .settings(settings)
        case .pushPromise:
            self = .pushPromise
        case .ping:
            guard stream == .connection else { throw .connection(.protocolError) }
            guard payload.count == 8 else { throw .connection(.frameSizeError) }
            self = .ping(ack: flags & FrameFlag.acknowledgement != 0, data: Array(payload))
        case .goAway:
            guard stream == .connection else { throw .connection(.protocolError) }
            guard let last = reader.uint32(), let code = reader.uint32() else { throw .connection(.frameSizeError) }
            self = .goAway(lastStreamID: HTTP2StreamID(last & 0x7fff_ffff), code: code)
        case .windowUpdate:
            guard payload.count == 4, let increment = reader.uint32() else { throw .connection(.frameSizeError) }
            self = .windowUpdate(stream, increment: increment & 0x7fff_ffff)
        case .continuation:
            guard stream != .connection else { throw .connection(.protocolError) }
            self = .continuation(stream, blockFragment: Array(payload), endHeaders: flags & FrameFlag.endHeaders != 0)
        }
    }

    private static func removingPadding(
        from payload: ArraySlice<UInt8>, flags: UInt8, prefixSize: Int = 0
    ) throws(HTTP2Error) -> ArraySlice<UInt8> {
        var content = payload
        if flags & FrameFlag.padded != 0 {
            guard let padLength = content.first else { throw .connection(.frameSizeError) }
            content = content.dropFirst()
            guard Int(padLength) <= content.count else { throw .connection(.protocolError) }
            content = content.dropLast(Int(padLength))
        }
        guard content.count >= prefixSize else { throw .connection(.frameSizeError) }
        return content
    }
}

struct FrameBuffer {
    static let defaultMaximumPayloadLength = 16_384

    private let maximumPayloadLength: Int
    private var bytes: [UInt8] = []
    private var start = 0

    init(maximumPayloadLength: Int = defaultMaximumPayloadLength) {
        self.maximumPayloadLength = maximumPayloadLength
    }

    mutating func append(_ newBytes: [UInt8]) {
        bytes.append(contentsOf: newBytes)
    }

    mutating func nextFrame() throws(HTTP2Error) -> Frame? {
        guard let header = FrameHeader(parsing: bytes[start...].prefix(FrameHeader.size)) else { return nil }
        guard header.payloadLength <= maximumPayloadLength else { throw .connection(.frameSizeError) }
        let end = start + FrameHeader.size + header.payloadLength
        guard bytes.count >= end else { return nil }
        let frame = try Frame(header: header, payload: bytes[start + FrameHeader.size..<end])
        start = end
        return frame
    }

    mutating func discardConsumedBytes() {
        bytes.removeFirst(start)
        start = 0
    }
}

enum FrameEncoder {
    private static func frame(_ type: FrameType, flags: UInt8 = 0, stream: HTTP2StreamID = .connection, payload: [UInt8] = []) -> [UInt8] {
        FrameHeader(payloadLength: payload.count, type: type, flags: flags, streamID: stream).bytes + payload
    }

    static func settings(_ settings: [Frame.Setting]) -> [UInt8] {
        frame(.settings, payload: settings.flatMap { $0.identifier.bigEndianBytes + $0.value.bigEndianBytes })
    }

    static func settingsAcknowledgement() -> [UInt8] {
        frame(.settings, flags: FrameFlag.acknowledgement)
    }

    static func headers(_ stream: HTTP2StreamID, block: [UInt8], endStream: Bool, maximumPayloadLength: Int) -> [UInt8] {
        var output: [UInt8] = []
        var rest = block[...]
        var isFirst = true
        repeat {
            let fragment = rest.prefix(maximumPayloadLength)
            rest = rest.dropFirst(fragment.count)
            var flags: UInt8 = rest.isEmpty ? FrameFlag.endHeaders : 0
            if isFirst && endStream { flags |= FrameFlag.endStream }
            output += frame(isFirst ? .headers : .continuation, flags: flags, stream: stream, payload: Array(fragment))
            isFirst = false
        } while !rest.isEmpty
        return output
    }

    static func data(_ stream: HTTP2StreamID, _ payload: ArraySlice<UInt8>, endStream: Bool) -> [UInt8] {
        frame(.data, flags: endStream ? FrameFlag.endStream : 0, stream: stream, payload: Array(payload))
    }

    static func rstStream(_ stream: HTTP2StreamID, code: HTTP2ErrorCode) -> [UInt8] {
        frame(.rstStream, stream: stream, payload: code.rawValue.bigEndianBytes)
    }

    static func pingAcknowledgement(_ data: [UInt8]) -> [UInt8] {
        frame(.ping, flags: FrameFlag.acknowledgement, payload: data)
    }

    static func goAway(lastStreamID: HTTP2StreamID, code: UInt32) -> [UInt8] {
        frame(.goAway, payload: lastStreamID.rawValue.bigEndianBytes + code.bigEndianBytes)
    }

    static func windowUpdate(_ stream: HTTP2StreamID, increment: Int) -> [UInt8] {
        frame(.windowUpdate, stream: stream, payload: UInt32(truncatingIfNeeded: increment).bigEndianBytes)
    }
}

private extension FixedWidthInteger {
    var bigEndianBytes: [UInt8] {
        stride(from: Self.bitWidth - 8, through: 0, by: -8).map { UInt8(truncatingIfNeeded: self >> $0) }
    }
}
