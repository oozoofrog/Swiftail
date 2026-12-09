public struct HTTP2ClientConnection: Sendable {
    public struct Request: Sendable {
        public var method: String
        public var path: String
        public var authority: String
        public var headers: [HeaderField]

        public init(method: String, path: String, authority: String, headers: [HeaderField] = []) {
            self.method = method
            self.path = path
            self.authority = authority
            self.headers = headers
        }

        func headerFields() throws(HTTP2Error) -> [HeaderField] {
            for pseudo in [method, path, authority] {
                guard !pseudo.isEmpty, !pseudo.utf8.contains(where: { $0 <= 0x20 || $0 == 0x7f }) else { throw .invalidRequest }
            }
            guard headers.allSatisfy(HeaderValidation.isValid) else { throw .invalidRequest }
            return [
                HeaderField(":method", method),
                HeaderField(":scheme", "https"),
                HeaderField(":authority", authority),
                HeaderField(":path", path),
            ] + headers
        }
    }

    public enum Event: Sendable, Equatable {
        case responseHead(HTTP2StreamID, status: Int, headers: [HeaderField])
        case responseData(HTTP2StreamID, [UInt8])
        case streamClosed(HTTP2StreamID, resetCode: UInt32?)
        case goAway(lastStreamID: HTTP2StreamID, code: UInt32)
    }

    enum Phase {
        case open
        case draining
        case failed
    }

    struct HeaderBlockInProgress {
        var stream: HTTP2StreamID
        var bytes: [UInt8]
        var endStream: Bool
    }

    static let preface = Array("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8)
    static let enablePushIdentifier: UInt16 = 0x2
    static let maxHeaderListSizeIdentifier: UInt16 = 0x6
    static let maximumHeaderBlockSize = 65_536
    static let maximumPendingControlBytes = 65_536

    var phase = Phase.open
    var outbound: [UInt8]
    var pendingControlBytes = 0
    var pendingConnectionWindowCredit = 0
    var frames = FrameBuffer()
    var decoder = HPACKDecoder()
    var peerSettings = PeerSettings()
    var sendWindow = FlowControlWindow()
    var streams: [HTTP2StreamID: StreamState] = [:]
    var nextStreamID: UInt32 = 1
    var headerBlock: HeaderBlockInProgress?
    var hasReceivedSettings = false

    private var sortedStreamIDs: [HTTP2StreamID] {
        streams.keys.sorted { $0.rawValue < $1.rawValue }
    }

    public init() {
        let settings = [
            Frame.Setting(identifier: Self.enablePushIdentifier, value: 0),
            Frame.Setting(identifier: Self.maxHeaderListSizeIdentifier, value: UInt32(HPACKDecoder.defaultHeaderListSize)),
        ]
        outbound = Self.preface + FrameEncoder.settings(settings)
    }

    public mutating func startRequest(_ request: Request, body: [UInt8]?) throws(HTTP2Error) -> HTTP2StreamID {
        guard phase == .open, nextStreamID <= 0x7fff_ffff else { throw .connectionClosed }
        let fields = try request.headerFields()
        guard streams.count < peerSettings.maxConcurrentStreams else { throw .tooManyStreams }

        let id = HTTP2StreamID(nextStreamID)
        nextStreamID += 2
        streams[id] = StreamState(
            sendWindowSize: peerSettings.initialWindowSize, body: body, isHeadRequest: request.method == "HEAD")
        outbound += FrameEncoder.headers(
            id, block: HPACKEncoder.encode(fields), endStream: body == nil,
            maximumPayloadLength: peerSettings.maxFrameSize)
        sendBody(of: id)
        return id
    }

    public mutating func cancel(_ stream: HTTP2StreamID) {
        guard phase != .failed, streams.removeValue(forKey: stream) != nil else { return }
        outbound += FrameEncoder.rstStream(stream, code: .cancel)
    }

    public mutating func takeOutboundBytes() -> [UInt8] {
        if phase != .failed { queueWindowUpdates() }
        defer {
            outbound = []
            pendingControlBytes = 0
        }
        return outbound
    }

    public mutating func receive(_ bytes: [UInt8]) throws(HTTP2Error) -> [Event] {
        guard phase != .failed else { throw .connectionClosed }
        var events: [Event] = []
        do throws(HTTP2Error) {
            frames.append(bytes)
            while let frame = try frames.nextFrame() {
                try handle(frame, events: &events)
                guard pendingControlBytes <= Self.maximumPendingControlBytes else { throw .connection(.enhanceYourCalm) }
            }
            frames.discardConsumedBytes()
        } catch {
            phase = .failed
            if case .connectionFailed(let code) = error {
                outbound += FrameEncoder.goAway(lastStreamID: .connection, code: code)
            }
            throw error
        }
        return events
    }

    mutating func sendBody(of id: HTTP2StreamID) {
        guard var stream = streams[id], var body = stream.unsentBody else { return }
        while true {
            let allowance = max(0, min(sendWindow.available, stream.sendWindow.available, peerSettings.maxFrameSize))
            let size = min(body.count, allowance)
            if size == 0 && !body.isEmpty { break }
            let chunk = body.prefix(size)
            body = body.dropFirst(size)
            let isLast = body.isEmpty
            outbound += FrameEncoder.data(id, chunk, endStream: isLast)
            sendWindow.consume(size)
            stream.sendWindow.consume(size)
            if isLast { break }
        }
        stream.unsentBody = body.isEmpty ? nil : body
        streams[id] = stream
    }

    mutating func sendPendingBodies() {
        for id in sortedStreamIDs {
            sendBody(of: id)
        }
    }

    private mutating func queueWindowUpdates() {
        outbound += Self.windowUpdates(.connection, credit: pendingConnectionWindowCredit)
        pendingConnectionWindowCredit = 0
        for id in sortedStreamIDs {
            guard let credit = streams[id]?.pendingWindowCredit, credit > 0 else { continue }
            outbound += Self.windowUpdates(id, credit: credit)
            streams[id]?.pendingWindowCredit = 0
        }
    }

    private static func windowUpdates(_ stream: HTTP2StreamID, credit: Int) -> [UInt8] {
        var bytes: [UInt8] = []
        var remaining = credit
        while remaining > 0 {
            let increment = min(remaining, FlowControlWindow.maximum)
            bytes += FrameEncoder.windowUpdate(stream, increment: increment)
            remaining -= increment
        }
        return bytes
    }
}
