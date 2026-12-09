struct FlowControlWindow: Equatable {
    static let maximum = Int(Int32.max)
    static let defaultInitialSize = 65_535

    private(set) var available: Int

    init(_ available: Int = defaultInitialSize) {
        self.available = available
    }

    mutating func consume(_ count: Int) {
        available -= count
    }

    mutating func adjust(by delta: Int) -> Bool {
        guard available + delta <= Self.maximum else { return false }
        available += delta
        return true
    }
}

struct PeerSettings: Equatable {
    private enum Identifier: UInt16 {
        case enablePush = 0x2, maxConcurrentStreams = 0x3, initialWindowSize = 0x4, maxFrameSize = 0x5
    }

    var maxConcurrentStreams = Int.max
    var initialWindowSize = FlowControlWindow.defaultInitialSize
    var maxFrameSize = 16_384

    mutating func apply(_ setting: Frame.Setting) throws(HTTP2Error) -> Int {
        let value = Int(setting.value)
        switch Identifier(rawValue: setting.identifier) {
        case .enablePush:
            guard setting.value == 0 else { throw .connection(.protocolError) }
        case .maxConcurrentStreams:
            maxConcurrentStreams = value
        case .initialWindowSize:
            guard value <= FlowControlWindow.maximum else { throw .connection(.flowControlError) }
            let delta = value - initialWindowSize
            initialWindowSize = value
            return delta
        case .maxFrameSize:
            guard (16_384...16_777_215).contains(value) else { throw .connection(.protocolError) }
            maxFrameSize = value
        case nil:
            break
        }
        return 0
    }
}

struct StreamState {
    var hasReceivedHead = false
    var sendWindow: FlowControlWindow
    var unsentBody: ArraySlice<UInt8>?
    let isHeadRequest: Bool
    var declaredBodyLength: Int?
    var receivedBodyLength = 0
    var pendingWindowCredit = 0

    init(sendWindowSize: Int, body: [UInt8]?, isHeadRequest: Bool) {
        sendWindow = FlowControlWindow(sendWindowSize)
        unsentBody = body?[...]
        self.isHeadRequest = isHeadRequest
    }
}
