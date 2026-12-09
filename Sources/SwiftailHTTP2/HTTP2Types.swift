public struct HTTP2StreamID: Hashable, Sendable {
    public let rawValue: UInt32

    static let connection = HTTP2StreamID(0)

    init(_ rawValue: UInt32) {
        self.rawValue = rawValue
    }
}

public struct HeaderField: Sendable, Equatable {
    public var name: String
    public var value: String

    public init(_ name: String, _ value: String) {
        self.name = name
        self.value = value
    }
}

public enum HTTP2Error: Error, Sendable, Equatable {
    case connectionFailed(code: UInt32)
    case connectionClosed
    case tooManyStreams
    case invalidRequest

    static func connection(_ code: HTTP2ErrorCode) -> HTTP2Error {
        .connectionFailed(code: code.rawValue)
    }
}

enum HTTP2ErrorCode: UInt32 {
    case noError = 0x0
    case protocolError = 0x1
    case flowControlError = 0x3
    case streamClosed = 0x5
    case frameSizeError = 0x6
    case cancel = 0x8
    case compressionError = 0x9
    case enhanceYourCalm = 0xb
}
