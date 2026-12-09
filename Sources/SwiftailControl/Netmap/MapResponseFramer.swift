import Foundation

public struct MapResponseFramer: Sendable {
    static let maximumFrameSize = 8 << 20

    static let maximumNestingDepth = 64

    static let maximumValueCount = 1_000_000

    private static let headerSize = 4

    private var buffer: [UInt8] = []
    private var failure: MapError?

    public init() {}

    public mutating func receive(_ bytes: [UInt8]) throws(MapError) -> [MapResponse] {
        if let failure { throw failure }
        do {
            return try decodeFrames(appending: bytes)
        } catch {
            failure = error
            buffer = []
            throw error
        }
    }

    private mutating func decodeFrames(appending bytes: [UInt8]) throws(MapError) -> [MapResponse] {
        buffer += bytes
        var responses: [MapResponse] = []
        var start = 0
        while buffer.count - start >= Self.headerSize {
            let length = buffer[start..<start + Self.headerSize].reversed().reduce(0) { $0 << 8 | Int($1) }
            guard length <= Self.maximumFrameSize else { throw .frameTooLarge }
            let payloadStart = start + Self.headerSize
            guard buffer.count - payloadStart >= length else { break }
            let payload = buffer[payloadStart..<payloadStart + length]
            try Self.checkShape(of: payload)
            do {
                responses.append(try JSONDecoder().decode(MapResponse.self, from: Data(payload)))
            } catch {
                throw .malformed
            }
            start = payloadStart + length
        }
        buffer.removeFirst(start)
        return responses
    }

    static func checkShape(of json: ArraySlice<UInt8>) throws(MapError) {
        var depth = 0
        var values = 0
        var inString = false
        var escaped = false
        var awaitingFirstValue = false
        for byte in json {
            guard byte != 0 else { throw .malformed }
            if inString {
                if escaped {
                    escaped = false
                } else if byte == UInt8(ascii: "\\") {
                    escaped = true
                } else if byte == UInt8(ascii: "\"") {
                    inString = false
                }
                continue
            }
            switch byte {
            case UInt8(ascii: " "), UInt8(ascii: "\t"), UInt8(ascii: "\n"), UInt8(ascii: "\r"):
                continue
            case UInt8(ascii: "]"), UInt8(ascii: "}"):
                awaitingFirstValue = false
                depth -= 1
                continue
            default:
                break
            }
            if awaitingFirstValue {
                awaitingFirstValue = false
                values += 1
            }
            switch byte {
            case UInt8(ascii: "\""):
                inString = true
            case UInt8(ascii: "["), UInt8(ascii: "{"):
                depth += 1
                guard depth <= maximumNestingDepth else { throw .malformed }
                awaitingFirstValue = true
            case UInt8(ascii: ","):
                values += 1
            default:
                break
            }
            guard values <= maximumValueCount else { throw .malformed }
        }
    }
}
