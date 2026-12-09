import SwiftailBase

package struct HTTPResponseHead: Sendable {
    package struct Header: Sendable, Equatable {
        package let name: [UInt8]
        package let value: [UInt8]
    }

    package let status: Int
    package let headers: [Header]
    package let remainder: [UInt8]

    package func firstValue(ofHeader name: String) -> [UInt8]? {
        let wanted = name.utf8.map(\.asciiLowercased)
        return headers.first { $0.name.map(\.asciiLowercased) == wanted }?.value
    }
}

extension HTTPResponseHead {
    package enum ParseError: Error, Sendable, Equatable {
        case malformedStatusLine
        case malformedHeader(status: Int)
        case tooLarge
        case closed
    }

    package struct Parser: Sendable {
        package static let maximumHeadSize = 16 * 1024

        package private(set) var buffer: [UInt8] = []
        private var isDone = false

        package init() {}

        package mutating func receive(_ bytes: [UInt8]) throws(ParseError) -> HTTPResponseHead? {
            guard !isDone else { throw .closed }
            let searchStart = max(0, buffer.count - 3)
            buffer += bytes

            let searchEnd = min(buffer.count, Self.maximumHeadSize)
            guard let headEnd = Self.endOfHead(in: buffer, from: searchStart, to: searchEnd) else {
                guard buffer.count < Self.maximumHeadSize else {
                    isDone = true
                    buffer = []
                    throw .tooLarge
                }
                return nil
            }

            isDone = true
            let head = buffer[..<(headEnd - 4)]
            let remainder = Array(buffer[headEnd...])
            buffer = []
            return try Self.parse(head, remainder: remainder)
        }

        private static func endOfHead(in bytes: [UInt8], from searchStart: Int, to searchEnd: Int) -> Int? {
            let firstEnd = searchStart + 4
            guard firstEnd <= searchEnd else { return nil }
            for end in firstEnd...searchEnd where bytes[(end - 4)..<end].elementsEqual(crlfcrlf) {
                return end
            }
            return nil
        }

        private static func parse(_ head: ArraySlice<UInt8>, remainder: [UInt8]) throws(ParseError) -> HTTPResponseHead {
            var lines = head.split(separator: crlf, omittingEmptySubsequences: false)
            let status = try statusCode(of: lines.removeFirst())
            var headers: [Header] = []
            for line in lines {
                guard let header = Header(parsing: line) else { throw .malformedHeader(status: status) }
                headers.append(header)
            }
            return HTTPResponseHead(status: status, headers: headers, remainder: remainder)
        }

        private static func statusCode(of line: ArraySlice<UInt8>) throws(ParseError) -> Int {
            let parts = line.split(separator: UInt8(ascii: " "), maxSplits: 2, omittingEmptySubsequences: false)
            guard !line.contains(where: isForbiddenControl),
                  parts.count >= 2,
                  parts[0].count == 8,
                  parts[0].starts(with: "HTTP/1.".utf8),
                  let minor = parts[0].last, isDigit(minor),
                  parts[1].count == 3,
                  parts[1].allSatisfy(isDigit)
            else { throw .malformedStatusLine }
            return parts[1].reduce(0) { $0 * 10 + Int($1 - UInt8(ascii: "0")) }
        }

        private static func isDigit(_ byte: UInt8) -> Bool {
            (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(byte)
        }

        fileprivate static func isForbiddenControl(_ byte: UInt8) -> Bool {
            (byte < 0x20 && byte != 0x09) || byte == 0x7F
        }

        private static let crlf: [UInt8] = [0x0D, 0x0A]
        private static let crlfcrlf: [UInt8] = [0x0D, 0x0A, 0x0D, 0x0A]
    }
}

extension HTTPResponseHead.Header {
    fileprivate init?(parsing line: ArraySlice<UInt8>) {
        guard let colon = line.firstIndex(of: UInt8(ascii: ":")) else { return nil }
        let name = line[..<colon]
        guard !name.isEmpty, name.allSatisfy(Self.isTokenCharacter) else { return nil }

        var value = line[(colon + 1)...]
        guard !value.contains(where: HTTPResponseHead.Parser.isForbiddenControl) else { return nil }
        while let first = value.first, Self.isWhitespace(first) { value = value.dropFirst() }
        while let last = value.last, Self.isWhitespace(last) { value = value.dropLast() }
        self.init(name: Array(name), value: Array(value))
    }

    private static func isWhitespace(_ byte: UInt8) -> Bool {
        byte == UInt8(ascii: " ") || byte == UInt8(ascii: "\t")
    }

    private static func isTokenCharacter(_ byte: UInt8) -> Bool {
        switch byte {
        case UInt8(ascii: "0")...UInt8(ascii: "9"), UInt8(ascii: "a")...UInt8(ascii: "z"), UInt8(ascii: "A")...UInt8(ascii: "Z"):
            true
        default:
            "!#$%&'*+-.^_`|~".utf8.contains(byte)
        }
    }
}
