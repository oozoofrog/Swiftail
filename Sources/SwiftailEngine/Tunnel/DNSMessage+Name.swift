import SwiftailBase

extension DNSMessage {
    struct Name: Hashable, Sendable {
        let labels: [[UInt8]]

        static let maxPresentationLength = 254
        static let maxLabelLength = 63
        static let maxPointers = 10

        enum ParseError: Error, Equatable, Sendable {
            case truncated, reservedLabelType, labelContainsDot, tooLong, tooManyPointers
        }

        private init(validatedLabels: [[UInt8]]) {
            labels = validatedLabels
        }

        init?(_ text: String) {
            var bytes = Array(text.utf8)
            if bytes.first == Self.dot { bytes.removeFirst() }
            if bytes.last == Self.dot { bytes.removeLast() }
            guard !bytes.isEmpty else {
                self.init(validatedLabels: [])
                return
            }
            guard bytes.count + 1 <= Self.maxPresentationLength, Self.isPrintable(bytes) else { return nil }
            let labels = bytes.split(separator: Self.dot, omittingEmptySubsequences: false).map(Array.init)
            guard labels.allSatisfy({ (1...Self.maxLabelLength).contains($0.count) }) else { return nil }
            self.init(validatedLabels: labels)
        }

        static func read(from message: [UInt8], at offset: Int) throws(ParseError) -> (name: Name, end: Int) {
            var labels: [[UInt8]] = []
            var presentationLength = 0
            var cursor = offset
            var end: Int?
            var pointers = 0
            while true {
                guard cursor < message.count else { throw .truncated }
                let lead = message[cursor]
                cursor += 1
                switch lead & 0xC0 {
                case 0x00:
                    if lead == 0 { return (Name(validatedLabels: labels), end ?? cursor) }
                    let labelEnd = cursor + Int(lead)
                    guard labelEnd <= message.count else { throw .truncated }
                    let label = message[cursor..<labelEnd]
                    guard !label.contains(dot) else { throw .labelContainsDot }
                    guard presentationLength + label.count < maxPresentationLength else { throw .tooLong }
                    labels.append(Array(label))
                    presentationLength += label.count + 1
                    cursor = labelEnd
                case 0xC0:
                    guard cursor < message.count else { throw .truncated }
                    let low = message[cursor]
                    cursor += 1
                    if pointers == 0 { end = cursor }
                    pointers += 1
                    guard pointers <= maxPointers else { throw .tooManyPointers }
                    cursor = Int(lead & 0x3F) << 8 | Int(low)
                default:
                    throw .reservedLabelType
                }
            }
        }

        var wireFormat: [UInt8] {
            labels.reduce(into: []) { $0.append(UInt8($1.count)); $0 += $1 } + [0]
        }

        func lowercased() -> Name {
            Name(validatedLabels: labels.map { $0.map(\.asciiLowercased) })
        }

        var isPrintable: Bool { labels.allSatisfy(Self.isPrintable) }

        func isWithin(_ zone: Name) -> Bool {
            labels.count >= zone.labels.count && labels.suffix(zone.labels.count).elementsEqual(zone.labels)
        }

        private static let dot = UInt8(ascii: ".")
        private static func isPrintable(_ bytes: [UInt8]) -> Bool { bytes.allSatisfy { $0 > 0x20 && $0 != 0x7F } }
    }
}
