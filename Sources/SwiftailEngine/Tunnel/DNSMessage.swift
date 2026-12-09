import SwiftailBase

enum DNSMessage {
    static let headerLength = 12
    static let defaultUDPPayloadLimit = 512
    static let internetClass: UInt16 = 1

    static func udpPayloadLimit(ofQuery message: [UInt8]) -> Int {
        let optLength = 11
        guard message.count >= headerLength + optLength, message.bigEndianUInt16(at: 10) != 0 else {
            return defaultUDPPayloadLimit
        }
        let opt = message.count - optLength
        guard message[opt] == 0,
              message.bigEndianUInt16(at: opt + 1) == RecordType.opt.rawValue,
              message[opt + 6] == 0,
              message.bigEndianUInt16(at: opt + 9) == 0
        else { return defaultUDPPayloadLimit }
        return Int(message.bigEndianUInt16(at: opt + 3))
    }

    struct Header: Equatable, Sendable {
        var id: UInt16
        var flags: Flags

        struct Flags: OptionSet, Sendable {
            let rawValue: UInt16

            static let response = Flags(rawValue: 1 << 15)
            static let authoritative = Flags(rawValue: 1 << 10)
            static let truncated = Flags(rawValue: 1 << 9)
            static let recursionDesired = Flags(rawValue: 1 << 8)
            static let recursionAvailable = Flags(rawValue: 1 << 7)
            static let reserved = Flags(rawValue: 1 << 6)
            static let responseCodeBits = Flags(rawValue: 0x000F)
        }

        init?(parsing message: [UInt8]) {
            guard message.count >= DNSMessage.headerLength else { return nil }
            id = message.bigEndianUInt16(at: 0)
            flags = Flags(rawValue: message.bigEndianUInt16(at: 2))
        }

        init(id: UInt16, flags: Flags) {
            self.id = id
            self.flags = flags
        }

        mutating func setResponseCode(_ code: ResponseCode) {
            flags.subtract(.responseCodeBits)
            flags.insert(Flags(rawValue: code.rawValue))
        }
    }

    enum ResponseCode: UInt16, Sendable {
        case noError = 0, formatError = 1, serverFailure = 2, nameError = 3, notImplemented = 4
    }

    struct RecordType: Hashable, Sendable {
        let rawValue: UInt16

        static let a = RecordType(rawValue: 1)
        static let ns = RecordType(rawValue: 2)
        static let soa = RecordType(rawValue: 6)
        static let ptr = RecordType(rawValue: 12)
        static let hinfo = RecordType(rawValue: 13)
        static let aaaa = RecordType(rawValue: 28)
        static let opt = RecordType(rawValue: 41)
        static let axfr = RecordType(rawValue: 252)
        static let any = RecordType(rawValue: 255)
    }

    struct Question: Equatable, Sendable {
        var name: Name
        var type: RecordType
        var recordClass: UInt16
    }

    struct Query: Equatable, Sendable {
        let header: Header
        let question: Question

        enum ParseError: Error, Equatable, Sendable {
            case truncatedHeader, notAQuery, noQuestion
            case malformedName(Name.ParseError)
            case truncatedQuestion
        }

        init(parsing message: [UInt8]) throws(ParseError) {
            guard let header = Header(parsing: message) else { throw .truncatedHeader }
            guard !header.flags.contains(.response) else { throw .notAQuery }
            guard message.bigEndianUInt16(at: 4) > 0 else { throw .noQuestion }
            let name: Name
            let end: Int
            do {
                (name, end) = try Name.read(from: message, at: DNSMessage.headerLength)
            } catch {
                throw .malformedName(error)
            }
            guard end + 4 <= message.count else { throw .truncatedQuestion }
            self.header = header
            question = Question(
                name: name,
                type: RecordType(rawValue: message.bigEndianUInt16(at: end)),
                recordClass: message.bigEndianUInt16(at: end + 2)
            )
        }
    }

    struct Response: Sendable {
        var header: Header
        var question: Question?
        var answer: Answer?
        var authority: StartOfAuthority?

        enum Answer: Equatable, Sendable {
            case address(IPAddress)
            case pointer(Name)
        }

        struct StartOfAuthority: Equatable, Sendable {
            var zone: Name
            var serial: UInt32
        }

        static let answerTTL: UInt32 = 5
        static let negativeTTL: UInt32 = 10

        func encoded(udpPayloadLimit limit: Int? = nil) -> [UInt8] {
            var questionSection: [UInt8] = []
            var answerSection: [UInt8] = []
            if let question {
                questionSection = question.name.wireFormat + question.type.rawValue.bigEndianBytes + question.recordClass.bigEndianBytes
                if let answer { answerSection = record(owner: question.name, answer) }
            }
            let authoritySection = authority.map(soaRecord) ?? []

            var bytes = header.id.bigEndianBytes + header.flags.rawValue.bigEndianBytes
            for section in [questionSection, answerSection, authoritySection] {
                bytes += UInt16(section.isEmpty ? 0 : 1).bigEndianBytes
            }
            bytes += UInt16(0).bigEndianBytes + questionSection + answerSection + authoritySection
            if let limit, bytes.count > limit { bytes[2] |= UInt8(Header.Flags.truncated.rawValue >> 8) }
            return bytes
        }

        private func record(owner: Name, _ answer: Answer) -> [UInt8] {
            switch answer {
            case .address(let address): record(owner: owner, type: address.isIPv4 ? .a : .aaaa, ttl: Self.answerTTL, data: address.bytes)
            case .pointer(let target): record(owner: owner, type: .ptr, ttl: Self.answerTTL, data: target.wireFormat)
            }
        }

        private func soaRecord(_ authority: StartOfAuthority) -> [UInt8] {
            let zone = authority.zone.wireFormat
            var data = zone + zone + authority.serial.bigEndianBytes
            for _ in 0..<4 { data += Self.negativeTTL.bigEndianBytes }
            return record(owner: authority.zone, type: .soa, ttl: Self.negativeTTL, data: data)
        }

        private func record(owner: Name, type: RecordType, ttl: UInt32, data: [UInt8]) -> [UInt8] {
            owner.wireFormat + type.rawValue.bigEndianBytes + DNSMessage.internetClass.bigEndianBytes
                + ttl.bigEndianBytes + UInt16(data.count).bigEndianBytes + data
        }
    }
}
