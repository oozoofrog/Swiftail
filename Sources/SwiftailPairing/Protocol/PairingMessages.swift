enum PairingText {
    static func displayable(_ bytes: some Collection<UInt8>) -> String? {
        guard let text = String(validating: Array(bytes), as: UTF8.self),
              text.unicodeScalars.allSatisfy({ scalar in
                  switch scalar.properties.generalCategory {
                  case .control: false
                  case .format: scalar == "\u{200C}" || scalar == "\u{200D}"
                  default: true
                  }
              })
        else { return nil }
        return text
    }
}

struct DeviceName: Sendable, Equatable {
    static let maximumLength = 64

    let text: String

    var bytes: [UInt8] { Array(text.utf8) }

    init?(_ text: String) {
        self.init(bytes: Array(text.utf8))
    }

    init?(bytes: some Collection<UInt8>) {
        guard (1...Self.maximumLength).contains(bytes.count), let text = PairingText.displayable(bytes) else {
            return nil
        }
        self.text = text
    }
}

enum PairingMessage {
    static let nonceLength = 32
    static let codeLength = 32

    static let maximumJoinerLength = Hello.prefix.count + nonceLength + 1 + DeviceName.maximumLength + Proof.length

    typealias Proof = Opening
    typealias Accepted = Opening

    enum Parsed<Message> {
        case incomplete
        case invalid
        case complete(Message, length: Int)
    }

    struct Hello: Sendable, Equatable {
        static let prefix = Array("SWPR".utf8) + [0x03]

        var commitment: [UInt8]
        var deviceName: DeviceName

        var encoded: [UInt8] {
            Self.prefix + commitment + [UInt8(deviceName.bytes.count)] + deviceName.bytes
        }

        static func parse(_ buffer: [UInt8]) -> Parsed<Hello> {
            guard buffer.prefix(prefix.count).elementsEqual(prefix.prefix(buffer.count)) else { return .invalid }
            let nameStart = prefix.count + nonceLength + 1
            guard buffer.count >= nameStart else { return .incomplete }
            let nameLength = Int(buffer[nameStart - 1])
            guard (1...DeviceName.maximumLength).contains(nameLength) else { return .invalid }
            guard buffer.count >= nameStart + nameLength else { return .incomplete }
            guard let name = DeviceName(bytes: buffer[nameStart..<nameStart + nameLength]) else { return .invalid }
            let commitment = Array(buffer[prefix.count..<prefix.count + nonceLength])
            return .complete(Hello(commitment: commitment, deviceName: name), length: nameStart + nameLength)
        }
    }

    struct Opening: Sendable, Equatable {
        static let length = nonceLength + codeLength

        var nonce: [UInt8]
        var code: [UInt8]

        var encoded: [UInt8] { nonce + code }

        init?(_ buffer: [UInt8]) {
            guard buffer.count == Self.length else { return nil }
            nonce = Array(buffer[..<nonceLength])
            code = Array(buffer[nonceLength...])
        }

        init(nonce: [UInt8], code: [UInt8]) {
            self.nonce = nonce
            self.code = code
        }
    }

    struct Challenge: Sendable, Equatable {
        enum Status: UInt8 {
            case proceed = 0
            case noOffer = 1
        }

        static let length = 1 + nonceLength

        var status: Status
        var commitment: [UInt8]

        var encoded: [UInt8] { [status.rawValue] + commitment }

        static func parse(_ buffer: [UInt8]) -> Parsed<Challenge> {
            guard let first = buffer.first else { return .incomplete }
            guard let status = Status(rawValue: first) else { return .invalid }
            guard buffer.count >= length else { return .incomplete }
            return .complete(Challenge(status: status, commitment: Array(buffer[1..<length])), length: length)
        }
    }

    enum Decision: Sendable, Equatable {
        case approved(stableID: String, name: String)
        case denied
        case timedOut

        static let maximumNameLength = 64

        static func approval(stableID: String, name: String) -> Decision? {
            guard isValidStableID(stableID.utf8) else { return nil }
            var name = PairingText.displayable(name.utf8) ?? ""
            while name.utf8.count > maximumNameLength { name.removeLast() }
            return .approved(stableID: stableID, name: name)
        }

        var body: [UInt8] {
            switch self {
            case .approved(let stableID, let name):
                [1, UInt8(stableID.utf8.count)] + stableID.utf8 + [UInt8(name.utf8.count)] + name.utf8
            case .denied: [2]
            case .timedOut: [3]
            }
        }

        static func frame(_ buffer: [UInt8]) -> Parsed<(body: [UInt8], code: [UInt8])> {
            guard let status = buffer.first else { return .incomplete }
            var bodyLength = 1
            switch status {
            case 1:
                for _ in 0..<2 {
                    guard buffer.count > bodyLength else { return .incomplete }
                    bodyLength += 1 + Int(buffer[bodyLength])
                }
            case 2, 3:
                break
            default:
                return .invalid
            }
            let length = bodyLength + codeLength
            guard buffer.count >= length else { return .incomplete }
            return .complete((Array(buffer[..<bodyLength]), Array(buffer[bodyLength..<length])), length: length)
        }

        init?(body: [UInt8]) {
            switch body.first {
            case 2 where body.count == 1:
                self = .denied
            case 3 where body.count == 1:
                self = .timedOut
            case 1 where body.count >= 3:
                let stableID = body.dropFirst(2).prefix(Int(body[1]))
                let rest = body.dropFirst(2 + stableID.count)
                guard stableID.count == Int(body[1]), let nameLength = rest.first.map(Int.init),
                      rest.count == 1 + nameLength, nameLength <= Self.maximumNameLength,
                      Self.isValidStableID(stableID), let name = PairingText.displayable(rest.dropFirst())
                else { return nil }
                self = .approved(stableID: String(decoding: stableID, as: UTF8.self), name: name)
            default:
                return nil
            }
        }

        private static func isValidStableID(_ bytes: some Collection<UInt8>) -> Bool {
            (1...255).contains(bytes.count) && bytes.allSatisfy { (0x20...0x7E).contains($0) }
        }
    }
}
