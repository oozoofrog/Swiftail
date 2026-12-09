import SwiftailBase

enum Message {
    case initiation(Initiation, MessageMACs)
    case response(Response, MessageMACs)
    case cookieReply(CookieReply)
    case transportData(TransportData)

    init(parsing datagram: [UInt8]) throws(WireGuardError) {
        guard datagram.count >= TransportData.minimumSize else { throw .malformed }
        var reader = ByteReader(datagram)
        guard let messageType = reader.littleEndian(UInt32.self) else { throw .malformed }
        switch messageType {
        case Initiation.type:
            guard datagram.count == Initiation.size,
                  let sender = reader.littleEndian(UInt32.self),
                  let ephemeral = reader.takeBytes(32),
                  let encryptedStatic = reader.takeBytes(32 + 16),
                  let encryptedTimestamp = reader.takeBytes(TAI64N.size + 16),
                  let mac1 = reader.takeBytes(16),
                  let mac2 = reader.takeBytes(16)
            else { throw .malformed }
            let message = Initiation(sender: sender, ephemeral: ephemeral, encryptedStatic: encryptedStatic, encryptedTimestamp: encryptedTimestamp)
            self = .initiation(message, MessageMACs(mac1: mac1, mac2: mac2))
        case Response.type:
            guard datagram.count == Response.size,
                  let sender = reader.littleEndian(UInt32.self),
                  let receiver = reader.littleEndian(UInt32.self),
                  let ephemeral = reader.takeBytes(32),
                  let encryptedNothing = reader.takeBytes(16),
                  let mac1 = reader.takeBytes(16),
                  let mac2 = reader.takeBytes(16)
            else { throw .malformed }
            let message = Response(sender: sender, receiver: receiver, ephemeral: ephemeral, encryptedNothing: encryptedNothing)
            self = .response(message, MessageMACs(mac1: mac1, mac2: mac2))
        case CookieReply.type:
            guard datagram.count == CookieReply.size,
                  let receiver = reader.littleEndian(UInt32.self),
                  let nonce = reader.takeBytes(24),
                  let encryptedCookie = reader.takeBytes(16 + 16)
            else { throw .malformed }
            self = .cookieReply(CookieReply(receiver: receiver, nonce: nonce, encryptedCookie: encryptedCookie))
        case TransportData.type:
            guard let receiver = reader.littleEndian(UInt32.self),
                  let counter = reader.littleEndian(UInt64.self)
            else { throw .malformed }
            self = .transportData(TransportData(receiver: receiver, counter: counter, encryptedPacket: reader.rest()))
        default:
            throw .malformed
        }
    }
}

struct MessageMACs: Equatable {
    var mac1: [UInt8]
    var mac2: [UInt8]

    var bytes: [UInt8] { mac1 + mac2 }
}

struct Initiation: Equatable {
    static let type: UInt32 = 1
    static let size = 148

    var sender: UInt32
    var ephemeral: [UInt8]
    var encryptedStatic: [UInt8]
    var encryptedTimestamp: [UInt8]

    var bytesBeforeMACs: [UInt8] {
        Self.type.littleEndianBytes + sender.littleEndianBytes + ephemeral + encryptedStatic + encryptedTimestamp
    }
}

struct Response: Equatable {
    static let type: UInt32 = 2
    static let size = 92

    var sender: UInt32
    var receiver: UInt32
    var ephemeral: [UInt8]
    var encryptedNothing: [UInt8]

    var bytesBeforeMACs: [UInt8] {
        Self.type.littleEndianBytes + sender.littleEndianBytes + receiver.littleEndianBytes + ephemeral + encryptedNothing
    }
}

struct CookieReply: Equatable {
    static let type: UInt32 = 3
    static let size = 64

    var receiver: UInt32
    var nonce: [UInt8]
    var encryptedCookie: [UInt8]

    var bytes: [UInt8] {
        Self.type.littleEndianBytes + receiver.littleEndianBytes + nonce + encryptedCookie
    }
}

struct TransportData: Equatable {
    static let type: UInt32 = 4
    static let headerSize = 16
    static let minimumSize = headerSize + 16

    var receiver: UInt32
    var counter: UInt64
    var encryptedPacket: ArraySlice<UInt8>

    static func header(receiver: UInt32, counter: UInt64, capacity: Int) -> [UInt8] {
        var header: [UInt8] = []
        header.reserveCapacity(capacity)
        header.appendLittleEndian(type)
        header.appendLittleEndian(receiver)
        header.appendLittleEndian(counter)
        return header
    }
}
