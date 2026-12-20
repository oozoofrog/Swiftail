import CryptoKit
import SwiftailBase
import SwiftailIO

public enum DERPError: Error, Sendable, Equatable {
    case malformed
    case upgradeRejected(status: Int)
    case handshakeFailed
    case frameTooLarge
    case tooManyPendingReplies
    case packetTooLarge
    case notReady
    case closed
}

public struct DERPConnection: Sendable {
    public enum Event: Sendable, Equatable {
        case ready
        case packet([UInt8], from: NodePublicKey)
        case peerGone(NodePublicKey, reason: PeerGoneReason)
    }

    public enum PeerGoneReason: Sendable, Equatable { case disconnected, notHere, unknown(UInt8) }

    static let maximumPacketSize = 65_536
    static let maximumPendingReplyBytes = 64 * 1024

    private enum Phase: Sendable {
        case awaitingHead
        case awaitingServerKey
        case ready
        case failed
    }

    private let privateKey: Curve25519.KeyAgreement.PrivateKey
    private let isPreferred: Bool
    private let clientInfoNonce: [UInt8]
    private var phase = Phase.awaitingHead
    private var head = HTTPResponseHead.Parser()
    private var frames = DERPFrameReader()
    private var outbound: [UInt8]
    private var pendingReplyBytes = 0
    private var sharedKey: [UInt8] = []
    private(set) var hasReceivedFrameAfterHandshake = false

    public init(
        privateKey: Curve25519.KeyAgreement.PrivateKey, host: String, isPreferred: Bool, clientInfoNonce: [UInt8]
    ) throws(DERPError) {
        guard clientInfoNonce.count == DERPHandshake.nonceSize else { throw .malformed }
        self.privateKey = privateKey
        self.isPreferred = isPreferred
        self.clientInfoNonce = clientInfoNonce
        outbound = try DERPHandshake.upgradeRequest(host: host)
    }

    public mutating func receive(_ bytes: [UInt8]) throws(DERPError) -> [Event] {
        guard phase != .failed else { throw .closed }
        do throws(DERPError) {
            var events: [Event] = []
            if phase == .awaitingHead {
                guard let response = try readHead(bytes) else { return [] }
                guard response.status == 101 else { throw .upgradeRejected(status: response.status) }
                phase = .awaitingServerKey
                frames.append(response.remainder)
            } else {
                frames.append(bytes)
            }
            while let frame = try frames.nextFrame(maximumBody: phase == .awaitingServerKey ? DERPHandshake.maximumServerKeyBody : DERPFrame.maximumBody) {
                try handle(frame, into: &events)
            }
            frames.compact()
            return events
        } catch {
            let failure = error == .frameTooLarge && phase == .awaitingServerKey ? DERPError.handshakeFailed : error
            fail()
            throw failure
        }
    }

    public mutating func send(_ packet: [UInt8], to peer: NodePublicKey) throws(DERPError) {
        switch phase {
        case .failed: throw .closed
        case .awaitingHead, .awaitingServerKey: throw .notReady
        case .ready: break
        }
        guard packet.count <= Self.maximumPacketSize else { throw .packetTooLarge }
        let length = UInt32(DERPFrame.keySize + packet.count)
        outbound.append(DERPFrame.Kind.sendPacket.rawValue)
        for shift in stride(from: 24, through: 0, by: -8) { outbound.append(UInt8(truncatingIfNeeded: length >> shift)) }
        outbound.append(contentsOf: peer.rawValue)
        outbound.append(contentsOf: packet)
    }

    package mutating func reserveOutboundCapacity(_ minimumCapacity: Int) {
        outbound.reserveCapacity(outbound.count + minimumCapacity)
    }

    public mutating func takeOutboundBytes() -> [UInt8] {
        pendingReplyBytes = 0
        defer { outbound = [] }
        return outbound
    }

    private mutating func readHead(_ bytes: [UInt8]) throws(DERPError) -> HTTPResponseHead? {
        do {
            return try head.receive(bytes)
        } catch .malformedHeader(let status) where status != 101 {
            throw .upgradeRejected(status: status)
        } catch {
            throw .malformed
        }
    }

    private mutating func handle(_ frame: DERPFrame, into events: inout [Event]) throws(DERPError) {
        if phase == .awaitingServerKey {
            try acceptServerKey(frame, into: &events)
            return
        }
        switch frame.kind {
        case .recvPacket:
            guard let sender = NodePublicKey(rawValue: frame.body.prefix(DERPFrame.keySize)) else { break }
            events.append(.packet(Array(frame.body.dropFirst(DERPFrame.keySize)), from: sender))
        case .peerGone:
            guard let peer = NodePublicKey(rawValue: frame.body.prefix(DERPFrame.keySize)) else { break }
            events.append(.peerGone(peer, reason: Self.reason(frame.body.dropFirst(DERPFrame.keySize).first)))
        case .ping:
            try reply(toPing: frame.body)
        case .serverInfo:
            try DERPHandshake.openServerInfo(frame.body, sharedKey: sharedKey)
        default:
            break
        }
        hasReceivedFrameAfterHandshake = true
    }

    private mutating func acceptServerKey(_ frame: DERPFrame, into events: inout [Event]) throws(DERPError) {
        let serverKey = try DERPHandshake.serverPublicKey(from: frame)
        let clientInfo = try DERPHandshake.clientInfo(privateKey: privateKey, serverKey: serverKey, nonce: clientInfoNonce)
        sharedKey = clientInfo.sharedKey
        outbound += DERPFrame.encoded(.clientInfo, body: clientInfo.body)
        if isPreferred { outbound += DERPFrame.encoded(.notePreferred, body: [0x01]) }
        phase = .ready
        events.append(.ready)
    }

    private mutating func reply(toPing body: [UInt8]) throws(DERPError) {
        guard body.count >= 8 else { return }
        let pong = DERPFrame.encoded(.pong, body: Array(body.prefix(8)))
        pendingReplyBytes += pong.count
        guard pendingReplyBytes <= Self.maximumPendingReplyBytes else { throw .tooManyPendingReplies }
        outbound += pong
    }

    private static func reason(_ byte: UInt8?) -> PeerGoneReason {
        switch byte {
        case nil, 0x00: .disconnected
        case 0x01: .notHere
        case let other?: .unknown(other)
        }
    }

    private mutating func fail() {
        phase = .failed
        head = HTTPResponseHead.Parser()
        frames.discard()
        outbound = []
        pendingReplyBytes = 0
        sharedKey = []
    }
}

extension DERPConnection: CustomReflectable {
    public var customMirror: Mirror {
        Mirror(self, children: [:])
    }
}
