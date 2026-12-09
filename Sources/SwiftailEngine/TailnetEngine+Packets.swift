import SwiftailBase
import SwiftailWireGuard

extension TailnetEngine {
    public mutating func send(_ ipPacket: [UInt8], at now: ContinuousClock.Instant) -> [Output] {
        let packet: IPPacket
        do {
            packet = try IPPacket(parsing: ipPacket)
        } catch {
            return [.dropped(Drop(error))]
        }
        if let local = deliverLocally(packet, at: now) { return [local] }
        guard let key = addressOwners[packet.destination]?.key else { return [.dropped(.noPeerForDestination)] }
        filter.recordOutbound(packet)
        do {
            return route(try device.send(packet.bytes, to: PublicKey(key), at: now))
        } catch {
            return [.dropped(.wireGuard(error))]
        }
    }

    public mutating func receive(_ datagram: [UInt8], from source: Source, at now: ContinuousClock.Instant) -> [Output] {
        do {
            return route(try device.receive(datagram, from: source, at: now))
        } catch {
            return [.dropped(.wireGuard(error))]
        }
    }

    mutating func route(_ outputs: [WireGuardDevice.Output]) -> [Output] {
        outputs.map { output in
            switch output {
            case let .datagram(bytes, to: wireGuardKey): .datagram(bytes, to: NodePublicKey(wireGuardKey))
            case let .ipPacket(bytes, from: wireGuardKey): deliverInbound(bytes, from: NodePublicKey(wireGuardKey))
            case let .rejectedIPPacket(error, from: _): .dropped(.wireGuard(error))
            case let .cookieReply(bytes): .cookieReply(bytes)
            }
        }
    }

    private mutating func deliverInbound(_ bytes: [UInt8], from peer: NodePublicKey) -> Output {
        let packet: IPPacket
        do {
            packet = try IPPacket(parsing: bytes)
        } catch {
            return .dropped(Drop(error))
        }
        if packet.transportProtocol == .tsmp {
            if let advertisement = TSMPDiscoKeyAdvertisement(parsing: packet), !advertisement.key.isZero {
                return .discoKeyAdvertised(advertisement.key, from: peer)
            }
            return .dropped(.consumedControlPacket)
        }
        switch filter.checkInbound(packet) {
        case .accept: return .ipPacket(packet.bytes)
        case let .drop(reason): return .dropped(.inbound(reason))
        }
    }

    func deliverLocally(_ packet: IPPacket, at now: ContinuousClock.Instant) -> Output? {
        if ServiceIP.contains(packet.destination) { return answerServiceIP(packet, at: now) }
        if packet.transportProtocol == .tsmp { return .dropped(.consumedControlPacket) }
        if localAddresses.contains(packet.destination) { return .ipPacket(packet.bytes) }
        return nil
    }

    private func answerServiceIP(_ packet: IPPacket, at now: ContinuousClock.Instant) -> Output {
        let reply: [UInt8]?
        switch packet.transportProtocol {
        case .udp where packet.destinationPort == 53:
            guard let query = udpPayload(of: packet) else { return .dropped(.serviceIPPacket) }
            reply = ServiceIPReply.udp(payload: resolver.response(to: query, at: wallClock(at: now)), inReplyTo: packet)
        case .icmpv4, .icmpv6:
            reply = ServiceIPReply.icmpEchoReply(inReplyTo: packet)
        case .tcp:
            reply = ServiceIPReply.tcpReset(inReplyTo: packet)
        default:
            reply = nil
        }
        return reply.map(Output.ipPacket) ?? .dropped(.serviceIPPacket)
    }

    private func udpPayload(of packet: IPPacket) -> [UInt8]? {
        let start = packet.transportOffset
        let length = Int(packet.bytes.bigEndianUInt16(at: start + 4))
        guard length >= 8, start + length <= packet.bytes.count else { return nil }
        return Array(packet.bytes[(start + 8)..<(start + length)])
    }
}

private extension TailnetEngine.Drop {
    init(_ error: IPPacket.ParseError) {
        switch error {
        case .malformed: self = .malformedPacket
        case .fragment, .extensionHeader: self = .unsupportedPacket
        }
    }
}
