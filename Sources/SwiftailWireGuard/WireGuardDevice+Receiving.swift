import SwiftailBase

struct InboundIPPacket {
    let bytes: [UInt8]
    let source: IPAddress

    init?(plaintext: [UInt8]) {
        guard let first = plaintext.first else { return nil }
        let length: Int
        let sourceRange: Range<Int>
        switch first >> 4 {
        case 4:
            let headerLength = 20
            guard plaintext.count >= headerLength else { return nil }
            length = Int(plaintext.bigEndianUInt16(at: 2))
            guard (headerLength...plaintext.count).contains(length) else { return nil }
            sourceRange = 12..<16
        case 6:
            let headerLength = 40
            guard plaintext.count >= headerLength else { return nil }
            length = Int(plaintext.bigEndianUInt16(at: 4)) + headerLength
            guard length <= plaintext.count else { return nil }
            sourceRange = 8..<24
        default:
            return nil
        }
        guard let source = IPAddress(bytes: plaintext[sourceRange]) else { return nil }
        self.bytes = length == plaintext.count ? plaintext : Array(plaintext[..<length])
        self.source = source
    }
}

extension WireGuardDevice {
    public mutating func receive(_ datagram: [UInt8], from source: Source, at now: ContinuousClock.Instant) throws(WireGuardError) -> [Output] {
        switch try Message(parsing: datagram) {
        case let .initiation(message, macs):
            if let reply = try admitHandshake(message.bytesBeforeMACs, sender: message.sender, macs: macs, source: source, at: now) {
                return [.cookieReply(reply)]
            }
            return try receiveInitiation(message, at: now)
        case let .response(message, macs):
            if let reply = try admitHandshake(message.bytesBeforeMACs, sender: message.sender, macs: macs, source: source, at: now) {
                return [.cookieReply(reply)]
            }
            return try editPeer(forIndex: message.receiver) { device, peer throws(WireGuardError) in
                try device.acceptResponse(message, for: &peer, at: now)
            }
        case let .cookieReply(reply):
            _ = try editPeer(forIndex: reply.receiver) { _, peer throws(WireGuardError) in
                guard peer.cookieGenerator.consume(reply, at: now) else { throw .authenticationFailed }
                return []
            }
            return []
        case let .transportData(message):
            return try editPeer(forIndex: message.receiver) { device, peer throws(WireGuardError) in
                try device.receiveTransportData(message, for: &peer, at: now)
            }
        }
    }

    private mutating func editPeer(
        forIndex index: UInt32,
        _ body: (inout WireGuardDevice, inout Peer) throws(WireGuardError) -> [Output]
    ) throws(WireGuardError) -> [Output] {
        guard let owner = indexTable[index], let outputs = try edit(owner, body) else { throw .unknownPeer }
        return outputs
    }

    private mutating func admitHandshake(
        _ bytesBeforeMACs: [UInt8],
        sender: UInt32,
        macs: MessageMACs,
        source: Source,
        at now: ContinuousClock.Instant
    ) throws(WireGuardError) -> [UInt8]? {
        guard MAC.isValidMAC1(macs, over: bytesBeforeMACs, key: mac1Key) else { throw .authenticationFailed }
        guard handshakeLoad.record(at: now) else { return nil }
        guard cookieChecker.isValidMAC2(macs, over: bytesBeforeMACs, from: source, at: now) else {
            var random = SystemRandomNumberGenerator()
            guard let reply = cookieChecker.makeReply(to: sender, mac1: macs.mac1, from: source, at: now, using: &random) else {
                throw .authenticationFailed
            }
            return reply.bytes
        }
        guard rateLimiter.allow(source.host, at: now) else { throw .rateLimited }
        return nil
    }

    private mutating func receiveInitiation(_ message: Initiation, at now: ContinuousClock.Instant) throws(WireGuardError) -> [Output] {
        guard let opened = Handshake.openInitiation(message, localStatic: staticKey) else { throw .authenticationFailed }
        guard let outputs = try edit(opened.initiator, { device, peer throws(WireGuardError) in
            try device.acceptInitiation(opened, for: &peer, at: now)
        }) else { throw .unknownPeer }
        return outputs
    }

    private func acceptInitiation(_ opened: OpenedInitiation, for peer: inout Peer, at now: ContinuousClock.Instant) throws(WireGuardError) -> [Output] {
        guard let staticStaticSecret = peer.staticStaticSecret,
              let initiation = Handshake.authenticate(opened, staticStaticSecret: staticStaticSecret)
        else { throw .authenticationFailed }

        if let last = peer.lastAcceptedTimestamp, initiation.timestamp <= last { throw .replayed }
        if let last = peer.lastInitiationConsumed, now - last <= Constants.handshakeInitiationRate { throw .replayed }

        let localIndex = freshIndex(avoiding: peer)
        guard case let (response, keys)? = Handshake.makeResponse(to: initiation, localIndex: localIndex, ephemeral: .init()) else {
            throw .authenticationFailed
        }
        peer.lastAcceptedTimestamp = initiation.timestamp
        peer.lastInitiationConsumed = now
        peer.timers.anyAuthenticatedPacketReceived()

        peer.pendingHandshake = nil
        peer.lastSentHandshake = now
        let datagram = peer.cookieGenerator.sign(response.bytesBeforeMACs, at: now)
        peer.keypairs.install(Keypair(keys: keys, localIndex: localIndex, remoteIndex: initiation.sender, isInitiator: false, created: now))
        peer.timers.sessionDerived(at: now)
        peer.timers.anyAuthenticatedPacketSent()
        return [.datagram(datagram, to: peer.publicKey)]
    }

    private func acceptResponse(_ message: Response, for peer: inout Peer, at now: ContinuousClock.Instant) throws(WireGuardError) -> [Output] {
        guard let pending = peer.pendingHandshake, pending.localIndex == message.receiver else { throw .replayed }
        guard let keys = Handshake.consumeResponse(message, pending: pending, localStatic: staticKey) else {
            throw .authenticationFailed
        }

        peer.timers.anyAuthenticatedPacketReceived()
        peer.pendingHandshake = nil
        peer.keypairs.install(Keypair(keys: keys, localIndex: pending.localIndex, remoteIndex: message.sender, isInitiator: true, created: now))
        peer.timers.sessionDerived(at: now)
        peer.timers.handshakeComplete()
        return sendPriorityMessage(&peer, at: now) + sendKeepalive(&peer, at: now)
    }

    private func receiveTransportData(_ message: TransportData, for peer: inout Peer, at now: ContinuousClock.Instant) throws(WireGuardError) -> [Output] {
        guard let slot = peer.keypairs.slot(forLocalIndex: message.receiver) else { throw .unknownPeer }
        let plaintext = try peer.keypairs.open(message, in: slot, at: now)

        var outputs: [Output] = []
        if peer.keypairs.confirm(slot) {
            peer.timers.handshakeComplete()
            outputs += sendPriorityMessage(&peer, at: now)
            outputs += sendStagedPackets(&peer, at: now)
        }
        outputs += keepKeyFreshReceiving(&peer, at: now)
        peer.timers.anyAuthenticatedPacketReceived()
        if !plaintext.isEmpty {
            peer.timers.dataReceived(at: now)
            outputs.append(delivery(of: plaintext, from: peer))
        }
        return outputs
    }

    private func delivery(of plaintext: [UInt8], from peer: Peer) -> Output {
        guard let packet = InboundIPPacket(plaintext: plaintext) else {
            return .rejectedIPPacket(.malformed, from: peer.publicKey)
        }
        guard peer.allows(source: packet.source) else {
            return .rejectedIPPacket(.disallowedSource, from: peer.publicKey)
        }
        return .ipPacket(packet.bytes, from: peer.publicKey)
    }

    private func keepKeyFreshReceiving(_ peer: inout Peer, at now: ContinuousClock.Instant) -> [Output] {
        guard !peer.timers.sentLastMinuteHandshake,
              let current = peer.keypairs.current,
              current.isInitiator,
              now - current.created > Constants.rejectAfterTime - Constants.keepaliveTimeout - Constants.rekeyTimeout
        else { return [] }
        peer.timers.sentLastMinuteHandshake = true
        return sendHandshakeInitiation(&peer, isRetry: false, at: now)
    }
}
