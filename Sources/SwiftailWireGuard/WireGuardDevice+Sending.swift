extension WireGuardDevice {
    public mutating func send(_ ipPacket: [UInt8], to peer: PublicKey, at now: ContinuousClock.Instant) throws(WireGuardError) -> [Output] {
        guard let outputs = try edit(peer, { device, state throws(WireGuardError) in
            guard !ipPacket.isEmpty else { throw .malformed }
            guard ipPacket.count <= Constants.maxContentSize else { throw .packetTooLarge }
            state.stage(ipPacket)
            return device.sendStagedPackets(&state, at: now)
        }) else { throw .unknownPeer }
        return outputs
    }

    func sendStagedPackets(_ peer: inout Peer, at now: ContinuousClock.Instant) -> [Output] {
        guard !peer.staged.isEmpty else { return [] }
        guard var keypair = peer.keypairs.current, keypair.canSend(at: now) else {
            return sendHandshakeInitiation(&peer, isRetry: false, at: now)
        }

        var outputs: [Output] = []
        var sentData = false
        while !peer.staged.isEmpty, keypair.sendNonce < Constants.rejectAfterMessages {
            let packet = peer.staged.removeFirst()
            outputs.append(.datagram(keypair.seal(packet), to: peer.publicKey))
            sentData = sentData || !packet.isEmpty
        }
        peer.keypairs.current = keypair

        peer.timers.anyAuthenticatedPacketSent()
        if sentData {
            peer.timers.dataSent(at: now)
        }
        if !peer.staged.isEmpty {
            outputs += sendHandshakeInitiation(&peer, isRetry: false, at: now)
        }
        outputs += keepKeyFreshSending(&peer, at: now)
        return outputs
    }

    func sendPriorityMessage(_ peer: inout Peer, at now: ContinuousClock.Instant) -> [Output] {
        guard let message = peer.priorityMessage, var keypair = peer.keypairs.current, keypair.canSend(at: now) else {
            return []
        }
        let datagram = keypair.seal(message)
        peer.keypairs.current = keypair
        peer.timers.anyAuthenticatedPacketSent()
        peer.timers.dataSent(at: now)
        return [.datagram(datagram, to: peer.publicKey)]
    }

    func sendKeepalive(_ peer: inout Peer, at now: ContinuousClock.Instant) -> [Output] {
        if peer.staged.isEmpty {
            peer.stage([])
        }
        return sendStagedPackets(&peer, at: now)
    }

    func sendHandshakeInitiation(_ peer: inout Peer, isRetry: Bool, at now: ContinuousClock.Instant) -> [Output] {
        if !isRetry {
            peer.timers.handshakeAttempts = 0
        }
        if let lastSent = peer.lastSentHandshake, now - lastSent < Constants.rekeyTimeout {
            return []
        }
        peer.lastSentHandshake = now

        guard let staticStaticSecret = peer.staticStaticSecret,
              case let (message, pending)? = Handshake.makeInitiation(
                  localStatic: staticKey,
                  remoteStatic: peer.publicKey,
                  staticStaticSecret: staticStaticSecret,
                  timestamp: timestamp(at: now),
                  localIndex: freshIndex(avoiding: peer),
                  ephemeral: .init()
              )
        else { return [] }
        peer.pendingHandshake = pending
        let datagram = peer.cookieGenerator.sign(message.bytesBeforeMACs, at: now)

        peer.timers.anyAuthenticatedPacketSent()
        peer.timers.handshakeInitiated(at: now)
        return [.datagram(datagram, to: peer.publicKey)]
    }

    func keepKeyFreshSending(_ peer: inout Peer, at now: ContinuousClock.Instant) -> [Output] {
        guard let current = peer.keypairs.current,
              current.sendNonce > Constants.rekeyAfterMessages
                || (current.isInitiator && now - current.created > Constants.rekeyAfterTime)
        else { return [] }
        return sendHandshakeInitiation(&peer, isRetry: false, at: now)
    }
}
