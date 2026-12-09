import SwiftailBase

extension Magicsock {
    public enum Source: Sendable, Hashable {
        case udp(IPEndpoint)
        case derp(NodePublicKey, region: Int64)
    }

    static let maxDiscoPacketLength = 9000 - 28

    private static let geneveHeaderLength = 8
    private static let geneveProtocolDisco: UInt16 = 0x7A11
    private static let geneveProtocolWireGuard: UInt16 = 0x7A12
    private static let derpMagicAddress: [UInt8] = [127, 3, 3, 40]

    public mutating func receiveUDP(_ datagram: [UInt8], from source: IPEndpoint, at now: ContinuousClock.Instant) -> [Output] {
        var random = SystemRandomNumberGenerator()
        return receiveUDP(datagram, from: source, at: now, using: &random)
    }

    public mutating func receiveDERP(
        _ packet: [UInt8],
        from peer: NodePublicKey,
        region: Int64,
        at now: ContinuousClock.Instant
    ) -> [Output] {
        var random = SystemRandomNumberGenerator()
        return receiveDERP(packet, from: peer, region: region, at: now, using: &random)
    }

    mutating func receiveUDP(
        _ datagram: [UInt8],
        from source: IPEndpoint,
        at now: ContinuousClock.Instant,
        using generator: inout some RandomNumberGenerator
    ) -> [Output] {
        guard source.address.isIPv4, source.port != 0 else { return [.dropped(.unsupportedSource)] }
        if STUNMessage.looksLikeSTUN(datagram) {
            return receiveSTUN(datagram, at: now, using: &generator)
        }
        if Self.isGeneveEncapsulated(datagram) {
            return [.dropped(.unsupportedDisco)]
        }
        if DiscoPacket.isDisco(datagram) {
            return receiveDisco(datagram, via: .udp(source), at: now, using: &generator)
        }
        return [.wireGuard(datagram, from: .udp(source))]
    }

    mutating func receiveDERP(
        _ packet: [UInt8],
        from peer: NodePublicKey,
        region: Int64,
        at now: ContinuousClock.Instant,
        using generator: inout some RandomNumberGenerator
    ) -> [Output] {
        netcheck.noteDERPActivity(region: region, at: now)
        if DiscoPacket.isDisco(packet) {
            return receiveDisco(packet, via: .derp(peer, region: region), at: now, using: &generator)
        }
        guard peers[peer] != nil else { return [.dropped(.unknownDERPSender)] }
        return [.wireGuard(packet, from: .derp(peer, region: region))]
    }

    static func isGeneveEncapsulated(_ datagram: [UInt8]) -> Bool {
        guard datagram.count >= geneveHeaderLength,
              datagram[0] & 0xC0 == 0, datagram[1] & 0x3F == 0, datagram[7] == 0
        else { return false }
        switch datagram.bigEndianUInt16(at: 2) {
        case geneveProtocolWireGuard:
            return true
        case geneveProtocolDisco:
            return datagram.count >= geneveHeaderLength + DiscoPacket.classificationLength
                && datagram[geneveHeaderLength...].starts(with: DiscoPacket.magic)
        default:
            return false
        }
    }

    private mutating func receiveSTUN(
        _ datagram: [UInt8],
        at now: ContinuousClock.Instant,
        using generator: inout some RandomNumberGenerator
    ) -> [Output] {
        guard let (txID, mapped) = STUNMessage.parseBindingResponse(datagram),
              let actions = netcheck.receive(txID, mapped: mapped, at: now)
        else { return [.dropped(.unexpectedSTUN)] }
        return handle(actions, at: now, using: &generator)
    }

    private mutating func receiveDisco(
        _ packet: [UInt8],
        via path: Source,
        at now: ContinuousClock.Instant,
        using generator: inout some RandomNumberGenerator
    ) -> [Output] {
        guard packet.count <= Self.maxDiscoPacketLength else { return [.dropped(.malformedDisco)] }
        guard let sender = DiscoPacket.senderKey(of: packet), let holders = discoPeers[sender] else {
            return [.dropped(.unknownDiscoKey)]
        }
        let message: DiscoMessage
        do {
            message = try DiscoPacket.open(packet, sharedKey: holders.sharedKey)
        } catch {
            if case .unknownType = error { return [.dropped(.unsupportedDisco)] }
            return [.dropped(.malformedDisco)]
        }

        var outputs: [Output]
        switch message {
        case .ping(let txID, let nodeKey):
            if case .udp = path, let nodeKey, holders.nodes.contains(nodeKey) {
                _ = noteDiscoKeySeen(sender, from: nodeKey)
            }
            outputs = receivePing(txID, from: sender, holders: holders.nodes, via: path, at: now, using: &generator)
        case .pong(let txID, _):
            for node in holders.nodes {
                if peers[node]?.path.receivePong(txID, from: path.udpSource, at: now) == true { break }
            }
            outputs = []
        case .callMeMaybe(let endpoints):
            outputs = receiveCallMeMaybe(endpoints, from: sender, via: path, at: now, using: &generator)
        }
        for node in holders.nodes {
            reportPathChange(of: node, at: now, into: &outputs)
        }
        return outputs
    }

    private mutating func receivePing(
        _ txID: TransactionID,
        from sender: DiscoPublicKey,
        holders: [NodePublicKey],
        via path: Source,
        at now: ContinuousClock.Instant,
        using generator: inout some RandomNumberGenerator
    ) -> [Output] {
        switch path {
        case .udp(let source):
            var answer = true
            for node in holders {
                let isNew = peers[node]?.path.receivePing(txID, from: source, at: now) == true
                answer = answer && isNew
            }
            guard answer, let pong = seal(.pong(txID, source: source), to: sender, using: &generator) else { return [] }
            return [.udp(pong, to: source)]
        case .derp(let derpSender, let region):
            guard peers[derpSender] != nil else { return [.dropped(.misroutedDisco)] }
            guard let address = IPAddress(bytes: Self.derpMagicAddress) else { return [] }
            let source = IPEndpoint(address: address, port: UInt16(truncatingIfNeeded: region))
            guard let pong = seal(.pong(txID, source: source), to: sender, using: &generator) else { return [] }
            return [.derp(pong, to: derpSender, region: region)]
        }
    }

    private mutating func receiveCallMeMaybe(
        _ endpoints: [IPEndpoint],
        from sender: DiscoPublicKey,
        via path: Source,
        at now: ContinuousClock.Instant,
        using generator: inout some RandomNumberGenerator
    ) -> [Output] {
        guard case .derp(let derpSender, _) = path, noteDiscoKeySeen(sender, from: derpSender),
              let actions = peers[derpSender]?.path.receiveCallMeMaybe(endpoints, at: now, using: &generator)
        else { return [.dropped(.misroutedDisco)] }
        return handle(actions, for: derpSender, at: now, using: &generator)
    }
}

extension Magicsock.Source {
    var udpSource: IPEndpoint? {
        if case .udp(let source) = self { source } else { nil }
    }
}
