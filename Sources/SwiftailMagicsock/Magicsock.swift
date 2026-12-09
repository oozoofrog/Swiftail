import CryptoKit
import SwiftailBase
import SwiftailCrypto

struct PeerDiscoKeys: Sendable, Equatable {
    private(set) var netmap: DiscoPublicKey?
    private(set) var tsmp: DiscoPublicKey?
    private(set) var tsmpActive = false

    var active: DiscoPublicKey? { tsmpActive ? tsmp : netmap }

    mutating func updateNetmap(_ key: DiscoPublicKey?) -> Bool {
        guard key != netmap else { return false }
        tsmpActive = tsmpActive || key == nil
        netmap = key
        if netmap == nil, tsmp == nil { tsmpActive = false }
        return true
    }

    mutating func updateTSMP(_ key: DiscoPublicKey) -> Bool {
        guard key != tsmp else { return false }
        tsmp = key
        tsmpActive = true
        return true
    }

    mutating func noteSeen(_ key: DiscoPublicKey) -> (known: Bool, changed: Bool) {
        if active == key { return (true, false) }
        guard (tsmpActive ? netmap : tsmp) == key else { return (false, false) }
        tsmpActive.toggle()
        return (true, true)
    }
}

public struct Magicsock: Sendable {
    public struct Peer: Sendable, Equatable {
        public var key: NodePublicKey
        public var discoKey: DiscoPublicKey
        public var homeDERP: Int64
        public var endpoints: [IPEndpoint]

        public init(key: NodePublicKey, discoKey: DiscoPublicKey, homeDERP: Int64, endpoints: [IPEndpoint]) {
            self.key = key
            self.discoKey = discoKey
            self.homeDERP = homeDERP
            self.endpoints = endpoints
        }
    }

    public struct Region: Sendable, Equatable {
        public var id: Int64
        public var stunServers: [IPEndpoint]
        public var score: Double

        public init(id: Int64, stunServers: [IPEndpoint], score: Double = 0) {
            self.id = id
            self.stunServers = stunServers
            self.score = score
        }
    }

    public struct Endpoint: Sendable, Equatable {
        public enum Source: Sendable, Equatable {
            case local
            case stun
        }

        public var address: IPEndpoint
        public var source: Source

        public init(address: IPEndpoint, source: Source) {
            self.address = address
            self.source = source
        }
    }

    public enum Output: Sendable, Equatable {
        case udp([UInt8], to: IPEndpoint)
        case derp([UInt8], to: NodePublicKey, region: Int64)
        case wireGuard([UInt8], from: Source)
        case endpointsChanged([Endpoint])
        case homeRegionChanged(Int64)
        case pathChanged(NodePublicKey, PeerPath?)
        case dropped(Drop)
    }

    public enum Drop: Sendable, Equatable {
        case unknownDiscoKey
        case malformedDisco
        case unsupportedDisco
        case misroutedDisco
        case unexpectedSTUN
        case unknownDERPSender
        case noRouteToPeer
        case unsupportedSource
    }

    struct PeerEntry: Sendable {
        var discoKeys = PeerDiscoKeys()
        var path: PeerPathState
        var reportedPath: PeerPath?
        var reportedDowngrade: PathDowngrade?

        var discoKey: DiscoPublicKey? { discoKeys.active }
    }

    struct DiscoKeyHolders: Sendable {
        let sharedKey: DiscoSharedKey
        var nodes: [NodePublicKey]
    }

    public let discoPublicKey: DiscoPublicKey
    let discoPrivateKey: Curve25519.KeyAgreement.PrivateKey
    let nodeKey: NodePublicKey

    var peers: [NodePublicKey: PeerEntry] = [:]
    var peerOrder: [NodePublicKey] = []
    var discoPeers: [DiscoPublicKey: DiscoKeyHolders] = [:]
    var netcheck: Netcheck
    var pendingCallMeMaybe: [NodePublicKey] = []

    public init(
        discoKey: Curve25519.KeyAgreement.PrivateKey,
        nodeKey: NodePublicKey,
        localPort: UInt16,
        localAddresses: [IPAddress],
        loopbackAddresses: [IPAddress],
        now: ContinuousClock.Instant
    ) {
        discoPrivateKey = discoKey
        discoPublicKey = DiscoPublicKey(discoKey.publicKey)
        self.nodeKey = nodeKey
        netcheck = Netcheck(localPort: localPort, localAddresses: localAddresses, loopbackAddresses: loopbackAddresses)
    }

    public mutating func rebind(
        localPort: UInt16,
        localAddresses: [IPAddress],
        loopbackAddresses: [IPAddress],
        at now: ContinuousClock.Instant
    ) -> [Output] {
        var random = SystemRandomNumberGenerator()
        return rebind(
            localPort: localPort, localAddresses: localAddresses, loopbackAddresses: loopbackAddresses,
            at: now, using: &random
        )
    }

    public mutating func restartSTUN(at now: ContinuousClock.Instant) -> [Output] {
        var random = SystemRandomNumberGenerator()
        return restartSTUN(at: now, using: &random)
    }

    mutating func rebind(
        localPort: UInt16,
        localAddresses: [IPAddress],
        loopbackAddresses: [IPAddress],
        at now: ContinuousClock.Instant,
        using generator: inout some RandomNumberGenerator
    ) -> [Output] {
        var outputs: [Output] = []
        for key in peerOrder {
            peers[key]?.path.noteConnectivityChange()
            reportPathChange(of: key, at: now, into: &outputs)
        }
        let actions = netcheck.rebind(
            localPort: localPort, localAddresses: localAddresses, loopbackAddresses: loopbackAddresses,
            at: now, using: &generator
        )
        return outputs + handle(actions, at: now, using: &generator)
    }

    mutating func restartSTUN(at now: ContinuousClock.Instant, using generator: inout some RandomNumberGenerator) -> [Output] {
        handle(netcheck.reSTUN(at: now, using: &generator), at: now, using: &generator)
    }

    public func path(to peer: NodePublicKey, at now: ContinuousClock.Instant) -> PeerPath? {
        peers[peer].flatMap { Self.path(of: $0, at: now) }
    }

    static func path(of entry: PeerEntry, at now: ContinuousClock.Instant) -> PeerPath? {
        guard let lastSend = entry.path.lastSend, now - lastSend <= PeerPathState.sessionActiveTimeout else { return nil }
        return entry.path.path(at: now)
    }

    static func idleDeadline(of entry: PeerEntry) -> ContinuousClock.Instant? {
        guard entry.reportedPath != nil, let lastSend = entry.path.lastSend else { return nil }
        return lastSend + PeerPathState.sessionActiveTimeout + .nanoseconds(1)
    }

    mutating func reportPathChange(of key: NodePublicKey, at now: ContinuousClock.Instant, into outputs: inout [Output]) {
        guard let entry = peers[key] else { return }
        let current = Self.path(of: entry, at: now)
        guard entry.reportedPath != current else { return }
        peers[key]?.reportedPath = current
        peers[key]?.reportedDowngrade = Self.downgrade(of: entry, from: entry.reportedPath, to: current)
        outputs.append(.pathChanged(key, current))
    }

    package func downgrade(of peer: NodePublicKey) -> PathDowngrade? {
        guard let entry = peers[peer] else { return .peerRemoved }
        return entry.reportedDowngrade
    }

    private static func downgrade(of entry: PeerEntry, from previous: PeerPath?, to current: PeerPath?) -> PathDowngrade? {
        switch (previous, current) {
        case (.some, nil):
            return entry.path.lastSend == nil ? .discoKeyChanged : .idle
        case (.direct, .relayed):
            guard entry.path.bestAddr == nil else { return .trustExpired }
            return entry.path.bestAddrLoss ?? .trustExpired
        default:
            return nil
        }
    }

    func seal(
        _ message: DiscoMessage,
        to discoKey: DiscoPublicKey,
        using generator: inout some RandomNumberGenerator
    ) -> [UInt8]? {
        guard let holders = discoPeers[discoKey] else { return nil }
        let nonce = [UInt8].random(count: NaClSecretBox.nonceByteCount, using: &generator)
        return DiscoPacket.seal(message, sender: discoPublicKey, sharedKey: holders.sharedKey, nonce: nonce)
    }
}

extension Magicsock: CustomReflectable {
    public var customMirror: Mirror {
        Mirror(
            self,
            children: ["discoPublicKey": discoPublicKey, "peerCount": peers.count, "homeRegion": netcheck.homeRegion],
            displayStyle: .struct
        )
    }
}
