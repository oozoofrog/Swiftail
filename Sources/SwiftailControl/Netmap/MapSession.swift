import Foundation

public struct MapSession: Sendable {
    public struct Update: Sendable {
        public var netmap: Netmap?
        public var pingRequest: PingRequest?
        package var serverLock = ServerLockState()
        package var isMapResponse = false
    }

    static let maximumPeerCount = 20_000
    static let maximumUserProfileCount = 2 * maximumPeerCount
    static let maximumPacketFilterNameCount = 256
    static let maximumPacketFilterRuleCount = 50_000

    private var failure: MapError?
    private var selfNode: Node?
    private var peers: [Int64: Node] = [:]
    private var userProfiles: [Int64: UserProfile] = [:]
    private var derpMap: DERPMap?
    private var dnsConfig: DNSConfig?
    private var namedPacketFilters: [String: [FilterRule]] = [:]
    private var domain = ""
    private var tkaInfo: TKAInfo?
    private var controlTime: Date?
    private(set) var netmap: Netmap?

    public init() {}

    public mutating func apply(_ response: MapResponse, receivedAt now: Date) throws(MapError) -> Update {
        if let failure { throw failure }
        if let time = response.controlTime {
            controlTime = time
        }
        guard !response.keepAlive else {
            return Update(netmap: nil, pingRequest: response.pingRequest, serverLock: serverLock)
        }
        if netmap != nil, !response.carriesState {
            netmap?.controlTime = controlTime
            return Update(netmap: nil, pingRequest: response.pingRequest, serverLock: serverLock)
        }
        let currentSelf: Node
        if var node = response.node {
            for capability in node.capabilities where node.capMap[capability] == nil {
                node.capMap[capability] = []
            }
            currentSelf = node
        } else if let selfNode {
            currentSelf = selfNode
        } else {
            throw .missingSelfNode
        }

        selfNode = currentSelf
        applyPeerChanges(response, receivedAt: now)
        for profile in response.userProfiles ?? [] {
            userProfiles[profile.id] = profile
        }
        if let newMap = response.derpMap {
            derpMap = merged(newMap, over: derpMap)
        }
        applyPacketFilters(response)
        if let config = response.dnsConfig {
            dnsConfig = config
        }
        if !response.domain.isEmpty {
            domain = response.domain
        }
        if let info = response.tkaInfo {
            tkaInfo = info
        }
        guard peers.count <= Self.maximumPeerCount,
              userProfiles.count <= Self.maximumUserProfileCount,
              namedPacketFilters.count <= Self.maximumPacketFilterNameCount,
              namedPacketFilters.values.reduce(0, { $0 + $1.count }) <= Self.maximumPacketFilterRuleCount
        else {
            self = MapSession()
            failure = .stateTooLarge
            throw .stateTooLarge
        }
        let previous = netmap
        let current = makeNetmap(selfNode: currentSelf)
        netmap = current
        let ignoringControlTime = { (map: Netmap?) in var copy = map; copy?.controlTime = nil; return copy }
        let changed = ignoringControlTime(current) != ignoringControlTime(previous)
        return Update(
            netmap: changed ? current : nil, pingRequest: response.pingRequest, serverLock: serverLock, isMapResponse: true)
    }

    private var serverLock: ServerLockState { ServerLockState(tkaInfo) }

    private mutating func applyPeerChanges(_ response: MapResponse, receivedAt now: Date) {
        if let fullList = response.peers, !fullList.isEmpty {
            peers = Dictionary(fullList.map { ($0.id, $0) }, uniquingKeysWith: { _, last in last })
            return
        }
        let before = peers
        var deferred: [(was: Node, new: Node)] = []
        for id in response.peersRemoved ?? [] {
            peers[id] = nil
        }
        for node in response.peersChanged ?? [] {
            if let was = before[node.id], was.withoutPatchableFields == node.withoutPatchableFields {
                deferred.append((was, node))
            } else {
                peers[node.id] = node
            }
        }
        for (id, seen) in response.peerSeenChange ?? [:] where peers[id] != nil {
            peers[id]?.lastSeen = seen ? now : nil
        }
        for (id, online) in response.onlineChange ?? [:] where peers[id] != nil {
            peers[id]?.online = online
        }
        for patch in response.peersChangedPatch ?? [] {
            guard var node = peers[patch.nodeID] else { continue }
            if patch.derpRegion != 0 { node.homeDERP = patch.derpRegion }
            if patch.cap != 0 { node.cap = patch.cap }
            if let endpoints = patch.endpoints { node.endpoints = endpoints }
            if let key = patch.key { node.key = key }
            if let discoKey = patch.discoKey { node.discoKey = discoKey }
            if let online = patch.online { node.online = online }
            if let lastSeen = patch.lastSeen { node.lastSeen = lastSeen }
            if let keyExpiry = patch.keyExpiry { node.keyExpiry = GoTime.nonZero(keyExpiry) }
            if let keySignature = patch.keySignature { node.keySignature = keySignature }
            if let capMap = patch.capMap { node.capMap = capMap }
            peers[patch.nodeID] = node
        }
        for (was, new) in deferred {
            peers[new.id]?.applyPatchableDifferences(from: was, to: new)
        }
    }

    private func merged(_ newMap: DERPMap, over oldMap: DERPMap?) -> DERPMap {
        guard let oldMap else { return newMap }
        var result = newMap
        if result.regions == nil {
            result.regions = oldMap.regions
            result.omitDefaultRegions = oldMap.omitDefaultRegions
        }
        if result.homeParams == nil {
            result.homeParams = oldMap.homeParams
        } else if result.homeParams?.regionScore == nil {
            result.homeParams?.regionScore = oldMap.homeParams?.regionScore
        }
        return result
    }

    private mutating func applyPacketFilters(_ response: MapResponse) {
        if let base = response.packetFilter {
            namedPacketFilters["base"] = base
        }
        guard let changes = response.packetFilters else { return }
        if changes["*"] == .some(nil) {
            namedPacketFilters = [:]
        }
        for (name, rules) in changes where name != "*" {
            namedPacketFilters[name] = rules
        }
    }

    private func makeNetmap(selfNode: Node) -> Netmap {
        let sortedPeers = peers.values.sorted { $0.id < $1.id }

        var profiles: [Int64: UserProfile] = [:]
        for id in [selfNode.user] + sortedPeers.flatMap({ [$0.user, $0.sharer] }) where id != 0 {
            profiles[id] = userProfiles[id]
        }

        return Netmap(
            selfNode: selfNode,
            peers: sortedPeers,
            derpMap: derpMap,
            dnsConfig: dnsConfig,
            packetFilter: namedPacketFilters.keys.sorted().flatMap { namedPacketFilters[$0] ?? [] },
            userProfiles: profiles,
            domain: domain,
            controlTime: controlTime
        )
    }
}

extension MapResponse {
    fileprivate var carriesState: Bool {
        node != nil || derpMap != nil || !(peers ?? []).isEmpty || peersChanged != nil || peersRemoved != nil
            || peersChangedPatch != nil || peerSeenChange != nil || onlineChange != nil || dnsConfig != nil
            || !domain.isEmpty || packetFilter != nil || packetFilters != nil || userProfiles != nil || tkaInfo != nil
    }
}

extension Node {
    fileprivate var withoutPatchableFields: Node {
        var copy = self
        copy.key = .zero
        copy.keyExpiry = nil
        copy.keySignature = []
        copy.discoKey = .zero
        copy.endpoints = []
        copy.homeDERP = 0
        copy.cap = 0
        copy.capMap = [:]
        copy.online = nil
        copy.lastSeen = nil
        return copy
    }

    fileprivate mutating func applyPatchableDifferences(from was: Node, to new: Node) {
        if new.key != was.key { key = new.key }
        if new.keyExpiry != was.keyExpiry { keyExpiry = new.keyExpiry }
        if new.keySignature != was.keySignature { keySignature = new.keySignature }
        if new.discoKey != was.discoKey { discoKey = new.discoKey }
        if new.endpoints != was.endpoints { endpoints = new.endpoints }
        if new.homeDERP != was.homeDERP, new.homeDERP != 0 { homeDERP = new.homeDERP }
        if new.cap != was.cap, new.cap != 0 { cap = new.cap }
        if new.capMap != was.capMap { capMap = new.capMap }
        if let wasOnline = was.online, let newOnline = new.online, wasOnline != newOnline { online = newOnline }
        if let wasSeen = was.lastSeen, let newSeen = new.lastSeen, wasSeen != newSeen { lastSeen = newSeen }
    }
}
