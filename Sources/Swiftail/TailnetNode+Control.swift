import Foundation
import SwiftailBase
import SwiftailControl
import SwiftailDERP
import SwiftailEngine
import SwiftailMagicsock

struct NetworkSettingsPublisher: Sendable, Equatable {
    private(set) var published: TunnelNetworkSettings?

    mutating func publish(_ settings: TunnelNetworkSettings?) -> TunnelNetworkSettings? {
        guard let settings, settings != published else { return nil }
        published = settings
        return settings
    }
}

extension ControlClient.LocalStatus {
    mutating func setEndpoints(_ endpoints: [Magicsock.Endpoint]) {
        self.endpoints = endpoints.map(\.address)
        endpointTypes = endpoints.map { endpoint in
            switch endpoint.source {
            case .local: .local
            case .stun: .stun
            }
        }
    }
}

extension TailnetNode {
    func follow(_ control: ControlClient) async -> NodeError? {
        for await event in control.events {
            do throws(ControlError) {
                try handle(event)
            } catch {
                return NodeError(error)
            }
        }
        return nil
    }

    private func handle(_ event: ControlClient.Event) throws(ControlError) {
        switch event {
        case let .loginRequired(url):
            announce(stateMachine.loginRequired(url))
        case let .registered(key):
            try adoptNodeKey(key)
            Self.log.info("Control: registered")
            announce(stateMachine.registered())
        case let .netmap(netmap):
            if isControlDisconnected {
                isControlDisconnected = false
                Self.log.info("Control: reconnected")
            }
            apply(netmap)
        case .disconnected:
            isControlDisconnected = true
            Self.log.info("Control: disconnected, reconnecting")
        }
    }

    private func adoptNodeKey(_ key: NodePublicKey) throws(ControlError) {
        if let nodeKey, NodePublicKey(nodeKey.publicKey) == key { return }
        guard let privateKey = try identityStore.load()?.nodeKey, NodePublicKey(privateKey.publicKey) == key else {
            throw .storage("The registered node key is missing from the identity file")
        }
        guard isRunning else { return }
        nodeKey = privateKey
        let now = ContinuousClock.now
        process(magicsock?.setPeers([], at: now) ?? [], at: now)
        closeAllDERPLinks()
        engine = TailnetEngine(nodeKey: privateKey, discoKey: DiscoPublicKey(discoKey.publicKey), now: now, wallClock: Date())
        magicsock = Magicsock(
            discoKey: discoKey,
            nodeKey: key,
            localPort: socket?.localPort ?? 0,
            localAddresses: interfaceAddresses.regular,
            loopbackAddresses: interfaceAddresses.loopback,
            now: now
        )
        homeRegion = 0
        if let lastNetmap { configureDataPlane(lastNetmap) }
        rearmTimer()
    }

    func apply(_ netmap: Netmap) {
        let previousLock = lastNetmap?.tailnetLock ?? TailnetLockStatus()
        lastNetmap = netmap
        if netmap.tailnetLock != previousLock { eventQueue.push(.tailnetLockChanged(netmap.tailnetLock)) }
        configureDataPlane(netmap)
        publishSettings(for: netmap)
        announce(stateMachine.receivedNetmap(machineAuthorized: netmap.selfNode.machineAuthorized))
        announceStatusIfChanged()
        publishCertificateFacts()
    }

    private func publishSettings(for netmap: Netmap) {
        guard let settings = settingsPublisher.publish(TunnelNetworkSettings(netmap: netmap, mtu: device.mtu, at: Date())) else { return }
        Self.log.info("""
            Generated tunnel settings: \(settings.addresses.count, privacy: .public) addresses, \(settings.routes.count, privacy: .public) routes, \
            \(settings.dnsServers.count, privacy: .public) DNS servers, \(settings.dnsMatchDomains.count, privacy: .public) match domains
            """)
        self.settings.yield(settings)
    }

    private func configureDataPlane(_ netmap: Netmap) {
        let now = ContinuousClock.now
        let wallClock = Date()
        let regions = netmap.derpMap?.regions ?? [:]
        for (region, link) in derpLinks where DERPServer.servers(of: regions[region]) != link.servers {
            closeDERPLink(to: region)
            if region == homeRegion { openDERPLink(to: region) }
        }

        process(engine?.apply(netmap, at: now, wallClock: wallClock) ?? [], at: now)
        let peers = EnginePeer.peers(in: netmap, at: wallClock)
        let directory = PeerDirectory(peers: peers)
        peerDirectory = directory.keepingNames(of: peerDirectory)
        let sockPeers = peers.map {
            Magicsock.Peer(key: $0.key, discoKey: $0.discoKey, homeDERP: $0.homeDERP, endpoints: $0.endpoints)
        }
        process(magicsock?.setPeers(sockPeers, at: now) ?? [], at: now)
        peerDirectory = directory
        pathEventTally.retainPeers(Set(peers.map(\.key)))
        process(magicsock?.setRegions(Magicsock.Region.homeCandidates(in: netmap.derpMap), at: now) ?? [], at: now)
        updateAddressOwners(for: netmap)
    }

    func endpointsChanged(_ endpoints: [Magicsock.Endpoint]) {
        localStatus.setEndpoints(endpoints)
        statusUploads.yield(localStatus)
    }

    func homeRegionChanged(to region: Int64) {
        homeRegion = region
        localStatus.netInfo = NetInfo(preferredDERP: region)
        statusUploads.yield(localStatus)
        Self.log.info("Home DERP region: \(region, privacy: .public)")
        openDERPLink(to: region)
        if connectedDERPRegions.contains(region) { announce(stateMachine.connected()) }
    }
}
