import CryptoKit
import Foundation
import Network
import SwiftailBase
import SwiftailControl
import SwiftailDERP
import SwiftailEngine
import SwiftailIO
import SwiftailMagicsock
import SwiftailNetstack
import os

struct StreamChannel<Element: Sendable>: Sendable {
    let stream: AsyncStream<Element>
    let continuation: AsyncStream<Element>.Continuation

    init(bufferingPolicy: AsyncStream<Element>.Continuation.BufferingPolicy = .unbounded) {
        (stream, continuation) = AsyncStream.makeStream(of: Element.self, bufferingPolicy: bufferingPolicy)
    }

    func yield(_ value: Element) { continuation.yield(value) }
    func finish() { continuation.finish() }
}

public actor TailnetNode {
    static let eventBufferLimit = 64
    static let inboundPacketLimit = 256
    static let outboundDatagramLimit = 1024
    static let outboundByteLimit = 2 << 20

    static let log = Logger(subsystem: "Swiftail", category: "node")

    let configuration: NodeConfiguration
    let device: TunnelDevice
    let tunnelName: String?
    let identityStore: NodeIdentityStore
    nonisolated let eventQueue = NodeEventQueue()
    let inbound = StreamChannel<[UInt8]>(bufferingPolicy: .bufferingNewest(TailnetNode.inboundPacketLimit))
    let settings = StreamChannel<TunnelNetworkSettings>(bufferingPolicy: .bufferingNewest(1))
    nonisolated let certificateFactsPublisher = CertificateFactsPublisher(CertificateFacts(state: .starting, netmap: nil))
    private let loginRequests = StreamChannel<Void>(bufferingPolicy: .bufferingNewest(1))
    let interfaceRequests = StreamChannel<NWInterface>(bufferingPolicy: .bufferingNewest(1))
    let statusUploads = StreamChannel<ControlClient.LocalStatus>(bufferingPolicy: .bufferingNewest(1))
    let openedDERPLinks = StreamChannel<DERPLink>()
    let openedSockets = StreamChannel<DatagramSocket>()
    let rebindRequests = StreamChannel<Void>(bufferingPolicy: .bufferingNewest(1))
    nonisolated let handleReleases = StreamChannel<HandleRelease>()
    let failures = StreamChannel<NodeError>(bufferingPolicy: .bufferingOldest(1))
    private let eventStream: AsyncStream<NodeEvent>
    private(set) var hasRun = false
    var isRunning = false

    let discoKey = Curve25519.KeyAgreement.PrivateKey()

    var socket: DatagramSocket?
    var interfaceAddresses: (regular: [SwiftailBase.IPAddress], loopback: [SwiftailBase.IPAddress]) = ([], [])
    var tunnel: UTUNDevice?
    var engine: TailnetEngine?
    var magicsock: Magicsock?
    var nodeKey: Curve25519.KeyAgreement.PrivateKey?
    var lastNetmap: Netmap?
    var addressOwners: [SwiftailBase.IPAddress: Node] = [:]
    var peerDirectory = PeerDirectory()
    var homeRegion: Int64 = 0
    var derpLinks: [Int64: DERPLink] = [:]
    var connectedDERPRegions: Set<Int64> = []
    var isControlDisconnected = false
    var localStatus = ControlClient.LocalStatus()
    var blockedUDPPorts: Set<UInt16> = []
    var outgoingUDP: [DatagramSocket.OutgoingDatagram] = []
    var outgoingDERP: [Int64: [DERPDatagram]] = [:]
    var outgoingUTUN: [[UInt8]] = []
    var pathEventTally = PathEventTally()

    var defaultInterface: NWInterface?
    var defaultLink: DefaultLink?

    var stateMachine = NodeStateMachine()
    var announcedStatus = NodeStatus(state: .starting, netmap: nil, networkSettings: nil)
    var settingsPublisher = NetworkSettingsPublisher()
    var control: ControlClient?

    var netstack: Netstack?
    var listenerRecords: [UInt64: ListenerRecord] = [:]
    var nextListenerToken: UInt64 = 1
    var inProcessLoss: PacketLoss?
    var processingDepth = 0
    var timerChanged: AsyncStream<Void>.Continuation?
    var armedDeadline: ContinuousClock.Instant?

    public init(configuration: NodeConfiguration, device: TunnelDevice = .memory()) throws(NodeError) {
        try configuration.validate()
        tunnelName = try device.validate()
        self.configuration = configuration
        self.device = device
        identityStore = NodeIdentityStore(directory: configuration.stateDirectory)
        let queue = eventQueue
        eventStream = AsyncStream(unfolding: { await queue.next() })
    }

    public nonisolated var events: AsyncStream<NodeEvent> { eventStream }
    public nonisolated var networkSettings: AsyncStream<TunnelNetworkSettings> { settings.stream }
    public nonisolated var inboundPackets: AsyncStream<[UInt8]> { inbound.stream }

    var inboundContinuation: AsyncStream<[UInt8]>.Continuation { inbound.continuation }
    var settingsContinuation: AsyncStream<TunnelNetworkSettings>.Continuation { settings.continuation }

    public var status: NodeStatus {
        NodeStatus(state: stateMachine.state, netmap: lastNetmap, networkSettings: settingsPublisher.published)
    }

    public func run() async throws(NodeError) {
        guard !hasRun else { throw .invalidConfiguration("Call run() only once per node") }
        hasRun = true
        defer {
            stopNetstack()
            eventQueue.finish()
            inbound.finish()
            settings.finish()
            certificateFactsPublisher.finish()
        }
        let claim = try StateDirectoryClaims.shared.claimCreating(configuration.stateDirectory)
        defer { StateDirectoryClaims.shared.release(claim) }

        if case let .utun(descriptor, mtu) = device {
            do {
                tunnel = try UTUNDevice(duplicating: descriptor, mtu: mtu)
            } catch {
                throw NodeError(openingTunnel: error)
            }
        }
        interfaceAddresses = (try? LocalInterfaceAddresses.current()) ?? ([], [])
        if let defaultInterface {
            defaultLink = DefaultLink(defaultInterface)
        }
        let socket: DatagramSocket
        do {
            socket = try openSocketOnAnyPort()
        } catch {
            tunnel?.close()
            tunnel = nil
            throw error
        }
        adopt(socket)
        isRunning = true
        defer {
            isRunning = false
            self.socket?.closeAfterSending()
            self.socket = nil
            tunnel?.close()
            tunnel = nil
            closeAllDERPLinks()
            openedDERPLinks.finish()
            openedSockets.finish()
            engine = nil
            magicsock = nil
            nodeKey = nil
            defaultLink = nil
        }
        startNetstack()
        defer { stopNetstack() }

        let control = await makeControlClient(ephemeral: configuration.ephemeral)
        self.control = control
        defer { self.control = nil }
        localStatus = .init(discoKey: DiscoPublicKey(discoKey.publicKey))
        await control.setLocalStatus(localStatus)

        let logins = loginRequests.stream
        let interfaces = interfaceRequests.stream
        let uploads = statusUploads.stream
        let failureStream = failures.stream
        let failure = await withTaskGroup(of: NodeError?.self, returning: NodeError?.self) { group in
            group.addTask {
                do throws(ControlError) {
                    try await control.run()
                    return nil
                } catch {
                    return NodeError(error)
                }
            }
            group.addTask { await self.follow(control) }
            group.addTask { for await _ in logins { await control.startInteractiveLogin() }; return nil }
            group.addTask { for await interface in interfaces { await control.setNetworkInterface(interface) }; return nil }
            group.addTask { for await status in uploads { await control.setLocalStatus(status) }; return nil }
            group.addTask { await self.receiveUDP(); return nil }
            group.addTask { await self.rebindUDP(); return nil }
            group.addTask { await self.maintainDERP(); return nil }
            group.addTask { await self.runTimer(); return nil }
            group.addTask { await self.releaseHandles(); return nil }
            group.addTask { for await failure in failureStream { return failure }; return nil }
            if let tunnel = self.tunnel {
                group.addTask { await self.readTunnel(tunnel) }
            }

            var failure: NodeError?
            for await result in group {
                group.cancelAll()
                failure = failure ?? result
            }
            return failure
        }
        if let failure {
            Self.log.error("Node terminated: \(failure.kind, privacy: .public)")
            throw failure
        }
        Self.log.info("Node stopped")
    }

    public func send(_ ipPacket: [UInt8]) {
        guard case .memory = device else { return }
        deliverFromDevice(ipPacket)
    }

    public func path(toPeerNamed fqdn: String) -> PeerPath? {
        guard let key = peerDirectory.key(named: fqdn) else { return nil }
        return magicsock?.path(to: key, at: .now)
    }

    public func path(toPeerWithStableID stableID: String) -> PeerPath? {
        guard !stableID.isEmpty, let key = lastNetmap?.peers.first(where: { $0.stableID == stableID })?.key else { return nil }
        return magicsock?.path(to: key, at: .now)
    }

    public func startInteractiveLogin() { loginRequests.yield(()) }

    package func setBlockedUDPPorts(_ ports: Set<UInt16>) { blockedUDPPorts = ports }

    func announce(_ state: NodeState?) {
        guard let state else { return }
        Self.log.info("State: \(state.logName, privacy: .public)")
        eventQueue.push(.stateChanged(state))
        announceStatusIfChanged()
        publishCertificateFacts()
    }

    func announceStatusIfChanged() {
        let current = status
        guard current != announcedStatus else { return }
        announcedStatus = current
        eventQueue.push(.statusChanged)
    }
}

extension TailnetNode: CustomReflectable {
    public nonisolated var customMirror: Mirror {
        Mirror(self, children: ["hostname": configuration.hostname])
    }
}
