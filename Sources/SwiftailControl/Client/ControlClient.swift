import CryptoKit
import Foundation
import Network
import SwiftailBase
import SwiftailIO
import SwiftailTKA

public actor ControlClient {
    public struct Configuration: Sendable {
        public var serverURL: URL
        public var hostname: String
        public var authKey: String?
        public var ephemeral: Bool

        public init(serverURL: URL, hostname: String, authKey: String? = nil, ephemeral: Bool = false) {
            self.serverURL = serverURL
            self.hostname = hostname
            self.authKey = authKey
            self.ephemeral = ephemeral
        }
    }

    public enum Event: Sendable {
        case loginRequired(URL)
        case registered(NodePublicKey)
        case netmap(Netmap)
        case disconnected
    }

    public struct LocalStatus: Sendable, Equatable {
        public var discoKey: DiscoPublicKey
        public var endpoints: [IPEndpoint]
        public var endpointTypes: [EndpointType]
        public var netInfo: NetInfo?

        public init(
            discoKey: DiscoPublicKey = .zero,
            endpoints: [IPEndpoint] = [],
            endpointTypes: [EndpointType] = [],
            netInfo: NetInfo? = nil
        ) {
            self.discoKey = discoKey
            self.endpoints = endpoints
            self.endpointTypes = endpointTypes
            self.netInfo = netInfo
        }
    }

    enum SessionSignal: Sendable {
        case statusChanged
        case loginRequested
        case ping(PingRequest)
    }

    struct Timeouts: Sendable {
        var request = Duration.seconds(120)
        var followup = Duration.seconds(600)
        var setDNS = Duration.seconds(60)
        var tkaRequest = Duration.seconds(60)
        var lockRetry = Duration.seconds(5)...Duration.seconds(300)
        var logout = Duration.seconds(10)
    }

    let configuration: Configuration
    let identityStore: NodeIdentityStore
    let timeouts: Timeouts
    let eventContinuation: AsyncStream<Event>.Continuation
    private let eventStream: AsyncStream<Event>

    struct PendingRegistration {
        var nodeKey: Curve25519.KeyAgreement.PrivateKey
        var oldNodeKey: NodePublicKey
        var followup: String
    }

    static let eventBufferLimit = 64

    var identity = NodeIdentity()
    var wrappedAuthKey: WrappedAuthKey?
    var localStatus = LocalStatus()
    var uploadedStatus: LocalStatus?
    var uploadedTKAHead: String?
    var sentTKAHead: String?
    var needsRegistration = true
    var rotateNodeKey = false
    var loginRequests = 0
    var pendingRegistration: PendingRegistration?
    var followupInterrupt: AsyncStream<Void>.Continuation?
    var renewedExpiredKey = false
    var selfKeyExpiry: Date?
    var selfKeyExpiryChanged: AsyncStream<Void>.Continuation?
    var consecutiveFailures = 0
    var mapStreamOpen = false
    var lastMapActivity = ContinuousClock.now
    var lastPingURL: String?
    var lockAuthority: Authority?
    var isLockStoreUnreadable = false
    var rejectedDisablements: (head: AUMHash, secretDigests: [[UInt8]])?
    var isLockStateDiverged = false
    var disablementDerivationCount = 0
    var lockSession = LockSession()
    var signals: AsyncStream<SessionSignal>.Continuation?
    var activeConnection: ControlConnection?
    var connectionWaiters: [Int: AsyncStream<Void>.Continuation] = [:]
    var nextConnectionWaiter = 0
    var isStatusChangeQueued = false
    var queuedPings = 0
    static let queuedPingLimit = 8
    private(set) var networkInterface: NWInterface?
    private var interfaceGeneration = 0
    private var interfaceChange: AsyncStream<Void>.Continuation?
    private var serverKey: MachinePublicKey?
    private var hasRun = false

    public init(configuration: Configuration, identityStore: NodeIdentityStore) {
        self.init(configuration: configuration, identityStore: identityStore, timeouts: Timeouts())
    }

    init(configuration: Configuration, identityStore: NodeIdentityStore, timeouts: Timeouts) {
        self.configuration = configuration
        self.identityStore = identityStore
        self.timeouts = timeouts
        (eventStream, eventContinuation) = AsyncStream.makeStream(of: Event.self, bufferingPolicy: .bufferingNewest(Self.eventBufferLimit))
    }

    public nonisolated var events: AsyncStream<Event> { eventStream }

    public func setLocalStatus(_ status: LocalStatus) {
        localStatus = status
        guard !isStatusChangeQueued, let signals else { return }
        isStatusChangeQueued = true
        signals.yield(.statusChanged)
    }

    public func startInteractiveLogin() {
        rotateNodeKey = true
        needsRegistration = true
        loginRequests += 1
        pendingRegistration = nil
        followupInterrupt?.yield()
        signals?.yield(.loginRequested)
    }

    public func setNetworkInterface(_ interface: NWInterface?) {
        networkInterface = interface
        interfaceGeneration += 1
        interfaceChange?.yield()
    }

    public func run() async throws(ControlError) {
        guard !hasRun else { throw .invalidConfiguration("Call run() only once per client") }
        hasRun = true
        defer { eventContinuation.finish() }

        let endpoint = try ControlEndpoint(serverURL: configuration.serverURL)
        guard !configuration.hostname.isEmpty else { throw .invalidConfiguration("Hostname is empty") }
        try prepareRegistration()
        openLockStore()
        needsRegistration = true

        while !Task.isCancelled {
            let (interface, generation) = (networkInterface, interfaceGeneration)
            let delay: Duration
            do {
                try await untilInterfaceChanges(since: generation) {
                    try await self.connectAndServe(to: endpoint, interface: interface)
                }
                delay = .zero
            } catch {
                if Task.isCancelled { return }
                switch error {
                case SessionInterruption.loginRequested:
                    delay = .zero
                case SessionInterruption.interfaceChanged:
                    consecutiveFailures = 0
                    delay = .zero
                case SessionInterruption.rateLimited(let wait):
                    delay = wait
                case let error as ControlError where !error.isRetryable:
                    throw error
                default:
                    serverKey = nil
                    consecutiveFailures += 1
                    delay = Backoff.delay(failures: consecutiveFailures, maximum: RetryPolicy.maximumBackoff, jitter: .random(in: 0..<1))
                }
            }
            if mapStreamOpen {
                mapStreamOpen = false
                eventContinuation.yield(.disconnected)
            }
            do {
                try await untilInterfaceChanges(since: generation) {
                    try await Task.sleep(for: delay, clock: .continuous)
                }
            } catch SessionInterruption.interfaceChanged {
                consecutiveFailures = 0
            } catch {
                return
            }
        }
    }

    private func connectAndServe(to endpoint: ControlEndpoint, interface: NWInterface?) async throws {
        let key: MachinePublicKey
        if let serverKey { key = serverKey } else { key = try await ServerKey.fetch(for: endpoint) }
        serverKey = key
        try await ControlConnection.withConnection(to: endpoint, interface: interface, machineKey: identity.machineKey, serverKey: key) {
            try await self.serve($0)
        }
    }

    private func untilInterfaceChanges<Result: Sendable>(
        since generation: Int, _ operation: @escaping @Sendable () async throws -> Result
    ) async throws -> Result {
        let (changes, continuation) = AsyncStream.makeStream(of: Void.self, bufferingPolicy: .bufferingNewest(1))
        if interfaceGeneration != generation { continuation.yield() }
        interfaceChange = continuation
        defer {
            interfaceChange = nil
            continuation.finish()
        }
        return try await racing(operation, against: changes, throwing: SessionInterruption.interfaceChanged)
    }

    func racing<Result: Sendable>(
        _ operation: @escaping @Sendable () async throws -> Result,
        against interruption: AsyncStream<Void>,
        throwing error: any Error
    ) async throws -> Result {
        try await withThrowingTaskGroup(of: Result?.self) { group in
            defer { group.cancelAll() }
            group.addTask { try await operation() }
            group.addTask {
                for await _ in interruption { break }
                return nil
            }
            guard let first = try await group.next(), let result = first else { throw error }
            return result
        }
    }

    private func serve(_ connection: ControlConnection) async throws {
        let (signalStream, continuation) = AsyncStream.makeStream(of: SessionSignal.self)
        signals = continuation
        isStatusChangeQueued = false
        queuedPings = 0
        uploadedStatus = nil
        uploadedTKAHead = nil
        sentTKAHead = nil
        lockSession = LockSession()
        selfKeyExpiry = nil
        selfKeyExpiryChanged = nil
        defer {
            continuation.finish()
            signals = nil
            activeConnection = nil
        }

        if needsRegistration {
            try await register(over: connection)
        }
        activeConnection = connection
        for waiter in connectionWaiters.values { waiter.yield() }
        try await uploadStatus(over: connection)

        lastMapActivity = .now
        try await withThrowingTaskGroup(of: Void.self) { group in
            group.addTask { try await self.receiveMap(over: connection) }
            group.addTask { try await self.watchMapActivity() }
            group.addTask { try await self.handle(signalStream, over: connection) }
            group.addTask { try await self.runLockProcedures(over: connection) }
            try await group.next()
            throw ControlError.connection("Map processing has ended")
        }
    }

    var nodePublicKey: NodePublicKey? { identity.nodePublicKey }

    var hostinfo: Hostinfo {
        Hostinfo.swiftail(
            hostname: configuration.hostname,
            machineKey: identity.machinePublicKey,
            netInfo: localStatus.netInfo
        )
    }
}

enum SessionInterruption: Error {
    case loginRequested
    case nodeKeyExpired
    case rateLimited(Duration)
    case interfaceChanged
}

extension ControlClient.PendingRegistration: CustomReflectable {
    var customMirror: Mirror {
        Mirror(self, children: ["nodePublicKey": NodePublicKey(nodeKey.publicKey), "oldNodeKey": oldNodeKey, "followup": followup])
    }
}

extension ControlClient.Configuration: CustomStringConvertible, CustomReflectable {
    public var description: String {
        "Configuration(serverURL: \(serverURL), hostname: \(hostname), authKey: \(authKey == nil ? "none" : "<redacted>"), ephemeral: \(ephemeral))"
    }

    public var customMirror: Mirror {
        Mirror(self, children: [
            "serverURL": serverURL,
            "hostname": hostname,
            "authKey": authKey == nil ? "none" : "<redacted>",
            "ephemeral": ephemeral,
        ])
    }
}
