import CryptoKit
import Network
import SwiftailBase
import SwiftailIO

public actor DERPClient {
    public enum Event: Sendable {
        case connected
        case disconnected
        case attemptFailed(AttemptFailure, consecutiveFailures: Int)
        case packet([UInt8], from: NodePublicKey)
        case peerGone(NodePublicKey)
    }

    public enum AttemptFailure: Sendable, Equatable {
        case timedOut
        case connectionFailed
        case handshakeFailed
        case noServers

        init(_ error: any Error) {
            switch error {
            case is TimeoutError:
                self = .timedOut
            case let socketError as SocketError:
                if case .connectFailed = socketError { self = .connectionFailed } else { self = .handshakeFailed }
            case let disconnection as Disconnection where disconnection == .noServers:
                self = .noServers
            default:
                self = .handshakeFailed
            }
        }
    }

    static let eventBufferLimit = 256
    static let eventBufferByteLimit = 1 << 20
    package static let queuedPacketLimit = 128
    static let maximumWriteBytes = 256 * 1024
    static let writeTimeout = Duration.seconds(5)
    static let tcpTimeout = Duration.milliseconds(1500)
    static let readyTimeout = Duration.seconds(10)
    static let idleTimeout = Duration.seconds(120)
    static let maximumBackoff = Duration.seconds(5)

    private let servers: [DERPServer]
    private let privateKey: Curve25519.KeyAgreement.PrivateKey
    private let isPreferred: Bool
    private let writeTimeout: Duration
    private let plaintextForTests: Bool
    private let interface: NWInterface?
    private let eventStream: AsyncStream<Event>
    private let eventQueue = EventQueue()

    private var hasRun = false
    private var connection: DERPConnection?
    private(set) var queuedPackets: [(peer: NodePublicKey, packet: [UInt8])] = []
    private var writeSignal: AsyncStream<Void>.Continuation?
    private var capacityWaiters: [(id: UInt64, continuation: CheckedContinuation<Void, Never>)] = []
    private var nextCapacityWaiterID: UInt64 = 0
    private var writeStartedAt: ContinuousClock.Instant?
    private var lastReceive = ContinuousClock.now
    private var consecutiveFailures = 0
    private var consecutiveAttemptFailures = 0

    public init(
        servers: [DERPServer], privateKey: Curve25519.KeyAgreement.PrivateKey, isPreferred: Bool, interface: NWInterface? = nil
    ) {
        self.init(
            servers: servers, privateKey: privateKey, isPreferred: isPreferred, interface: interface,
            writeTimeout: Self.writeTimeout, plaintextForTests: false
        )
    }

    init(
        servers: [DERPServer], privateKey: Curve25519.KeyAgreement.PrivateKey, isPreferred: Bool, interface: NWInterface? = nil,
        writeTimeout: Duration, plaintextForTests: Bool
    ) {
        self.servers = servers
        self.interface = interface
        self.privateKey = privateKey
        self.isPreferred = isPreferred
        self.writeTimeout = writeTimeout
        self.plaintextForTests = plaintextForTests
        let queue = eventQueue
        eventStream = queue.makeStream()
    }

    public nonisolated var events: AsyncStream<Event> { eventStream }

    public func run() async {
        guard !hasRun else { return }
        hasRun = true
        defer { eventQueue.finish() }

        while !Task.isCancelled {
            let receivedFrame = await serveOneConnection()
            if Task.isCancelled { return }
            consecutiveFailures = receivedFrame ? 1 : consecutiveFailures + 1
            let delay = Backoff.delay(failures: consecutiveFailures, maximum: Self.maximumBackoff, jitter: .random(in: 0..<1))
            do {
                try await Task.sleep(for: delay, clock: .continuous)
            } catch {
                return
            }
        }
    }

    public func send(_ packet: [UInt8], to peer: NodePublicKey) {
        enqueue(packet, to: peer)
        writeSignal?.yield()
    }

    package func send(_ batch: [(peer: NodePublicKey, packet: [UInt8])]) async {
        for (peer, packet) in batch {
            while writeSignal != nil, queuedPackets.count == Self.queuedPacketLimit {
                guard !Task.isCancelled else { return }
                writeSignal?.yield()
                await waitForCapacity()
            }
            enqueue(packet, to: peer)
        }
        writeSignal?.yield()
    }

    private func waitForCapacity() async {
        let id = nextCapacityWaiterID
        nextCapacityWaiterID &+= 1
        await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                if Task.isCancelled {
                    continuation.resume()
                } else {
                    capacityWaiters.append((id, continuation))
                }
            }
        } onCancel: {
            Task { await self.cancelCapacityWait(id) }
        }
    }

    private func cancelCapacityWait(_ id: UInt64) {
        guard let index = capacityWaiters.firstIndex(where: { $0.id == id }) else { return }
        capacityWaiters.remove(at: index).continuation.resume()
    }

    package nonisolated func takeQueuedEvents() -> [Event] {
        eventQueue.takeAll()
    }

    private func enqueue(_ packet: [UInt8], to peer: NodePublicKey) {
        guard packet.count <= DERPConnection.maximumPacketSize else { return }
        if queuedPackets.count == Self.queuedPacketLimit { queuedPackets.removeFirst() }
        queuedPackets.append((peer, packet))
    }

    private func resumeCapacityWaiters() {
        let waiters = capacityWaiters
        capacityWaiters = []
        for waiter in waiters { waiter.continuation.resume() }
    }

    private func serveOneConnection() async -> Bool {
        let opened: OpenedConnection
        do {
            let (servers, privateKey, isPreferred, plaintextForTests, interface) =
                (servers, privateKey, isPreferred, plaintextForTests, interface)
            opened = try await withTimeout(Self.readyTimeout) {
                try await Self.open(
                    servers: servers, privateKey: privateKey, isPreferred: isPreferred, plaintextForTests: plaintextForTests,
                    interface: interface
                )
            }
        } catch {
            if !Task.isCancelled {
                consecutiveAttemptFailures += 1
                eventQueue.push(.attemptFailed(AttemptFailure(error), consecutiveFailures: consecutiveAttemptFailures))
            }
            return false
        }

        consecutiveAttemptFailures = 0
        connection = opened.connection
        lastReceive = .now
        let (signals, signal) = AsyncStream.makeStream(of: Void.self, bufferingPolicy: .bufferingNewest(1))
        writeSignal = signal
        signal.yield()
        eventQueue.push(.connected)
        deliver(opened.events)

        do {
            try await withThrowingTaskGroup(of: Void.self) { group in
                defer { group.cancelAll() }
                group.addTask { try await self.readLoop(from: opened.socket) }
                group.addTask { await self.writeLoop(to: opened.socket, signals: signals) }
                group.addTask { try await self.watchForStalledWrite() }
                group.addTask { try await self.watchForIdleness() }
                try await group.next()
            }
        } catch {
        }

        opened.socket.close()
        signal.finish()
        writeSignal = nil
        resumeCapacityWaiters()
        let receivedFrame = connection?.hasReceivedFrameAfterHandshake ?? false
        connection = nil
        eventQueue.push(.disconnected)
        return receivedFrame
    }

    private func readLoop(from socket: NetworkSocket) async throws {
        while true {
            guard let bytes = try await socket.receive() else { throw Disconnection.closedByServer }
            lastReceive = .now
            guard let events = try connection?.receive(bytes) else { throw DERPError.closed }
            deliver(events)
            writeSignal?.yield()
        }
    }

    private func writeLoop(to socket: NetworkSocket, signals: AsyncStream<Void>) async {
        for await _ in signals {
            while !Task.isCancelled, let bytes = nextWrite() {
                writeStartedAt = .now
                await socket.write(bytes)
                writeStartedAt = nil
            }
        }
    }

    private func watchForStalledWrite() async throws {
        while true {
            try await Task.sleep(until: (writeStartedAt ?? .now) + writeTimeout, clock: .continuous)
            if let writeStartedAt, ContinuousClock.now >= writeStartedAt + writeTimeout { throw Disconnection.writeStalled }
        }
    }

    private func nextWrite() -> [UInt8]? {
        let count = Self.packetCountForNextWrite(queuedPackets.lazy.map(\.packet.count))
        if count > 0 {
            let totalBytes = queuedPackets.prefix(count).reduce(0) { $0 + DERPFrame.headerSize + DERPFrame.keySize + $1.packet.count }
            connection?.reserveOutboundCapacity(totalBytes)
        }
        for next in queuedPackets.prefix(count) {
            try? connection?.send(next.packet, to: next.peer)
        }
        if count == queuedPackets.count {
            queuedPackets.removeAll(keepingCapacity: true)
        } else {
            queuedPackets.removeFirst(count)
        }
        if count > 0 { resumeCapacityWaiters() }
        let bytes = connection?.takeOutboundBytes() ?? []
        return bytes.isEmpty ? nil : bytes
    }

    static func packetCountForNextWrite(_ packetSizes: some Sequence<Int>) -> Int {
        var count = 0
        var frameBytes = 0
        for size in packetSizes {
            frameBytes += DERPFrame.headerSize + DERPFrame.keySize + size
            guard count == 0 || frameBytes <= maximumWriteBytes else { break }
            count += 1
        }
        return count
    }

    private func watchForIdleness() async throws {
        while true {
            try await Task.sleep(until: lastReceive + Self.idleTimeout, clock: .continuous)
            if ContinuousClock.now >= lastReceive + Self.idleTimeout { throw Disconnection.idle }
        }
    }

    private func deliver(_ events: [DERPConnection.Event]) {
        for event in events {
            switch event {
            case .ready: break
            case let .packet(bytes, from: sender): eventQueue.push(.packet(bytes, from: sender))
            case let .peerGone(peer, reason: _): eventQueue.push(.peerGone(peer))
            }
        }
    }
}

enum Disconnection: Error {
    case closedByServer
    case idle
    case writeStalled
    case noServers
}

extension DERPClient: CustomReflectable {
    public nonisolated var customMirror: Mirror {
        Mirror(self, children: ["serverCount": servers.count, "isPreferred": isPreferred])
    }
}

extension DERPClient {
    struct EventQueue: Sendable {
        private let queue = BoundedAsyncQueue<Event>(
            countLimit: DERPClient.eventBufferLimit,
            byteLimit: DERPClient.eventBufferByteLimit,
            byteCount: \.packetSize,
            isCoalesced: \.isLinkState,
            evictZeroByteItemsOnByteLimit: false
        )

        func push(_ event: Event) { queue.push(event) }
        func takeAll() -> [Event] { queue.takeAll() }
        func finish() { queue.finish() }
        func next() async -> Event? { await queue.next() }
        func makeStream() -> AsyncStream<Event> { queue.makeStream() }
    }
}

extension DERPClient.Event {
    fileprivate var packetSize: Int {
        if case .packet(let bytes, from: _) = self { bytes.count } else { 0 }
    }

    fileprivate var isLinkState: Bool {
        switch self {
        case .connected, .disconnected: true
        case .attemptFailed, .packet, .peerGone: false
        }
    }
}
