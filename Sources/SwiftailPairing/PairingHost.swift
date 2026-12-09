import Foundation
import os
import Swiftail
import SwiftailBase
import SwiftailIO

public actor PairingHost {
    private static let log = Logger(subsystem: "Swiftail", category: "pairing")
    private static let directoryClaims = DirectoryClaims()
    static let eventBufferLimit = 64

    private enum SessionEvent: Sendable {
        case received([UInt8])
        case ended
        case timer
        case decided(Bool)
    }

    private let node: TailnetNode
    private let port: UInt16
    private let decide: @Sendable (PairingRequest) async -> Bool
    private let file: PairedPeerFile
    private let claim: String
    private var peers: PairedPeerList
    private var machine = PairingHostMachine()
    private var nextSessionID: PairingHostMachine.SessionID = 0
    private let eventStream: AsyncStream<Event>
    private let eventContinuation: AsyncStream<Event>.Continuation
    private var offerChanges: AsyncStream<Void>.Continuation?

    public init(
        node: TailnetNode, port: UInt16, storeDirectory: URL,
        decide: @escaping @Sendable (PairingRequest) async -> Bool
    ) async throws(PairingError) {
        guard node.hasInProcessDevice else {
            throw .invalidConfiguration("The host must be a node with an .inProcess device")
        }
        guard port != 0 else { throw .invalidConfiguration("The port must be nonzero") }
        guard storeDirectory.isFileURL else { throw .invalidConfiguration("The paired peer list directory must be a file URL") }
        guard (try? FileManager.default.createDirectory(
            at: storeDirectory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])) != nil
        else { throw .storeWriteFailed }
        guard let claim = Self.directoryClaims.claim(storeDirectory) else { throw .storeInUse }
        let file = PairedPeerFile(directory: storeDirectory)
        do throws(PairingError) {
            guard file.hasPrivateDirectory else { throw .storeUnreadable }
            peers = try file.load()
        } catch {
            Self.directoryClaims.release(claim)
            throw error
        }
        self.node = node
        self.port = port
        self.decide = decide
        self.file = file
        self.claim = claim
        (eventStream, eventContinuation) = AsyncStream.makeStream(
            of: Event.self, bufferingPolicy: .bufferingNewest(Self.eventBufferLimit))
    }

    deinit {
        Self.directoryClaims.release(claim)
        eventContinuation.finish()
    }

    public nonisolated var events: AsyncStream<Event> { eventStream }

    public func openOffer(
        lifetime: Duration = .seconds(300), authKey: String? = nil
    ) async throws(PairingError) -> PairingOffer {
        let seconds = lifetime.components.seconds
        guard (1...3600).contains(seconds) else { throw .invalidConfiguration("The offer lifetime must be 1–3600 seconds") }
        if let authKey {
            do throws(PairingOfferError) {
                _ = try OfferField.authKey(authKey.utf8)
            } catch {
                throw .invalidAuthKey
            }
        }
        guard let fqdn = await node.status.fqdn, let host = OfferField.host(fqdn.lowercased().utf8) else {
            throw .notRunning
        }
        let expires = Date(timeIntervalSince1970: Date().timeIntervalSince1970.rounded(.down) + Double(seconds))
        let offer = PairingOffer(
            host: host, port: port, expires: expires, authKey: authKey,
            secret: PairingRandom.bytes(PairingOffer.secretLength))
        machine.open(offer)
        Self.log.info("Opened an offer with a lifetime of \(seconds, privacy: .public) seconds")
        eventContinuation.yield(.offerChanged(.opened))
        offerChanges?.yield()
        return offer
    }

    public func closeOffer() {
        let wasOpen = machine.hasOpenOffer
        machine.closeOffer()
        Self.log.info("Closed the offer")
        if wasOpen { eventContinuation.yield(.offerChanged(.closed)) }
    }

    private func expireOffers() async {
        while !Task.isCancelled {
            let (changes, continuation) = AsyncStream.makeStream(of: Void.self, bufferingPolicy: .bufferingNewest(1))
            offerChanges = continuation
            let expiry = machine.openOfferExpiry
            await withTaskGroup(of: Void.self) { group in
                if let expiry {
                    let deadline = ContinuousClock.now + .seconds(max(0, expiry.timeIntervalSinceNow))
                    group.addTask { try? await Task.sleep(until: deadline, tolerance: .milliseconds(25)) }
                }
                group.addTask {
                    for await _ in changes { return }
                }
                await group.next()
                group.cancelAll()
            }
            if machine.expireOffer(at: Date()) {
                Self.log.info("The offer expired")
                eventContinuation.yield(.offerChanged(.expired))
            }
        }
        offerChanges = nil
    }

    public var pairedPeers: [PairedPeer] { peers.peers }

    public func pairedPeer(withStableID stableID: String) -> PairedPeer? {
        peers.peer(withStableID: stableID)
    }

    public func removePairedPeer(withStableID stableID: String) throws(PairingError) {
        var updated = peers
        guard updated.remove(stableID: stableID) else { return }
        try file.save(updated)
        peers = updated
        eventContinuation.yield(.pairedPeerRemoved(stableID: stableID))
    }

    private func save(_ peer: PairedPeer) -> Bool {
        var updated = peers
        guard updated.insert(peer) else { return false }
        do throws(PairingError) {
            try file.save(updated)
        } catch {
            return false
        }
        peers = updated
        eventContinuation.yield(.pairedPeerAdded(peer))
        return true
    }

    public func run() async throws(PairingError) {
        let listener: TailnetListener
        do throws(ConnectionError) {
            listener = try await node.listen(port: port)
        } catch {
            switch error {
            case .notRunning: throw .notRunning
            case .addressInUse: throw .invalidConfiguration("Already listening on that port")
            default: throw .invalidConfiguration("Could not open the port")
            }
        }
        Self.log.info("Started listening for pairing connections")
        await withDiscardingTaskGroup { group in
            group.addTask { await self.expireOffers() }
            for await connection in listener {
                group.addTask { await self.serve(connection) }
            }
            group.cancelAll()
        }
        await listener.close()
        Self.log.info("Stopped listening for pairing connections")
        if !Task.isCancelled { throw .notRunning }
    }

    private func serve(_ connection: TailnetConnection) async {
        let acceptedAt = ContinuousClock.now
        let id = nextSessionID
        nextSessionID += 1
        let endpoints = PairingEndpoints(joiner: connection.remoteEndpoint, host: connection.localEndpoint)
        let peer = await node.whoIs(endpoints.joiner.address)
        let (events, continuation) = AsyncStream.makeStream(of: SessionEvent.self)

        await withTaskGroup(of: Void.self) { group in
            let first = machine.accept(
                id, from: peer, endpoints: endpoints, nonce: PairingRandom.bytes(PairingMessage.nonceLength),
                at: acceptedAt)
            Self.log.info("Accepted a pairing connection")
            if let deadline = machine.deadline(of: id) {
                group.addTask {
                    var remaining = PairingMessage.maximumJoinerLength
                    while remaining >= 0, let bytes = try? await connection.read(upTo: 256) {
                        remaining -= bytes.count
                        continuation.yield(.received(bytes))
                    }
                    continuation.yield(.ended)
                }
                Self.addTimer(until: deadline, to: &group, continuation)
            }
            if await perform(first, for: id, on: connection, in: &group, continuation) {
                for await event in events {
                    let actions: [PairingHostMachine.Action]
                    switch event {
                    case .received(let bytes):
                        let hadOffer = machine.hasOpenOffer
                        actions = machine.receive(bytes, on: id, wallClock: Date(), now: .now)
                        if hadOffer, !machine.hasOpenOffer {
                            eventContinuation.yield(.offerChanged(.used))
                        }
                    case .ended:
                        actions = machine.connectionEnded(id)
                    case .timer:
                        actions = machine.advance(id, to: .now)
                    case .decided(let approved):
                        let currentPeer = await node.whoIs(endpoints.joiner.address)
                        let host = await node.whoIs(endpoints.host.address)
                        actions = machine.decided(
                            id, approved: approved, currentPeer: currentPeer, host: host, at: Date())
                    }
                    guard await perform(actions, for: id, on: connection, in: &group, continuation) else { break }
                }
            }
            _ = machine.connectionEnded(id)
            group.cancelAll()
            await connection.close()
        }
    }

    private func perform(
        _ actions: [PairingHostMachine.Action], for id: PairingHostMachine.SessionID, on connection: TailnetConnection,
        in group: inout TaskGroup<Void>, _ continuation: AsyncStream<SessionEvent>.Continuation
    ) async -> Bool {
        var pending = actions[...]
        while let action = pending.popFirst() {
            switch action {
            case .send(let bytes):
                try? await connection.write(bytes)
            case .requestDecision(let request):
                Self.log.info("Proof verified. Waiting for app approval")
                let decide = decide
                group.addTask { continuation.yield(.decided(await decide(request))) }
                if let deadline = machine.deadline(of: id) { Self.addTimer(until: deadline, to: &group, continuation) }
            case .save(let peer):
                pending.append(contentsOf: machine.saved(id, succeeded: save(peer)))
            case .finish(let ending):
                Self.log.info("Closing the pairing connection: \(ending.rawValue, privacy: .public)")
                return false
            }
        }
        return true
    }

    private static func addTimer(
        until deadline: ContinuousClock.Instant, to group: inout TaskGroup<Void>,
        _ continuation: AsyncStream<SessionEvent>.Continuation
    ) {
        group.addTask {
            try? await Task.sleep(until: deadline, clock: .continuous)
            continuation.yield(.timer)
        }
    }
}

enum PairingRandom {
    static func bytes(_ count: Int) -> [UInt8] {
        [UInt8].random(count: count)
    }
}
