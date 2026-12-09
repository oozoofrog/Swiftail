import Foundation
import os
import SwiftailBase
import SwiftailCrypto
import SwiftailHTTP2
import SwiftailIO
import SwiftailTKA

extension ControlClient {
    struct LockSession {
        var server = ServerLockState()
        var netmap: Netmap?
        var isNetmapPending = false
        var emitted: TailnetLockStatus?
        var isProcedureRunning = false
        var isWorkRequested = false
        var wakeup: AsyncStream<Void>.Continuation?
    }

    private enum LockResponseError: Error {
        case unreadableHash
    }

    static let lockLog = Logger(subsystem: "Swiftail", category: "tailnet-lock")
    static let maximumTKAResponseSize = 1 << 20
    static let maximumTKASyncOfferResponseSize = 8 << 20

    var lockStore: TailnetLockStore {
        TailnetLockStore(directory: identityStore.fileURL.deletingLastPathComponent())
    }

    var lockHeadText: String { lockAuthority?.head.text ?? "" }

    func openLockStore() {
        do {
            lockAuthority = try lockStore.load()
        } catch {
            isLockStoreUnreadable = true
            Self.lockLog.error("tailnet lock: Could not open stored state, so peers will be withheld: \(String(describing: error), privacy: .public)")
        }
    }

    var lockPlan: TailnetLockPlan {
        guard !isLockStoreUnreadable, let netmap = lockSession.netmap else { return .nothing }
        return TailnetLockPlan(
            localHead: lockAuthority?.head, hasCapability: netmap.selfNode.hasTailnetLockCapability, server: lockSession.server
        )
    }

    func receivedLock(_ update: MapSession.Update) throws {
        if let netmap = update.netmap {
            lockSession.netmap = netmap
            lockSession.isNetmapPending = true
        }
        let serverChanged = update.serverLock != lockSession.server
        lockSession.server = update.serverLock
        guard update.netmap != nil || serverChanged || (update.isMapResponse && lockPlan != .nothing) else { return }
        if lockPlan != .nothing {
            lockSession.isWorkRequested = true
            lockSession.wakeup?.yield()
        } else if !lockSession.isProcedureRunning {
            try emitNetmap()
        }
    }

    private func emitNetmap() throws {
        guard let raw = lockSession.netmap else { return }
        var netmap: Netmap
        if let lockAuthority {
            netmap = raw.filtered(by: lockAuthority, lockKey: identity.lockPublicKey)
            if isLockStateDiverged, lockAuthority.head != lockSession.server.head {
                netmap.tailnetLock.issue = .storedStateDiverged
            }
        } else if isLockStoreUnreadable {
            netmap = raw.withholdingPeers()
            netmap.tailnetLock.issue = .unreadableStoredState
        } else if lockPlan == .bootstrap {
            netmap = raw.withholdingPeers()
            netmap.tailnetLock.issue = .acquiringState
        } else {
            netmap = raw
        }
        let lock = netmap.tailnetLock
        guard lockSession.isNetmapPending || lock != lockSession.emitted else { return }
        if lock != lockSession.emitted {
            Self.lockLog.info("""
                tailnet lock: \(String(describing: lock.mode), privacy: .public), \
                \(lock.filteredPeerCount, privacy: .public) peers removed from the netmap, local node locked out: \(lock.isLockedOut, privacy: .public)
                """)
        }
        lockSession.isNetmapPending = false
        lockSession.emitted = lock
        try accept(netmap)
    }

    func runLockProcedures(over connection: ControlConnection) async throws {
        var bootstrapFailures = 0
        while true {
            let retry = bootstrapFailures > 0 && lockPlan == .bootstrap
                ? Self.lockRetryDelay(failures: bootstrapFailures, within: timeouts.lockRetry) : nil
            try await waitForLockWork(retryAfter: retry)
            lockSession.isWorkRequested = false
            let plan = lockPlan
            if plan != .nothing {
                lockSession.isProcedureRunning = true
                await performLock(plan, over: connection)
                lockSession.isProcedureRunning = false
                try Task.checkCancellation()
                bootstrapFailures = lockPlan == .bootstrap ? bootstrapFailures + 1 : 0
                announceLockHead()
            }
            try emitNetmap()
        }
    }

    static func lockRetryDelay(failures: Int, within range: ClosedRange<Duration>) -> Duration {
        min(range.lowerBound * (1 << min(max(failures - 1, 0), 16)), range.upperBound)
    }

    private func waitForLockWork(retryAfter delay: Duration?) async throws {
        if !lockSession.isWorkRequested {
            let (requests, continuation) = AsyncStream.makeStream(of: Void.self, bufferingPolicy: .bufferingNewest(1))
            lockSession.wakeup = continuation
            await withTaskGroup(of: Void.self) { group in
                group.addTask { for await _ in requests { return } }
                if let delay {
                    group.addTask { try? await Task.sleep(for: delay, clock: .continuous) }
                }
                await group.next()
                group.cancelAll()
            }
            lockSession.wakeup = nil
        }
        try Task.checkCancellation()
    }

    private func performLock(_ plan: TailnetLockPlan, over connection: ControlConnection) async {
        do {
            switch plan {
            case .nothing:
                return
            case .bootstrap:
                try await bootstrapLock(over: connection)
                try await synchronizeLock(over: connection)
            case .synchronize:
                try await synchronizeLock(over: connection)
            case .verifyDisablement:
                if try await disableLockIfVerified(over: connection) { return }
                if lockAuthority?.head != lockSession.server.head {
                    try await synchronizeLock(over: connection)
                }
            }
        } catch {
            let kind = switch error {
            case let error as TKAError: "verification (\(error))"
            case ControlError.http(let status): "HTTP \(status)"
            case is LockResponseError: "response hash"
            default: "request or response body"
            }
            Self.lockLog.error(
                "tailnet lock: \(String(describing: plan), privacy: .public) failed, type: \(kind, privacy: .public)"
            )
        }
    }

    private func bootstrapLock(over connection: ControlConnection) async throws {
        let response = try await tkaBootstrap(head: nil, over: connection)
        let authority = try Authority(bootstrappingWith: AUM(decoding: response.genesisAUM))
        lockAuthority = authority
        saveLock(authority)
        Self.lockLog.info("tailnet lock: bootstrapped")
    }

    private func synchronizeLock(over connection: ControlConnection) async throws {
        guard var authority = lockAuthority else { return }
        let offer = authority.syncOffer()
        let nodeKey = try registeredNodeKey()
        let response: TKASyncOfferResponse = try await tkaExchange(
            "/machine/tka/sync/offer",
            TKASyncOfferRequest(nodeKey: nodeKey, head: offer.head.text, ancestors: offer.ancestors.map(\.text)),
            limit: Self.maximumTKASyncOfferResponseSize,
            over: connection
        )
        let hashes = try ([response.head] + response.ancestors).map { text throws(LockResponseError) -> AUMHash in
            guard let hash = AUMHash(text: text) else { throw .unreadableHash }
            return hash
        }
        let serverOffer = SyncOffer(head: hashes[0], ancestors: Array(hashes.dropFirst()))
        guard serverOffer.head != offer.head else {
            isLockStateDiverged = false
            return
        }

        let unknownToServer: [AUM]
        do {
            unknownToServer = try authority.missingAUMs(for: serverOffer)
            isLockStateDiverged = false
        } catch {
            if error == .noIntersection { isLockStateDiverged = true }
            throw error
        }
        if !response.missingAUMs.isEmpty {
            let updates = try response.missingAUMs.map { bytes throws(TKAError) in try AUM(decoding: bytes) }
            try authority.inform(updates)
            lockAuthority = authority
            saveLock(authority)
            Self.lockLog.info(
                "tailnet lock: accepted \(updates.count, privacy: .public) AUMs (\(authority.aums.count, privacy: .public) held)")
        }
        let sent: TKASyncSendResponse = try await tkaExchange(
            "/machine/tka/sync/send",
            TKASyncSendRequest(nodeKey: nodeKey, head: authority.head.text, missingAUMs: unknownToServer.map { $0.serialized() }),
            limit: Self.maximumTKAResponseSize,
            over: connection
        )
        guard let serverHead = AUMHash(text: sent.head) else { throw LockResponseError.unreadableHash }
        if serverHead != authority.head {
            Self.lockLog.notice("tailnet lock: head still differs from the server's after sync")
        }
    }

    private func disableLockIfVerified(over connection: ControlConnection) async throws -> Bool {
        guard let authority = lockAuthority else { return true }
        let response = try await tkaBootstrap(head: authority.head, over: connection)
        guard isValidDisablement(response.disablementSecret, for: authority) else {
            Self.lockLog.notice("tailnet lock: disablement secret did not match, keeping the lock enabled")
            return false
        }
        lockAuthority = nil
        isLockStateDiverged = false
        do {
            try lockStore.remove()
        } catch {
            Self.lockLog.error("tailnet lock: could not delete the state file")
        }
        return true
    }

    static let maximumRejectedDisablementCount = 8

    private func isValidDisablement(_ secret: [UInt8], for authority: Authority) -> Bool {
        let digest = BLAKE2s.hash(secret)
        var rejected = rejectedDisablements?.head == authority.head ? rejectedDisablements?.secretDigests ?? [] : []
        if rejected.contains(where: { constantTimeEqual($0, digest) }) { return false }
        disablementDerivationCount += 1
        guard !authority.isValidDisablement(secret: secret) else {
            rejectedDisablements = nil
            return true
        }
        rejected.append(digest)
        rejectedDisablements = (authority.head, Array(rejected.suffix(Self.maximumRejectedDisablementCount)))
        return false
    }

    private func saveLock(_ authority: Authority) {
        do {
            try lockStore.save(authority)
        } catch {
            Self.lockLog.error("tailnet lock: could not save state")
        }
    }

    private func announceLockHead() {
        guard lockHeadText != sentTKAHead, !isStatusChangeQueued, let signals else { return }
        isStatusChangeQueued = true
        signals.yield(.statusChanged)
    }

    func tkaBootstrap(head: AUMHash?, over connection: ControlConnection) async throws(ControlError) -> TKABootstrapResponse {
        let request = TKABootstrapRequest(nodeKey: try registeredNodeKey(), head: head?.text ?? "")
        return try await tkaExchange("/machine/tka/bootstrap", request, limit: Self.maximumTKAResponseSize, over: connection)
    }

    private func registeredNodeKey() throws(ControlError) -> NodePublicKey {
        guard let nodeKey = nodePublicKey else { throw .connection("Cannot send a TKA request before registration") }
        return nodeKey
    }

    private func tkaExchange<Body: Encodable & Sendable, Response: Decodable & Sendable>(
        _ path: String, _ body: Body, limit: Int, over connection: ControlConnection
    ) async throws(ControlError) -> Response {
        let request = HTTP2ClientConnection.Request(method: "GET", path: path, authority: connection.authority)
        return try await withControlTimeout(timeouts.tkaRequest, name: "TKA request") {
            try await connection.jsonExchange(to: request, body: body, limit: limit, label: "TKA")
        }
    }
}
