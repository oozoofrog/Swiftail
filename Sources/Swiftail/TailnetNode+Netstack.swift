import Foundation
import SwiftailBase
import SwiftailControl
import SwiftailEngine
import SwiftailNetstack

extension TailnetNode {
    func startNetstack() {
        guard case .inProcess = device else { return }
        closeDroppedListeners()
        netstack = Netstack(stack: TCPStack(isnSecret: .random(count: 32), now: .now))
        for token in listenerRecords.keys.sorted() {
            guard let port = listenerRecords[token]?.port else { continue }
            do throws(TCPStack.ListenError) {
                listenerRecords[token]?.stackID = try netstack?.stack.listen(on: port)
            } catch {
                listenerRecords.removeValue(forKey: token)?.waiter?.finish()
            }
        }
    }

    func stopNetstack() {
        let now = ContinuousClock.now
        for token in listenerRecords.keys.sorted() { closeListener(token, at: now) }
        if let ids = netstack?.connections.keys.sorted(by: { $0.rawValue < $1.rawValue }) {
            for id in ids { process(netstack?.stack.abort(id, at: now) ?? [], at: now) }
            process(netstack?.stack.abortAll() ?? [], at: now)
            netstack?.connections.values.forEach { $0.finishWaiters() }
            netstack = nil
        }
        handleReleases.finish()
    }

    func closeDroppedListeners() {
        for token in listenerRecords.keys.sorted() where listenerRecords[token]?.handle == nil {
            closeListener(token)
        }
    }

    func releaseHandles() async {
        for await release in handleReleases.stream {
            switch release {
            case let .connection(id): closeConnection(id, aborting: true)
            case let .listener(token): closeListener(token)
            }
        }
    }

    func deliverToNetstack(_ ipPacket: [UInt8]) {
        guard netstack != nil, inProcessLoss?.dropsNext() != true else { return }
        netstack?.inbox.append(ipPacket)
        netstack?.needsSettling = true
    }

    func runStack(_ body: (inout TCPStack, ContinuousClock.Instant) -> [TCPStack.Output]) {
        let now = ContinuousClock.now
        process(netstack.map { _ in body(&netstack!.stack, now) } ?? [], at: now)
    }

    func process(_ outputs: [TCPStack.Output], at now: ContinuousClock.Instant) {
        guard netstack != nil else { return }
        beginProcessing()
        netstack?.needsSettling = true
        handle(outputs, at: now)
        endProcessing(at: now)
    }

    func settleNetstack(at now: ContinuousClock.Instant) {
        guard netstack?.needsSettling == true else { return }
        repeat {
            while let batch = netstack?.inbox, !batch.isEmpty {
                netstack?.inbox = []
                for packet in batch { handle(netstack?.stack.receive(packet, at: now) ?? [], at: now) }
            }
            handle(netstack?.stack.advance(to: now) ?? [], at: now)
        } while netstack?.inbox.isEmpty == false
        netstack?.needsSettling = false
    }

    private func handle(_ outputs: [TCPStack.Output], at now: ContinuousClock.Instant) {
        for output in outputs {
            switch output {
            case let .ipPacket(bytes):
                guard inProcessLoss?.dropsNext() != true else { continue }
                process(engine?.send(bytes, at: now) ?? [], at: now)
            case let .event(event):
                dispatch(event, at: now)
            case let .dropped(.limitReached(limit)):
                countLimitDrop(limit)
            case .dropped:
                break
            case let .releasedConnectionClosed(reason, statistics):
                logClose(reason, statistics, afterRelease: true, at: now)
            }
        }
    }

    private func dispatch(_ event: TCPStack.Event, at now: ContinuousClock.Instant) {
        switch event {
        case let .established(id):
            netstack?.connections[id]?.isEstablished = true
            wakeWriter(id)
        case let .acceptable(listenerID):
            for (token, record) in listenerRecords where record.stackID == listenerID {
                listenerRecords[token]?.waiter?.finish()
            }
        case let .readable(id), let .endOfStream(id):
            wakeReader(id)
        case let .writable(id):
            wakeWriter(id)
        case let .closed(id, reason, statistics):
            let isHeld = netstack?.connections[id] != nil
            if isHeld {
                netstack?.connections[id]?.closeReason = reason
                wakeReader(id)
                wakeWriter(id)
            }
            logClose(reason, statistics, afterRelease: !isHeld, at: now)
        }
    }

    private func logClose(
        _ reason: TCPStack.CloseReason, _ statistics: TCPConnection.Statistics, afterRelease: Bool,
        at now: ContinuousClock.Instant
    ) {
        Self.log.info("\(statistics.closeLogLine(reason: reason, closedAt: now, afterRelease: afterRelease), privacy: .public)")
    }

    func wakeReader(_ id: TCPStack.ConnectionID) {
        netstack?.connections[id]?.hasReadEvent = true
        netstack?.connections[id]?.readWaiter?.finish()
    }

    func wakeWriter(_ id: TCPStack.ConnectionID) {
        netstack?.connections[id]?.hasWriteEvent = true
        netstack?.connections[id]?.writeWaiter?.finish()
    }

    private func countLimitDrop(_ limit: TCPStack.Limit) {
        netstack?.limitDropCount += 1
        let count = netstack?.limitDropCount ?? 0
        guard count & (count - 1) == 0 else { return }
        Self.log.notice("Dropped SYN at limit: \(limit.rawValue, privacy: .public), \(count, privacy: .public) total")
    }

    func suspend(storingIn update: (Wakeup?) -> Void) async {
        let (wakeups, wakeup) = AsyncStream.makeStream(of: Void.self)
        update(wakeup)
        defer { update(nil) }
        for await _ in wakeups {}
    }

    func updateAddressOwners(for netmap: Netmap) {
        addressOwners = engine?.addressOwners ?? EnginePeer.addressOwners(in: netmap, at: Date())
        guard netstack != nil else { return }
        let owners = addressOwners.mapValues(\.key)
        let previous = netstack?.addressOwners ?? [:]
        netstack?.addressOwners = owners
        netstack?.stack.setRemoteAddressGroups(addressOwners.mapValues { Int(truncatingIfNeeded: $0.id) })

        let localAddresses = netmap.selfNode.addresses.filter(\.isSingleAddress).map(\.address)
        var outputs = netstack?.stack.setLocalAddresses(localAddresses) ?? []
        let lost = previous.filter { owners[$0.key] != $0.value }.keys
        for address in lost.sorted(by: { $0.bytes.lexicographicallyPrecedes($1.bytes) }) {
            outputs += netstack?.stack.removeConnections(toRemoteAddress: address) ?? []
        }
        process(outputs, at: .now)
    }

    package func setInProcessLoss(rate: Double, seed: UInt64) {
        let clamped = rate.isNaN ? 0 : min(max(rate, 0), 1)
        inProcessLoss = clamped > 0 ? PacketLoss(rate: clamped, generator: SplitMix64(seed: seed)) : nil
    }
}

enum HandleRelease: Sendable {
    case connection(TCPStack.ConnectionID)
    case listener(UInt64)
}

typealias Wakeup = AsyncStream<Void>.Continuation

struct Netstack: Sendable {
    var stack: TCPStack
    var addressOwners: [IPAddress: NodePublicKey] = [:]
    var connections: [TCPStack.ConnectionID: ConnectionRecord] = [:]
    var inbox: [[UInt8]] = []
    var needsSettling = false
    var limitDropCount = 0
}

struct ConnectionRecord: Sendable {
    var readWaiter: Wakeup?
    var writeWaiter: Wakeup?
    var hasReadEvent = false
    var hasWriteEvent = false
    var isEstablished = false
    var hasFinishedWriting = false
    var closeReason: TCPStack.CloseReason?

    func finishWaiters() {
        readWaiter?.finish()
        writeWaiter?.finish()
    }
}

struct ListenerRecord: Sendable {
    let port: UInt16
    weak var handle: TailnetListener?
    var stackID: TCPStack.ListenerID?
    var waiter: Wakeup?
}

struct PacketLoss: Sendable {
    let rate: Double
    var generator: SplitMix64

    mutating func dropsNext() -> Bool { Double.random(in: 0..<1, using: &generator) < rate }
}

struct SplitMix64: RandomNumberGenerator, Sendable {
    private var state: UInt64
    init(seed: UInt64) { state = seed }

    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}

extension ConnectionError {
    init?(closedBy reason: TCPStack.CloseReason) {
        switch reason {
        case .finished: return nil
        case .reset: self = .reset
        case .refused: self = .refused
        case .timedOut: self = .timedOut
        case .aborted: self = .closed
        case .peerRemoved: self = .peerRemoved
        }
    }
}

extension TCPConnection.Statistics {
    func closeLogLine(
        reason: TCPStack.CloseReason, closedAt now: ContinuousClock.Instant, afterRelease: Bool
    ) -> String {
        let lifetime = Int((now - openedAt) / .milliseconds(1))
        return "Connection ended: \(reason.rawValue), lifetime \(lifetime)ms, sent \(sentBytes)B, retransmitted \(retransmittedBytes)B, "
            + "RTO \(retransmissionTimeouts), fast retransmits \(fastRetransmits), "
            + "partial ACK retransmits \(partialAcknowledgmentRetransmits), duplicate ACKs \(duplicateAcknowledgments), "
            + "ACKs with SACK \(acknowledgmentsWithSACK), SACK negotiated \(sackPermitted), "
            + "peak cwnd \(maximumCongestionWindow)B, ssthresh reductions \(slowStartThresholdReductions), "
            + "SACK-excluded duplicate ACKs \(sackExcludedDuplicateAcknowledgments), "
            + "RTO in recovery \(retransmissionTimeoutsDuringRecovery), RTO repeated \(retransmissionTimeoutsRepeated), RTO at tail \(retransmissionTimeoutsAtTail), "
            + "RTO after duplicate ACKs \(retransmissionTimeoutsWithDuplicateAcks)"
            + (afterRelease ? ", closed after release" : "")
    }
}
