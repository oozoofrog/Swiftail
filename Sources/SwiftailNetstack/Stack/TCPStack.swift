import SwiftailBase

package struct TCPStack: Sendable {
    package struct ConnectionID: Hashable, Sendable {
        package let rawValue: UInt64
    }

    package struct ListenerID: Hashable, Sendable {
        package let rawValue: UInt64
    }

    package enum Output: Sendable, Equatable {
        case ipPacket([UInt8])
        case event(Event)
        case dropped(Drop)
        case releasedConnectionClosed(CloseReason, TCPConnection.Statistics)
    }

    package enum Event: Sendable, Equatable {
        case established(ConnectionID)
        case acceptable(ListenerID)
        case readable(ConnectionID)
        case writable(ConnectionID)
        case endOfStream(ConnectionID)
        case closed(ConnectionID, CloseReason, TCPConnection.Statistics)
    }

    package enum CloseReason: String, Sendable, Equatable {
        case finished, reset, refused, timedOut, aborted, peerRemoved

        init(_ reason: TCPConnection.CloseReason) {
            switch reason {
            case .finished: self = .finished
            case .reset: self = .reset
            case .refused: self = .refused
            case .timedOut: self = .timedOut
            case .aborted: self = .aborted
            }
        }
    }

    package enum Drop: Sendable, Equatable {
        case notTCP, malformed, badChecksum, notForUs
        case limitReached(Limit)
    }

    package enum Limit: String, Sendable, Equatable {
        case halfOpenConnections, halfOpenConnectionsPerAddress
        case acceptQueue, acceptQueueShare
        case connections, connectionsPerAddress, timeWaitRecords
    }

    package enum ListenError: Error, Sendable, Equatable {
        case addressInUse, limitReached
    }

    package enum ConnectError: Error, Sendable, Equatable {
        case noLocalAddress, limitReached
    }

    static let maximumListeners = 16
    static let maximumHalfOpenConnections = 64
    static let maximumHalfOpenConnectionsPerAddress = 16
    static let maximumAcceptQueueLength = 32
    static let maximumAcceptQueueShare = maximumAcceptQueueLength / 2
    static let maximumConnections = 256
    static let maximumConnectionsPerAddress = 64
    static let maximumTimeWaitRecords = 1_024
    static let maximumTimeWaitRecordsPerAddress = 64
    static let ephemeralPorts: ClosedRange<UInt16> = 49_152...65_535

    package internal(set) var localAddresses: [IPAddress] = []
    var connections: [ConnectionID: ConnectionEntry] = [:]
    private(set) var connectionCountByAddress: [IPAddress: Int] = [:]
    private(set) var remoteAddressGroups: [IPAddress: [IPAddress]] = [:]
    var connectionsByTuple: [FourTuple: ConnectionID] = [:]
    var connectionDeadlines: [ConnectionID: ContinuousClock.Instant] = [:]
    private(set) var timeWaitRecords: [FourTuple: TimeWaitRecord] = [:]
    private(set) var timeWaitTuplesByAddress: [IPAddress: [FourTuple]] = [:]
    private(set) var earliestTimeWaitDeadline: ContinuousClock.Instant?
    var listeners: [ListenerID: Listener] = [:]
    var listenersByPort: [UInt16: ListenerID] = [:]
    var halfOpenCount = 0
    var halfOpenCountByAddress: [IPAddress: Int] = [:]
    var nextIdentifier: UInt64 = 1
    var nextEphemeralPort = TCPStack.ephemeralPorts.lowerBound
    let initialSequenceNumbers: InitialSequenceNumberGenerator

    package init(isnSecret: [UInt8], now: ContinuousClock.Instant) {
        initialSequenceNumbers = InitialSequenceNumberGenerator(secret: isnSecret, origin: now)
    }

    package func connection(_ id: ConnectionID) -> TCPConnection? {
        connections[id]?.connection
    }

    package var nextDeadline: ContinuousClock.Instant? {
        connectionDeadlines.values.reduce(earliestTimeWaitDeadline) { $0.earlier($1) }
    }

    package mutating func advance(to now: ContinuousClock.Instant) -> [Output] {
        expireTimeWaitRecords(at: now)
        let due = connectionDeadlines.compactMap { id, deadline in
            deadline <= now ? (deadline: deadline, id: id) : nil
        }.sorted { ($0.deadline, $0.id.rawValue) < ($1.deadline, $1.id.rawValue) }

        var outputs: [Output] = []
        for (_, id) in due {
            step(id, at: now, into: &outputs) { $0.advance(to: now) }
        }
        return outputs
    }
}

extension TCPStack {
    mutating func insertConnection(_ entry: ConnectionEntry) -> ConnectionID {
        let id = ConnectionID(rawValue: nextRawID())
        connections[id] = entry
        connectionsByTuple[entry.tuple] = id
        connectionCountByAddress[entry.connection.remoteEndpoint.address, default: 0] += 1
        return id
    }

    mutating func removeConnection(_ id: ConnectionID) {
        guard let entry = connections.removeValue(forKey: id) else { return }
        connectionDeadlines[id] = nil
        if connectionsByTuple[entry.tuple] == id { connectionsByTuple[entry.tuple] = nil }
        let address = entry.connection.remoteEndpoint.address
        let remaining = connectionCountByAddress[address, default: 1] - 1
        connectionCountByAddress[address] = remaining > 0 ? remaining : nil
        switch entry.role {
        case .halfOpen(let listenerID): leaveHalfOpen(address, listener: listenerID)
        case .queued(let listenerID): listeners[listenerID]?.queue.removeAll { $0 == id }
        case .application, .released: break
        }
    }

    func isConnectionLimitReached(for address: IPAddress) -> Bool {
        addressesSharingLimits(with: address).reduce(0) { $0 + connectionCountByAddress[$1, default: 0] } >= Self.maximumConnectionsPerAddress
    }

    package mutating func setRemoteAddressGroups(_ groups: [IPAddress: Int]) {
        var members: [Int: [IPAddress]] = [:]
        for (address, group) in groups { members[group, default: []].append(address) }
        remoteAddressGroups = [:]
        for addresses in members.values where addresses.count > 1 {
            let sorted = addresses.sorted { $0.bytes.lexicographicallyPrecedes($1.bytes) }
            for address in sorted { remoteAddressGroups[address] = sorted }
        }
    }

    func addressesSharingLimits(with address: IPAddress) -> [IPAddress] {
        remoteAddressGroups[address] ?? [address]
    }
}

extension TCPStack {
    mutating func addTimeWaitRecord(_ record: TimeWaitRecord, for tuple: FourTuple) {
        let address = tuple.remote.address
        let tupleLists = addressesSharingLimits(with: address).compactMap { timeWaitTuplesByAddress[$0] }
        if tupleLists.reduce(0, { $0 + $1.count }) >= Self.maximumTimeWaitRecordsPerAddress {
            var oldest: (tuple: FourTuple, lifetimeEnd: ContinuousClock.Instant)?
            for tuples in tupleLists {
                guard let first = tuples.first, let lifetimeEnd = timeWaitRecords[first]?.lifetimeEnd else { continue }
                if oldest.map({ lifetimeEnd < $0.lifetimeEnd }) ?? true { oldest = (first, lifetimeEnd) }
            }
            if oldest.flatMap({ forgetTimeWaitRecord($0.tuple) })?.deadline == earliestTimeWaitDeadline {
                earliestTimeWaitDeadline = timeWaitRecords.values.lazy.map(\.deadline).min()
            }
        }
        timeWaitRecords[tuple] = record
        timeWaitTuplesByAddress[address, default: []].append(tuple)
        earliestTimeWaitDeadline = earliestTimeWaitDeadline.earlier(record.deadline)
    }

    mutating func replyInTimeWait(
        to segment: TCPSegment, for tuple: FourTuple, at now: ContinuousClock.Instant
    ) -> TCPSegment? {
        guard let index = timeWaitRecords.index(forKey: tuple) else { return nil }
        let previousDeadline = timeWaitRecords.values[index].deadline
        let reply = timeWaitRecords.values[index].reply(to: segment, at: now)
        if timeWaitRecords.values[index].deadline != previousDeadline, previousDeadline == earliestTimeWaitDeadline {
            earliestTimeWaitDeadline = timeWaitRecords.values.lazy.map(\.deadline).min()
        }
        return reply
    }

    mutating func expireTimeWaitRecords(at now: ContinuousClock.Instant) {
        guard let earliest = earliestTimeWaitDeadline, earliest <= now else { return }
        for tuple in timeWaitRecords.compactMap({ $0.value.deadline <= now ? $0.key : nil }) {
            forgetTimeWaitRecord(tuple)
        }
        earliestTimeWaitDeadline = timeWaitRecords.values.lazy.map(\.deadline).min()
    }

    @discardableResult
    private mutating func forgetTimeWaitRecord(_ tuple: FourTuple) -> TimeWaitRecord? {
        guard let record = timeWaitRecords.removeValue(forKey: tuple) else { return nil }
        let address = tuple.remote.address
        timeWaitTuplesByAddress[address]?.removeAll { $0 == tuple }
        if timeWaitTuplesByAddress[address]?.isEmpty == true { timeWaitTuplesByAddress[address] = nil }
        return record
    }
}

struct TimeWaitRecord: Sendable, Equatable {
    var sendNext: SequenceNumber
    var receiveNext: SequenceNumber
    var deadline: ContinuousClock.Instant
    let lifetimeEnd: ContinuousClock.Instant

    mutating func reply(to segment: TCPSegment, at now: ContinuousClock.Instant) -> TCPSegment? {
        if segment.flags.contains(.rst) { return nil }
        if segment.isRetransmittedFin(before: receiveNext) {
            deadline = min(now + TCPConnection.timeWaitDuration, lifetimeEnd)
        } else if segment.sequenceLength == 0 {
            return nil
        }
        return TCPSegment(
            source: segment.destination, destination: segment.source, sequenceNumber: sendNext,
            acknowledgmentNumber: receiveNext, flags: [.ack])
    }
}

struct FourTuple: Hashable, Sendable {
    var local: IPEndpoint
    var remote: IPEndpoint
}

struct Listener: Sendable {
    let port: UInt16
    var queue: [TCPStack.ConnectionID] = []
    var halfOpenCount = 0
}

struct ConnectionEntry: Sendable {
    enum Role: Sendable, Equatable {
        case halfOpen(TCPStack.ListenerID)
        case queued(TCPStack.ListenerID)
        case application
        case released
    }

    var connection: TCPConnection
    var role: Role
    var hasReportedClose = false
    var isDetached = false

    var tuple: FourTuple { FourTuple(local: connection.localEndpoint, remote: connection.remoteEndpoint) }
}
