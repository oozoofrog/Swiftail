import SwiftailBase

extension TCPStack {
    package mutating func receive(_ ipPacket: [UInt8], at now: ContinuousClock.Instant) -> [Output] {
        let segment: TCPSegment
        do {
            segment = try TCPSegment(parsingIPPacket: ipPacket)
        } catch {
            switch error {
            case .notTCP: return [.dropped(.notTCP)]
            case .malformed: return [.dropped(.malformed)]
            case .badChecksum: return [.dropped(.badChecksum)]
            }
        }
        guard localAddresses.contains(segment.destination.address) else { return [.dropped(.notForUs)] }

        var outputs: [Output] = []
        let tuple = FourTuple(local: segment.destination, remote: segment.source)
        if let id = connectionsByTuple[tuple] {
            step(id, at: now, into: &outputs) { $0.receive(segment, at: now) }
        } else if timeWaitRecords[tuple] != nil {
            if let reply = replyInTimeWait(to: segment, for: tuple, at: now) { append(reply, to: &outputs) }
        } else if let listenerID = listenersByPort[segment.destination.port] {
            receiveInListen(segment, listener: listenerID, at: now, into: &outputs)
        } else if let reset = TCPSegment.reset(answering: segment) {
            append(reset, to: &outputs)
        }
        return outputs
    }

    private mutating func receiveInListen(
        _ segment: TCPSegment, listener listenerID: ListenerID, at now: ContinuousClock.Instant,
        into outputs: inout [Output]
    ) {
        let flags = segment.flags
        guard flags.contains(.syn), !flags.contains(.ack), !flags.contains(.rst), let listener = listeners[listenerID] else {
            if let reset = TCPSegment.reset(answering: segment) { append(reset, to: &outputs) }
            return
        }

        let remoteAddress = segment.source.address
        let peerAddresses = addressesSharingLimits(with: remoteAddress)
        let exceeded: Limit? =
            if connections.count >= Self.maximumConnections { .connections }
            else if isConnectionLimitReached(for: remoteAddress) { .connectionsPerAddress }
            else if timeWaitRecords.count >= Self.maximumTimeWaitRecords { .timeWaitRecords }
            else if halfOpenCount >= Self.maximumHalfOpenConnections { .halfOpenConnections }
            else if peerAddresses.reduce(0, { $0 + halfOpenCountByAddress[$1, default: 0] }) >= Self.maximumHalfOpenConnectionsPerAddress { .halfOpenConnectionsPerAddress }
            else if listener.queue.count + listener.halfOpenCount >= Self.maximumAcceptQueueLength { .acceptQueue }
            else if pendingConnectionCount(of: listenerID, from: peerAddresses) >= Self.maximumAcceptQueueShare { .acceptQueueShare }
            else { nil }
        if let exceeded {
            outputs.append(.dropped(.limitReached(exceeded)))
            return
        }

        let initialSequenceNumber = initialSequenceNumbers.initialSequenceNumber(
            local: segment.destination, remote: segment.source, at: now)
        let opened: (connection: TCPConnection, outputs: [TCPConnection.Output])
        do {
            opened = try TCPConnection.accept(
                segment, initialSequenceNumber: initialSequenceNumber,
                receiveWindowLimit: TCPConnection.unacceptedReceiveWindow, at: now)
        } catch {
            if case .unacceptableMaximumSegmentSize(let reset) = error { append(reset, to: &outputs) }
            return
        }

        let id = insertConnection(ConnectionEntry(connection: opened.connection, role: .halfOpen(listenerID)))
        halfOpenCount += 1
        halfOpenCountByAddress[remoteAddress, default: 0] += 1
        listeners[listenerID]?.halfOpenCount += 1
        process(opened.outputs, of: id, at: now, into: &outputs)
    }

    private func pendingConnectionCount(of listenerID: ListenerID, from addresses: [IPAddress]) -> Int {
        connections.values.lazy.filter { entry in
            (entry.role == .halfOpen(listenerID) || entry.role == .queued(listenerID))
                && addresses.contains(entry.connection.remoteEndpoint.address)
        }.count
    }
}
