import SwiftailBase

extension TCPStack {
    mutating func step(
        _ id: ConnectionID, at now: ContinuousClock.Instant, into outputs: inout [Output],
        _ body: (inout TCPConnection) -> [TCPConnection.Output]
    ) {
        guard let index = connections.index(forKey: id) else { return }
        let connectionOutputs = body(&connections.values[index].connection)
        process(connectionOutputs, of: id, at: now, into: &outputs)
    }

    mutating func step<Result>(
        _ id: ConnectionID, at now: ContinuousClock.Instant, into outputs: inout [Output],
        _ body: (inout TCPConnection) -> (Result, [TCPConnection.Output])
    ) -> Result? {
        guard let index = connections.index(forKey: id) else { return nil }
        let (result, connectionOutputs) = body(&connections.values[index].connection)
        process(connectionOutputs, of: id, at: now, into: &outputs)
        return result
    }

    mutating func abortAndRemove(_ id: ConnectionID, into outputs: inout [Output]) {
        guard let index = connections.index(forKey: id) else { return }
        for case .segment(let segment) in connections.values[index].connection.abort() {
            append(segment, to: &outputs)
        }
        removeConnection(id)
    }

    mutating func process(
        _ connectionOutputs: [TCPConnection.Output], of id: ConnectionID, at now: ContinuousClock.Instant,
        into outputs: inout [Output]
    ) {
        for output in connectionOutputs {
            switch output {
            case .segment(let segment): append(segment, to: &outputs)
            case .event(let event): report(event, of: id, into: &outputs)
            }
        }
        settle(id, at: now, into: &outputs)
    }

    func append(_ segment: TCPSegment, to outputs: inout [Output]) {
        if let packet = segment.ipPacket() { outputs.append(.ipPacket(packet)) }
    }

    private mutating func report(_ event: TCPConnection.Event, of id: ConnectionID, into outputs: inout [Output]) {
        if case .closed(let reason) = event {
            reportClose(CloseReason(reason), of: id, into: &outputs)
            return
        }
        guard let index = connections.index(forKey: id),
            connections.values[index].role == .application, !connections.values[index].hasReportedClose
        else { return }
        switch event {
        case .established: outputs.append(.event(.established(id)))
        case .readable: outputs.append(.event(.readable(id)))
        case .writable: outputs.append(.event(.writable(id)))
        case .endOfStream: outputs.append(.event(.endOfStream(id)))
        case .closed: break
        }
    }

    private mutating func reportClose(_ reason: CloseReason, of id: ConnectionID, into outputs: inout [Output]) {
        guard let index = connections.index(forKey: id), !connections.values[index].hasReportedClose else { return }
        let statistics = connections.values[index].connection.statistics
        switch connections.values[index].role {
        case .application: outputs.append(.event(.closed(id, reason, statistics)))
        case .released: outputs.append(.releasedConnectionClosed(reason, statistics))
        case .halfOpen, .queued: return
        }
        connections.values[index].hasReportedClose = true
    }

    private mutating func settle(_ id: ConnectionID, at now: ContinuousClock.Instant, into outputs: inout [Output]) {
        guard let index = connections.index(forKey: id), !connections.values[index].isDetached else { return }
        let state = connections.values[index].connection.state
        let role = connections.values[index].role

        if case .halfOpen(let listenerID) = role, state != .synReceived, state != .closed {
            leaveHalfOpen(connections.values[index].connection.remoteEndpoint.address, listener: listenerID)
            connections.values[index].role = .queued(listenerID)
            listeners[listenerID]?.queue.append(id)
            outputs.append(.event(.acceptable(listenerID)))
        }

        switch state {
        case .closed:
            finish(id)
        case .timeWait:
            reportClose(.finished, of: id, into: &outputs)
            let connection = connections.values[index].connection
            if connection.timers[.acknowledgment] == nil, timeWaitRecords.count < Self.maximumTimeWaitRecords {
                addTimeWaitRecord(
                    TimeWaitRecord(
                        sendNext: connection.sendNext, receiveNext: connection.receiveNext,
                        deadline: connection.timers[.timeWait] ?? now + TCPConnection.timeWaitDuration,
                        lifetimeEnd: (connection.timeWaitEnteredAt ?? now) + TCPConnection.maximumTimeWaitLifetime),
                    for: connections.values[index].tuple)
                finish(id)
            } else {
                connectionDeadlines[id] = connection.nextDeadline
            }
        default:
            connectionDeadlines[id] = connections.values[index].connection.nextDeadline
        }
    }

    private mutating func finish(_ id: ConnectionID) {
        guard let index = connections.index(forKey: id) else { return }
        if connections.values[index].role == .application, connections.values[index].connection.readableByteCount > 0 {
            connections.values[index].isDetached = true
            connectionsByTuple[connections.values[index].tuple] = nil
            connectionDeadlines[id] = nil
        } else {
            removeConnection(id)
        }
    }

    mutating func discard(_ id: ConnectionID, reason: CloseReason, into outputs: inout [Output]) {
        reportClose(reason, of: id, into: &outputs)
        removeConnection(id)
    }

    mutating func leaveHalfOpen(_ remoteAddress: IPAddress, listener listenerID: ListenerID) {
        halfOpenCount -= 1
        let remaining = halfOpenCountByAddress[remoteAddress, default: 1] - 1
        halfOpenCountByAddress[remoteAddress] = remaining > 0 ? remaining : nil
        listeners[listenerID]?.halfOpenCount -= 1
    }

    mutating func makeConnectionID() -> ConnectionID {
        ConnectionID(rawValue: nextRawID())
    }

    mutating func makeListenerID() -> ListenerID {
        ListenerID(rawValue: nextRawID())
    }

    mutating func nextRawID() -> UInt64 {
        defer { nextIdentifier &+= 1 }
        return nextIdentifier
    }
}
