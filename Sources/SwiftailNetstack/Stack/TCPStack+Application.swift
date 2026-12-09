import SwiftailBase

extension TCPStack {
    package mutating func listen(on port: UInt16) throws(ListenError) -> ListenerID {
        guard listenersByPort[port] == nil else { throw .addressInUse }
        guard listeners.count < Self.maximumListeners else { throw .limitReached }
        let id = ListenerID(rawValue: nextRawID())
        listeners[id] = Listener(port: port)
        listenersByPort[port] = id
        return id
    }

    package mutating func stopListening(_ id: ListenerID) -> [Output] {
        guard let listener = listeners.removeValue(forKey: id) else { return [] }
        listenersByPort[listener.port] = nil
        var outputs: [Output] = []
        for connectionID in listener.queue {
            abortAndRemove(connectionID, into: &outputs)
        }
        for connectionID in connections.compactMap({ $0.value.role == .halfOpen(id) ? $0.key : nil }).sorted(by: { $0.rawValue < $1.rawValue }) {
            removeConnection(connectionID)
        }
        return outputs
    }

    package mutating func accept(
        from listenerID: ListenerID, at now: ContinuousClock.Instant
    ) -> (connection: ConnectionID, outputs: [Output])? {
        guard let index = listeners.index(forKey: listenerID), !listeners.values[index].queue.isEmpty else { return nil }
        let id = listeners.values[index].queue.removeFirst()
        connections[id]?.role = .application
        var outputs: [Output] = []
        step(id, at: now, into: &outputs) { $0.openReceiveWindow(at: now) }
        return (id, outputs)
    }

    package mutating func connect(
        to remote: IPEndpoint, at now: ContinuousClock.Instant
    ) throws(ConnectError) -> (connection: ConnectionID, outputs: [Output]) {
        guard let localAddress = localAddresses.first(where: { $0.isIPv4 == remote.address.isIPv4 }) else {
            throw .noLocalAddress
        }
        guard connections.count < Self.maximumConnections, !isConnectionLimitReached(for: remote.address),
            timeWaitRecords.count < Self.maximumTimeWaitRecords,
            let local = freeLocalEndpoint(address: localAddress, remote: remote)
        else { throw .limitReached }

        let initialSequenceNumber = initialSequenceNumbers.initialSequenceNumber(local: local, remote: remote, at: now)
        let opened = TCPConnection.connect(
            from: local, to: remote, initialSequenceNumber: initialSequenceNumber, at: now)
        let id = insertConnection(ConnectionEntry(connection: opened.connection, role: .application))
        var outputs: [Output] = []
        process(opened.outputs, of: id, at: now, into: &outputs)
        return (id, outputs)
    }

    private mutating func freeLocalEndpoint(address: IPAddress, remote: IPEndpoint) -> IPEndpoint? {
        let range = Self.ephemeralPorts
        for _ in range {
            let port = nextEphemeralPort
            nextEphemeralPort = port == range.upperBound ? range.lowerBound : port + 1
            let tuple = FourTuple(local: IPEndpoint(address: address, port: port), remote: remote)
            if connectionsByTuple[tuple] == nil, timeWaitRecords[tuple] == nil { return tuple.local }
        }
        return nil
    }

    package mutating func write(
        _ bytes: ArraySlice<UInt8>, to id: ConnectionID, at now: ContinuousClock.Instant
    ) -> (accepted: Int, outputs: [Output]) {
        guard isLive(id) else { return (0, []) }
        var outputs: [Output] = []
        let accepted = step(id, at: now, into: &outputs) { $0.write(bytes, at: now) } ?? 0
        return (accepted, outputs)
    }

    package mutating func read(
        upTo maximumLength: Int, from id: ConnectionID, at now: ContinuousClock.Instant
    ) -> (bytes: [UInt8], outputs: [Output]) {
        guard let index = connections.index(forKey: id), connections.values[index].role == .application else { return ([], []) }
        if connections.values[index].isDetached {
            return (connections.values[index].connection.receiveBuffer.read(upTo: maximumLength), [])
        }
        var outputs: [Output] = []
        let bytes = step(id, at: now, into: &outputs) { $0.read(upTo: maximumLength, at: now) } ?? []
        return (bytes, outputs)
    }

    package mutating func finishWriting(_ id: ConnectionID, at now: ContinuousClock.Instant) -> [Output] {
        guard isLive(id) else { return [] }
        var outputs: [Output] = []
        step(id, at: now, into: &outputs) { $0.finishWriting(at: now) }
        return outputs
    }

    package mutating func close(_ id: ConnectionID, at now: ContinuousClock.Instant) -> [Output] {
        release(id, at: now, aborting: false)
    }

    package mutating func abort(_ id: ConnectionID, at now: ContinuousClock.Instant) -> [Output] {
        release(id, at: now, aborting: true)
    }

    private mutating func release(_ id: ConnectionID, at now: ContinuousClock.Instant, aborting: Bool) -> [Output] {
        guard let index = connections.index(forKey: id), connections.values[index].role == .application else { return [] }
        if connections.values[index].isDetached {
            removeConnection(id)
            return []
        }
        var outputs: [Output] = []
        step(id, at: now, into: &outputs) { aborting ? $0.abort() : $0.close(at: now) }
        if !aborting { connections[id]?.role = .released }
        return outputs
    }

    package mutating func abortAll() -> [Output] {
        var outputs: [Output] = []
        for id in connections.keys.sorted(by: { $0.rawValue < $1.rawValue }) {
            abortAndRemove(id, into: &outputs)
        }
        return outputs
    }

    private func isLive(_ id: ConnectionID) -> Bool {
        guard let entry = connections[id] else { return false }
        return entry.role == .application && !entry.isDetached
    }

    package mutating func setLocalAddresses(_ addresses: [IPAddress]) -> [Output] {
        localAddresses = addresses
        return discardConnections { !addresses.contains($0.local.address) }
    }

    package mutating func removeConnections(toRemoteAddress remoteAddress: IPAddress) -> [Output] {
        discardConnections { $0.remote.address == remoteAddress }
    }

    private mutating func discardConnections(where matches: (FourTuple) -> Bool) -> [Output] {
        let doomed = connections.compactMap { !$0.value.isDetached && matches($0.value.tuple) ? $0.key : nil }
        var outputs: [Output] = []
        for id in doomed.sorted(by: { $0.rawValue < $1.rawValue }) {
            discard(id, reason: .peerRemoved, into: &outputs)
        }
        return outputs
    }
}
