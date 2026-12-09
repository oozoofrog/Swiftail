import SwiftailBase
import SwiftailNetstack

extension TailnetNode {
    static let listenerLimit = 16

    public func listen(port: UInt16) throws(ConnectionError) -> TailnetListener {
        try checkInProcessDevice(port: port)
        if hasRun, !isRunning { throw .notRunning }
        closeDroppedListeners()
        guard !listenerRecords.values.contains(where: { $0.port == port }) else { throw .addressInUse }
        guard listenerRecords.count < Self.listenerLimit else { throw .limitReached }
        var stackID: TCPStack.ListenerID?
        do throws(TCPStack.ListenError) {
            stackID = try netstack?.stack.listen(on: port)
        } catch {
            throw error == .addressInUse ? .addressInUse : .limitReached
        }
        let token = nextListenerToken
        nextListenerToken += 1
        let listener = TailnetListener(node: self, token: token, port: port)
        listenerRecords[token] = ListenerRecord(port: port, handle: listener, stackID: stackID)
        Self.log.info("Started listening: port \(port, privacy: .public)")
        return listener
    }

    func nextConnection(from token: UInt64) async -> TailnetConnection? {
        while let record = listenerRecords[token], record.waiter == nil {
            let now = ContinuousClock.now
            if let stackID = record.stackID, let accepted = netstack?.stack.accept(from: stackID, at: now) {
                let connection = adoptConnection(accepted.connection)
                process(accepted.outputs, at: now)
                if let connection {
                    Self.log.info("Accepted connection: port \(record.port, privacy: .public)")
                    return connection
                }
            }
            await suspend { listenerRecords[token]?.waiter = $0 }
            if Task.isCancelled { return nil }
        }
        return nil
    }

    func closeListener(_ token: UInt64, at now: ContinuousClock.Instant = .now) {
        guard let record = listenerRecords.removeValue(forKey: token) else { return }
        record.waiter?.finish()
        if let stackID = record.stackID {
            process(netstack?.stack.stopListening(stackID) ?? [], at: now)
        }
        Self.log.info("Stopped listening: port \(record.port, privacy: .public)")
    }

    public func connect(to host: String, port: UInt16) async throws(ConnectionError) -> TailnetConnection {
        try checkInProcessDevice(port: port)
        guard !host.isEmpty else { throw .invalidConfiguration("Host is empty") }
        guard netstack != nil, stateMachine.state == .running else { throw .notRunning }
        guard let address = lastNetmap?.address(ofHost: host),
              netstack?.addressOwners[address] != nil || netstack?.stack.localAddresses.contains(address) == true
        else { throw .unknownHost }

        let now = ContinuousClock.now
        let opened: (connection: TCPStack.ConnectionID, outputs: [TCPStack.Output])?
        do throws(TCPStack.ConnectError) {
            opened = try netstack?.stack.connect(to: IPEndpoint(address: address, port: port), at: now)
        } catch {
            throw error == .limitReached ? .limitReached : .unknownHost
        }
        guard let id = opened?.connection else { throw .notRunning }
        netstack?.connections[id] = ConnectionRecord()
        process(opened?.outputs ?? [], at: now)

        while let record = netstack?.connections[id] {
            if let reason = record.closeReason {
                netstack?.connections[id] = nil
                throw ConnectionError(closedBy: reason) ?? .closed
            }
            if record.isEstablished, let connection = adoptConnection(id) {
                Self.log.info("Connected: port \(port, privacy: .public)")
                return connection
            }
            await suspend { netstack?.connections[id]?.writeWaiter = $0 }
            if Task.isCancelled {
                if netstack?.connections.removeValue(forKey: id) != nil {
                    runStack { $0.abort(id, at: $1) }
                }
                throw .cancelled
            }
        }
        throw .notRunning
    }

    func readConnection(_ id: TCPStack.ConnectionID, upTo maximumLength: Int) async throws(ConnectionError) -> [UInt8]? {
        guard maximumLength > 0 else { throw .invalidConfiguration("Read length must be at least 1") }
        guard try usableRecord(id).readWaiter == nil else { throw .concurrentUse }
        while true {
            netstack?.connections[id]?.hasReadEvent = false
            let now = ContinuousClock.now
            let result = netstack?.stack.read(upTo: maximumLength, from: id, at: now) ?? (bytes: [], outputs: [])
            process(result.outputs, at: now)
            if !result.bytes.isEmpty { return result.bytes }

            let record = try usableRecord(id)
            if record.closeReason == .finished || netstack?.stack.connection(id)?.hasReceivedEndOfStream == true {
                return nil
            }
            guard !record.hasReadEvent else { continue }
            await suspend { netstack?.connections[id]?.readWaiter = $0 }
            if Task.isCancelled { throw .cancelled }
        }
    }

    func writeConnection(_ id: TCPStack.ConnectionID, _ bytes: [UInt8]) async throws(ConnectionError) {
        guard try usableRecord(id).writeWaiter == nil else { throw .concurrentUse }
        var written = 0
        while true {
            guard !(try usableRecord(id).hasFinishedWriting) else { throw .closed }
            guard written < bytes.count else { return }
            netstack?.connections[id]?.hasWriteEvent = false
            let now = ContinuousClock.now
            let result = netstack?.stack.write(bytes[written...], to: id, at: now) ?? (accepted: 0, outputs: [])
            written += result.accepted
            process(result.outputs, at: now)
            guard written < bytes.count else { return }

            guard !(try usableRecord(id).hasWriteEvent) else { continue }
            await suspend { netstack?.connections[id]?.writeWaiter = $0 }
            if Task.isCancelled {
                runStack { $0.abort(id, at: $1) }
                throw .cancelled
            }
        }
    }

    func finishWritingConnection(_ id: TCPStack.ConnectionID) throws(ConnectionError) {
        guard !(try usableRecord(id).hasFinishedWriting) else { return }
        netstack?.connections[id]?.hasFinishedWriting = true
        runStack { $0.finishWriting(id, at: $1) }
        wakeWriter(id)
    }

    func closeConnection(_ id: TCPStack.ConnectionID, aborting: Bool) {
        guard let record = netstack?.connections.removeValue(forKey: id) else { return }
        record.finishWaiters()
        runStack { aborting ? $0.abort(id, at: $1) : $0.close(id, at: $1) }
    }

    package nonisolated var hasInProcessDevice: Bool {
        if case .inProcess = device { return true }
        return false
    }

    private func checkInProcessDevice(port: UInt16) throws(ConnectionError) {
        guard case .inProcess = device else { throw .invalidConfiguration("listen and connect require an .inProcess device") }
        guard port != 0 else { throw .invalidConfiguration("Port must be nonzero") }
    }

    private func usableRecord(_ id: TCPStack.ConnectionID) throws(ConnectionError) -> ConnectionRecord {
        guard netstack != nil else { throw .notRunning }
        guard let record = netstack?.connections[id] else { throw .closed }
        if let reason = record.closeReason, let error = ConnectionError(closedBy: reason) { throw error }
        return record
    }

    private func adoptConnection(_ id: TCPStack.ConnectionID) -> TailnetConnection? {
        guard let connection = netstack?.stack.connection(id) else { return nil }
        if netstack?.connections[id] == nil {
            netstack?.connections[id] = ConnectionRecord(isEstablished: true)
        }
        return TailnetConnection(
            node: self, id: id, localEndpoint: connection.localEndpoint, remoteEndpoint: connection.remoteEndpoint)
    }
}
