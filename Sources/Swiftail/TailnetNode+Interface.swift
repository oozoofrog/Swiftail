import Network
import SwiftailBase
import SwiftailIO
import SwiftailMagicsock

struct DefaultLink: Sendable, Equatable {
    var name: String
    var index: Int
    var addresses: [IPAddress]
    var loopbackAddresses: [IPAddress]

    enum Change: Sendable, Equatable {
        case ignore, restartSTUN, rebind
    }

    init(name: String, index: Int, addresses: [IPAddress], loopbackAddresses: [IPAddress]) {
        (self.name, self.index, self.addresses, self.loopbackAddresses) = (name, index, addresses, loopbackAddresses)
    }

    init(_ interface: NWInterface, addresses: (regular: [IPAddress], loopback: [IPAddress])) {
        self.init(name: interface.name, index: interface.index, addresses: addresses.regular, loopbackAddresses: addresses.loopback)
    }

    func change(from previous: DefaultLink?, tunnelName: String?) -> Change {
        if let tunnelName, name == tunnelName { return .ignore }
        return self == previous ? .restartSTUN : .rebind
    }
}

extension TailnetNode {
    static let rebindAttempts = 25
    static let rebindRetryInterval = Duration.milliseconds(20)

    public func setDefaultInterface(_ interface: NWInterface) {
        let link = DefaultLink(interface, addresses: (try? LocalInterfaceAddresses.current()) ?? ([], []))
        let change = link.change(from: defaultLink, tunnelName: tunnelName)
        guard change != .ignore else { return }
        guard isRunning else {
            defaultInterface = interface
            return
        }
        if change == .restartSTUN {
            Self.log.debug("Same default interface (\(interface.name, privacy: .public)): restarting STUN")
            let now = ContinuousClock.now
            process(magicsock?.restartSTUN(at: now) ?? [], at: now)
        } else {
            Self.log.info("Rebinding default interface: \(interface.name, privacy: .public)")
            defaultInterface = interface
            defaultLink = link
            interfaceAddresses = (link.addresses, link.loopbackAddresses)
            closeAllDERPLinks()
            if homeRegion != 0 { openDERPLink(to: homeRegion) }
            rebindRequests.yield(())
        }
    }

    func openSocket(port: UInt16) throws(NodeError) -> DatagramSocket {
        do {
            return try DatagramSocket(port: port, interfaceIndex: defaultInterface.flatMap { UInt32(exactly: $0.index) })
        } catch {
            throw .udpUnavailable(error.message)
        }
    }

    func openSocketOnAnyPort() throws(NodeError) -> DatagramSocket {
        if let bound = try? openSocket(port: 0) { return bound }
        do {
            let unbound = try DatagramSocket(port: 0)
            if defaultInterface != nil { Self.log.error("Could not bind the UDP socket to the default interface. Opening it unbound.") }
            defaultLink = nil
            return unbound
        } catch {
            throw .udpUnavailable(error.message)
        }
    }

    func adopt(_ socket: DatagramSocket) {
        self.socket = socket
        openedSockets.yield(socket)
    }

    func receiveUDP() async {
        await withDiscardingTaskGroup { group in
            for await socket in openedSockets.stream {
                group.addTask { await self.receiveUDP(from: socket) }
            }
        }
    }

    private func receiveUDP(from socket: DatagramSocket) async {
        for await datagram in socket.datagrams {
            let now = ContinuousClock.now
            beginProcessing()
            receiveUDP(datagram, at: now)
            for queued in socket.takeQueuedDatagrams() { receiveUDP(queued, at: now) }
            endProcessing(at: now)
        }
        if self.socket === socket, !Task.isCancelled {
            Self.log.error("UDP receive stopped: reopening the socket")
            rebindRequests.yield(())
        }
    }

    private func receiveUDP(_ datagram: DatagramSocket.Datagram, at now: ContinuousClock.Instant) {
        guard !blockedUDPPorts.contains(datagram.source.port) else { return }
        process(magicsock?.receiveUDP(datagram.bytes, from: datagram.source, at: now) ?? [], at: now)
    }

    func rebindUDP() async {
        for await _ in rebindRequests.stream {
            let port = closeSocket()
            var reopened: DatagramSocket?
            for attempt in 0..<Self.rebindAttempts where reopened == nil {
                if attempt > 0 {
                    guard (try? await Task.sleep(for: Self.rebindRetryInterval)) != nil else { return }
                }
                reopened = try? openSocket(port: port)
            }
            do throws(NodeError) {
                let bound = if let reopened { reopened } else { try openSocketOnAnyPort() }
                adoptRebound(bound)
            } catch {
                Self.log.error("Rebind: could not open UDP socket (\(error.kind, privacy: .public))")
                failures.yield(error)
                return
            }
        }
    }

    private func closeSocket() -> UInt16 {
        defer {
            socket?.close()
            socket = nil
        }
        return socket?.localPort ?? 0
    }

    private func adoptRebound(_ socket: DatagramSocket) {
        adopt(socket)
        Self.log.info("Rebind: UDP port \(socket.localPort, privacy: .public)")
        let now = ContinuousClock.now
        process(
            magicsock?.rebind(
                localPort: socket.localPort,
                localAddresses: interfaceAddresses.regular,
                loopbackAddresses: interfaceAddresses.loopback,
                at: now
            ) ?? [],
            at: now
        )
        if let defaultInterface { interfaceRequests.yield(defaultInterface) }
    }
}
