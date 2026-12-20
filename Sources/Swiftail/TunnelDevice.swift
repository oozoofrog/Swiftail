import SwiftailIO

public enum TunnelDevice: Sendable {
    case utun(fileDescriptor: Int32, mtu: Int = 1280)
    case memory(mtu: Int = 1280)
    case inProcess

    var mtu: Int {
        switch self {
        case let .utun(_, mtu), let .memory(mtu): mtu
        case .inProcess: 1280
        }
    }

    func validate() throws(NodeError) -> String? {
        guard UTUNDevice.supportedMTU.contains(mtu) else {
            throw .invalidConfiguration("MTU must be \(UTUNDevice.supportedMTU.lowerBound)…\(UTUNDevice.supportedMTU.upperBound)")
        }
        guard case let .utun(descriptor, _) = self else { return nil }
        do {
            return try UTUNDevice.interfaceName(ofUTUN: descriptor)
        } catch {
            throw .invalidConfiguration("Not a utun descriptor")
        }
    }
}

extension TailnetNode {
    func deliverFromDevice(_ ipPacket: [UInt8], at now: ContinuousClock.Instant = .now) {
        process(engine?.send(ipPacket, at: now) ?? [], at: now)
    }

    func deliverToDevice(_ ipPacket: [UInt8]) {
        switch device {
        case .memory:
            inbound.yield(ipPacket)
        case .inProcess:
            deliverToNetstack(ipPacket)
        case .utun:
            outgoingUTUN.append(ipPacket)
        }
    }

    func readTunnel(_ tunnel: UTUNDevice) async -> NodeError? {
        for await packet in tunnel.packets {
            let now = ContinuousClock.now
            beginProcessing()
            deliverFromDevice(packet, at: now)
            for queued in tunnel.takeQueuedPackets() {
                deliverFromDevice(queued, at: now)
            }
            endProcessing(at: now)
        }
        guard let failure = tunnel.readFailure else { return nil }
        Self.log.error("utun read ended: \(failure.message, privacy: .public)")
        return .tunnelDeviceClosed(failure.message)
    }

    package func failMemoryDevice() {
        guard case .memory = device else { return }
        failures.yield(.tunnelDeviceClosed("test"))
    }
}
