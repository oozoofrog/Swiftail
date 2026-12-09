import Foundation
import Network
import Swiftail
import SwiftailBase
import SwiftailIO

public enum PairingJoiner {
    static let challengeWindow = Duration.seconds(60)
    static let redialInterval = Duration.seconds(1)

    public static func pair(
        with offer: PairingOffer, deviceName: String, node: TailnetNode,
        awaitingApproval: @escaping @Sendable (_ confirmationCode: String) -> Void = { _ in }
    ) async throws(PairingError) -> PairedHost {
        try await join(offer, deviceName: deviceName, awaitingApproval: awaitingApproval) {
            do throws(ConnectionError) {
                let connection = try await node.connect(to: offer.host, port: offer.port)
                return .connected(
                    TailnetPairingTransport(connection: connection),
                    PairingEndpoints(joiner: connection.localEndpoint, host: connection.remoteEndpoint))
            } catch {
                if case .invalidConfiguration = error {
                    return .failed(.invalidConfiguration("Could not dial through the node (requires an .inProcess device and a nonzero port)"))
                }
                return .unreachable
            }
        } verifyHost: { stableID, endpoints in
            await node.whoIs(endpoints.host.address)?.stableID == stableID
        }
    }

    public static func pair(
        with offer: PairingOffer, deviceName: String, localAddress: SwiftailBase.IPAddress,
        awaitingApproval: @escaping @Sendable (_ confirmationCode: String) -> Void = { _ in }
    ) async throws(PairingError) -> PairedHost {
        try await pair(
            with: offer, deviceName: deviceName, localAddresses: [localAddress], awaitingApproval: awaitingApproval)
    }

    public static func pair(
        with offer: PairingOffer, deviceName: String, localAddresses: [SwiftailBase.IPAddress],
        awaitingApproval: @escaping @Sendable (_ confirmationCode: String) -> Void = { _ in }
    ) async throws(PairingError) -> PairedHost {
        try await joinOverSocket(
            offer, deviceName: deviceName, localAddresses: localAddresses, requiringTunnel: true,
            awaitingApproval: awaitingApproval)
    }

    static func pair(
        with offer: PairingOffer, deviceName: String, localAddress: SwiftailBase.IPAddress, requiringTunnel: Bool,
        awaitingApproval: @escaping @Sendable (_ confirmationCode: String) -> Void
    ) async throws(PairingError) -> PairedHost {
        try await joinOverSocket(
            offer, deviceName: deviceName, localAddresses: [localAddress], requiringTunnel: requiringTunnel,
            awaitingApproval: awaitingApproval)
    }

    private static func joinOverSocket(
        _ offer: PairingOffer, deviceName: String, localAddresses suppliedAddresses: [SwiftailBase.IPAddress],
        requiringTunnel: Bool, awaitingApproval: @escaping @Sendable (String) -> Void
    ) async throws(PairingError) -> PairedHost {
        let localAddresses = suppliedAddresses.map(\.unmapped)
        guard !localAddresses.isEmpty, !requiringTunnel || localAddresses.allSatisfy(\.isTailscaleAddress) else {
            throw .invalidConfiguration("Supply this device's tailnet addresses")
        }
        return try await join(offer, deviceName: deviceName, awaitingApproval: awaitingApproval) {
            guard let port = NWEndpoint.Port(rawValue: offer.port), port.rawValue != 0 else {
                return .failed(.invalidConfiguration("The port must be nonzero"))
            }
            let transport = SocketPairingTransport(host: offer.host, port: port, localAddresses: localAddresses)
            guard await transport.open() else {
                await transport.close()
                return .unreachable
            }
            guard let ends = transport.endpoints else {
                SocketPairingTransport.log.info("Ready pairing socket has no numeric endpoint pair")
                await transport.close()
                return .unreachable
            }
            let endpoints = PairingEndpoints(joiner: ends.local, host: ends.remote)
            let verified = requiringTunnel
                ? endpoints.isOnTailnet(localAddresses: localAddresses)
                : localAddresses.contains(where: endpoints.isLocal)
            guard verified else {
                SocketPairingTransport.log.info("Ready pairing socket failed endpoint validation")
                await transport.close()
                return .failed(.notOnTailnet)
            }
            return .connected(transport, endpoints)
        }
    }

    enum Dialed: Sendable {
        case connected(any PairingTransport, PairingEndpoints)
        case unreachable
        case failed(PairingError)
    }

    static func join(
        _ offer: PairingOffer, deviceName: String,
        awaitingApproval: @escaping @Sendable (String) -> Void,
        dial: @escaping @Sendable () async -> Dialed,
        verifyHost: @escaping @Sendable (_ stableID: String, PairingEndpoints) async -> Bool = { _, _ in true }
    ) async throws(PairingError) -> PairedHost {
        guard let deviceName = DeviceName(deviceName) else {
            throw .invalidConfiguration("The device name must be 1–64 UTF-8 bytes with no control or format characters except U+200C and U+200D")
        }
        let challengeDeadline = ContinuousClock.now + challengeWindow
        while true {
            do throws(PairingError) {
                let approval = try await attempt(
                    offer, deviceName: deviceName, challengeDeadline: challengeDeadline,
                    awaitingApproval: awaitingApproval, dial: dial, verifyHost: verifyHost)
                return PairedHost(host: offer.host, stableID: approval.stableID, name: approval.name, pairedAt: Date())
            } catch {
                guard error == .unreachable, ContinuousClock.now + redialInterval < challengeDeadline else {
                    throw error
                }
            }
            try? await Task.sleep(for: redialInterval)
            if Task.isCancelled { throw .cancelled }
        }
    }

    private static func attempt(
        _ offer: PairingOffer, deviceName: DeviceName, challengeDeadline: ContinuousClock.Instant,
        awaitingApproval: @Sendable (String) -> Void,
        dial: @escaping @Sendable () async -> Dialed,
        verifyHost: @Sendable (String, PairingEndpoints) async -> Bool
    ) async throws(PairingError) -> PairingJoinerSession.Approval {
        let dialed = try? await withTimeout(ContinuousClock.now.duration(to: challengeDeadline), dial)
        guard case .connected(let transport, let endpoints) = dialed else {
            if Task.isCancelled { throw .cancelled }
            if case .failed(let error) = dialed { throw error }
            throw .unreachable
        }

        var session = PairingJoinerSession(
            offer: offer, deviceName: deviceName, nonce: PairingRandom.bytes(PairingMessage.nonceLength),
            endpoints: endpoints, challengeDeadline: challengeDeadline)
        var actions: [PairingJoinerSession.Action] = [.send(session.hello)]
        while true {
            for action in actions {
                switch action {
                case .send(let bytes):
                    await transport.send(bytes)
                case .awaitingApproval(let confirmationCode):
                    awaitingApproval(confirmationCode)
                case .finish(.success(let approval)):
                    let isVerified = await verifyHost(approval.stableID, endpoints)
                    await transport.close()
                    guard isVerified else { throw .hostNotVerified }
                    return approval
                case .finish(.failure(let error)):
                    await transport.close()
                    throw error
                }
            }
            guard !Task.isCancelled, let deadline = session.deadline else {
                await transport.close()
                throw .cancelled
            }
            do {
                let received = try await withTimeout(ContinuousClock.now.duration(to: deadline)) {
                    await transport.receive()
                }
                actions = Task.isCancelled ? [] : received.map { session.receive($0, at: .now) }
                    ?? session.connectionEnded()
            } catch {
                actions = Task.isCancelled ? [] : session.advance(to: max(.now, deadline))
            }
        }
    }
}
