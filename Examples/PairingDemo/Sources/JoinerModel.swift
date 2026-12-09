import Foundation
import Observation
import Swiftail
import SwiftailPairing

@MainActor @Observable
final class JoinerModel {
    enum Phase: Equatable {
        case idle
        case connecting
        case awaitingApproval(confirmationCode: String)
        case paired
        case failed(String)
    }

    var deviceName = JoinerModel.defaultDeviceName
    private(set) var pendingOffer: PairingOffer?
    private(set) var phase = Phase.idle
    private(set) var pairedHost: PairedHost?
    private(set) var connectionCheck: String?
    private(set) var linkMessage: String?

    private let node: NodeModel
    private let log: EventLog
    private let automation: Automation?
    private var pairing: Task<Void, Never>?

    init(node: NodeModel, log: EventLog, automation: Automation?) {
        self.node = node
        self.log = log
        self.automation = automation
        if let data = try? Data(contentsOf: Storage.pairedHost) {
            pairedHost = try? Self.decoder.decode(PairedHost.self, from: data)
        }
    }

    func receive(link: String, source: String) {
        do throws(PairingOfferError) {
            pendingOffer = try PairingOffer(link: link.trimmingCharacters(in: .whitespacesAndNewlines))
            linkMessage = nil
            log.record(.joiner, "offer-received", "\(source): Read")
        } catch {
            linkMessage = error.guidance
            log.record(.joiner, "offer-received", "\(source): Failed (\(error))")
        }
    }

    func discardOffer() {
        pendingOffer = nil
    }

    func confirmOffer() {
        guard let offer = pendingOffer, pairing == nil else { return }
        pendingOffer = nil
        pairing = Task {
            await self.pair(with: offer)
            self.pairing = nil
        }
    }

    func cancelPairing() {
        pairing?.cancel()
    }

    private func pair(with offer: PairingOffer) async {
        phase = .connecting
        connectionCheck = nil
        if node.node == nil { node.start(authKey: offer.authKey) }
        guard let running = await node.waitUntilRunning() else {
            pendingOffer = offer
            phase = .failed(node.failure ?? "The node stopped before connecting to the tailnet.")
            log.record(.joiner, "pair", "Failed: node did not connect")
            return
        }
        let logsCode = automation?.logsConfirmationCode == true
        do throws(PairingError) {
            let paired = try await PairingJoiner.pair(with: offer, deviceName: deviceName, node: running) { code in
                Task { @MainActor in
                    guard self.phase == .connecting else { return }
                    self.phase = .awaitingApproval(confirmationCode: code)
                    self.log.record(.joiner, "awaiting-approval", logsCode ? "SAS \(code)" : "Waiting for the host's approval")
                }
            }
            pairedHost = paired
            let saved = (try? Self.encoder.encode(paired).write(to: Storage.pairedHost, options: .atomic)) != nil
            phase = .paired
            log.record(.joiner, "pair", saved ? "Paired" : "Paired (could not save)")
        } catch {
            if phase == .connecting, error == .unreachable || error == .cancelled { pendingOffer = offer }
            phase = .failed(error.guidance)
            log.record(.joiner, "pair", "Failed: \(error)")
        }
    }

    func checkConnection() async {
        guard let pairedHost else { return }
        guard let running = node.node else {
            connectionCheck = "Start the node first."
            return
        }
        connectionCheck = "Connecting"
        do throws(ConnectionError) {
            let connection = try await running.connect(to: pairedHost.host, port: HostModel.greetingPort)
            guard await running.whoIs(connection.remoteEndpoint.address)?.stableID == pairedHost.stableID else {
                await connection.abort()
                finishCheck("The remote peer is not the paired host. The connection was closed.", log: "Failed: StableID mismatch")
                return
            }
            var greeting: [UInt8] = []
            while greeting.count < 256, let bytes = try await connection.read(upTo: 256) { greeting += bytes }
            await connection.close()
            let text = String(decoding: greeting, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            finishCheck(text.isEmpty ? "The host closed the connection without sending a greeting." : "Received greeting: \(text)", log: text.isEmpty ? "Empty response" : "Received greeting (StableID matched)")
        } catch {
            finishCheck(error.guidance, log: "Failed: \(error)")
        }
    }

    private func finishCheck(_ text: String, log result: String) {
        connectionCheck = text
        log.record(.joiner, "connection-check", result)
    }

    private static var defaultDeviceName: String {
        #if os(macOS)
        "Mac"
        #else
        "iPhone"
        #endif
    }

    private static let encoder: JSONEncoder = {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        return encoder
    }()

    private static let decoder: JSONDecoder = {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return decoder
    }()
}
