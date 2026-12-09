import Foundation
import SwiftailControl
import Synchronization

package struct CertificateFacts: Sendable, Equatable {
    package var isRunning: Bool
    package var fqdn: String?
    package var certDomains: [String]
    package var isMagicDNSEnabled: Bool

    package init(isRunning: Bool, fqdn: String?, certDomains: [String], isMagicDNSEnabled: Bool) {
        (self.isRunning, self.fqdn, self.certDomains, self.isMagicDNSEnabled) = (isRunning, fqdn, certDomains, isMagicDNSEnabled)
    }

    init(state: NodeState, netmap: Netmap?) {
        self.init(
            isRunning: state == .running,
            fqdn: netmap?.trimmedSelfName,
            certDomains: netmap?.dnsConfig?.certDomains ?? [],
            isMagicDNSEnabled: netmap?.dnsConfig?.proxied ?? false
        )
    }
}

extension TailnetNode {
    static let acmeChallengePrefix = "_acme-challenge."

    package func setDNS(name: String, value: String) async throws(ControlError) {
        let facts = CertificateFacts(state: stateMachine.state, netmap: lastNetmap)
        guard facts.isRunning else { throw .connection("Node is not running") }
        guard let fqdn = facts.fqdn, facts.certDomains.contains(fqdn),
              name.utf8.elementsEqual((Self.acmeChallengePrefix + fqdn).utf8)
        else {
            throw .invalidConfiguration("The set-dns name is not the ACME record for the node's own cert domain")
        }
        guard let control else { throw .connection("Node is not running") }
        try await control.setDNS(name: name, value: value)
    }

    package nonisolated var certificateFacts: AsyncStream<CertificateFacts> { certificateFactsPublisher.subscribe() }
    package nonisolated var stateDirectory: URL { configuration.stateDirectory }

    func publishCertificateFacts() {
        certificateFactsPublisher.publish(CertificateFacts(state: stateMachine.state, netmap: lastNetmap))
    }
}

final class CertificateFactsPublisher: Sendable {
    private struct State {
        var latest: CertificateFacts
        var continuation: AsyncStream<CertificateFacts>.Continuation?
        var isFinished = false
    }

    private let state: Mutex<State>

    init(_ initial: CertificateFacts) { state = Mutex(State(latest: initial)) }

    func subscribe() -> AsyncStream<CertificateFacts> {
        let (stream, continuation) = AsyncStream.makeStream(of: CertificateFacts.self, bufferingPolicy: .bufferingNewest(1))
        state.withLock { state in
            state.continuation?.finish()
            continuation.yield(state.latest)
            if state.isFinished { continuation.finish() } else { state.continuation = continuation }
        }
        return stream
    }

    func publish(_ facts: CertificateFacts) {
        state.withLock { state in
            guard !state.isFinished, facts != state.latest else { return }
            state.latest = facts
            state.continuation?.yield(facts)
        }
    }

    func finish() {
        state.withLock { state in
            state.isFinished = true
            state.continuation?.finish()
            state.continuation = nil
        }
    }
}
