import CryptoKit
import Foundation
import os
import Swiftail
import SwiftailControl

public actor CertificateManager {
    typealias SetDNS = @Sendable (_ name: String, _ value: String) async throws(ControlError) -> Void
    typealias Sleep = @Sendable (_ until: Date) async throws(CancellationError) -> Void

    private static let log = Logger(subsystem: "Swiftail", category: "certificates")

    private let facts: AsyncStream<CertificateFacts>
    private let setDNS: SetDNS
    private let store: CertificateStore
    private let transport: any ACMETransport
    private let directoryURL: String
    private let anchors: CertificateTrustAnchors
    private let now: @Sendable () -> Date
    private let sleep: Sleep
    private let makeCertificateKey: @Sendable () -> P256.Signing.PrivateKey

    private let certificateStream: AsyncStream<TailnetCertificate>
    private let certificateContinuation: AsyncStream<TailnetCertificate>.Continuation
    private var wakeContinuation: AsyncStream<Void>.Continuation?
    private var wakePending = false

    private var hasStarted = false
    private var latestFacts: CertificateFacts?
    private var factsGeneration = 0
    private var schedule = RenewalSchedule()
    private var held: VerifiedCertificate?
    private var loadedDomain: CertificateDomain?
    private var accountKey: P256.Signing.PrivateKey?
    private var accountURL: String?
    private var isIssuing = false
    private var conditionFailure: CertificateFailure?
    private var attemptFailure: CertificateFailure?
    private var nextAttempt: Date?

    public init(node: TailnetNode, configuration: CertificateConfiguration = CertificateConfiguration()) throws(CertificateError) {
        try self.init(
            facts: node.certificateFacts,
            setDNS: { name, value throws(ControlError) in try await node.setDNS(name: name, value: value) },
            stateDirectory: node.stateDirectory,
            transport: URLSessionACMETransport(),
            configuration: configuration
        )
    }

    init(
        facts: AsyncStream<CertificateFacts>,
        setDNS: @escaping SetDNS,
        stateDirectory: URL,
        transport: any ACMETransport,
        configuration: CertificateConfiguration,
        anchors: CertificateTrustAnchors? = nil,
        now: @escaping @Sendable () -> Date = { Date() },
        sleep: @escaping Sleep = sleepUntil,
        makeCertificateKey: @escaping @Sendable () -> P256.Signing.PrivateKey = { P256.Signing.PrivateKey() }
    ) throws(CertificateError) {
        let directoryURL = configuration.directoryURL.absoluteString
        guard ACMEInputRules.isAcceptableURL(directoryURL) else {
            throw .invalidConfiguration("The ACME directory URL must be a valid HTTPS URL of at most 2,048 bytes, with a host, no user info, and no changes after parsing")
        }
        if let configured = configuration.trustAnchors, configured.isEmpty {
            throw .invalidConfiguration("The trust anchor list is empty")
        }
        self.facts = facts
        self.setDNS = setDNS
        store = CertificateStore(stateDirectory: stateDirectory)
        self.transport = transport
        self.directoryURL = directoryURL
        self.anchors = anchors ?? configuration.trustAnchors.map { .only($0) } ?? .system
        self.now = now
        self.sleep = sleep
        self.makeCertificateKey = makeCertificateKey
        (certificateStream, certificateContinuation) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(1))
    }

    public func run() async throws(CertificateError) {
        guard !hasStarted else { throw .invalidConfiguration("run() can only be called once") }
        hasStarted = true
        defer { certificateContinuation.finish() }
        let facts = self.facts
        let outcome = await withTaskGroup(of: Void.self, returning: Result<Void, CertificateError>.self) { group in
            group.addTask {
                for await value in facts {
                    await self.receive(value)
                }
                await self.factsEnded()
            }
            let outcome = await self.manage()
            group.cancelAll()
            return outcome
        }
        try outcome.get()
    }

    public nonisolated var certificates: AsyncStream<TailnetCertificate> { certificateStream }

    public var status: CertificateStatus {
        CertificateStatus(
            domain: latestFacts?.fqdn,
            notAfter: held?.lifetime.notAfter,
            lastFailure: conditionFailure ?? attemptFailure,
            nextAttempt: nextAttempt
        )
    }

    public func retryNow() {
        guard !isIssuing, schedule.retryNow(at: now()) else { return }
        signalWake()
    }

    private func manage() async -> Result<Void, CertificateError> {
        while !Task.isCancelled {
            do {
                switch try plan(at: now()) {
                case .wait(let until):
                    await waitForWake(until: until)
                case .issue(let domain):
                    try await issue(for: domain)
                }
            } catch {
                Self.log.error("Stopping certificate management: \(Self.kind(of: error), privacy: .public)")
                return .failure(error)
            }
        }
        return .success(())
    }

    private enum Plan {
        case wait(until: Date?)
        case issue(CertificateDomain)
    }

    private func plan(at now: Date) throws(CertificateError) -> Plan {
        guard let facts = latestFacts else { return .wait(until: nil) }
        let domain: CertificateDomain
        switch Self.eligibility(of: facts) {
        case .blocked(let failure):
            if failure != conditionFailure {
                Self.log.notice("Certificate prerequisites are unmet: \(Self.kind(of: failure), privacy: .public). Waiting for conditions to change")
            }
            conditionFailure = failure
            nextAttempt = nil
            return .wait(until: nil)
        case .eligible(let eligible):
            domain = eligible
        }
        conditionFailure = nil

        if loadedDomain != domain {
            loadedDomain = domain
            if held?.lifetime.domain != domain, let stored = try store.certificate(for: domain, at: now, anchors: anchors) {
                Self.log.info("Using the stored certificate. Expires \(stored.lifetime.notAfter.formatted(.iso8601), privacy: .public)")
                adopt(stored)
            }
        }

        switch schedule.decision(for: domain, holding: held?.lifetime, at: now) {
        case .issueNow:
            return .issue(domain)
        case .wait(let until):
            nextAttempt = until
            return .wait(until: until)
        case .waitForChange:
            nextAttempt = nil
            return .wait(until: nil)
        }
    }

    private func signalWake() {
        if let wakeContinuation {
            wakeContinuation.yield()
        } else {
            wakePending = true
        }
    }

    private func waitForWake(until deadline: Date?) async {
        if wakePending {
            wakePending = false
            return
        }
        let (stream, continuation) = AsyncStream.makeStream(of: Void.self, bufferingPolicy: .bufferingNewest(1))
        wakeContinuation = continuation
        defer {
            wakeContinuation = nil
            continuation.finish()
        }
        let sleep = self.sleep
        await withTaskGroup(of: Void.self) { group in
            group.addTask { for await _ in stream { break } }
            if let deadline {
                group.addTask { try? await sleep(deadline) }
            }
            await group.next()
            group.cancelAll()
        }
    }

    private func issue(for domain: CertificateDomain) async throws(CertificateError) {
        isIssuing = true
        nextAttempt = nil
        defer { isIssuing = false }
        let generation = factsGeneration
        let accountKey = try loadAccountKey()
        let certificateKey = makeCertificateKey()
        let flow = ACMEOrderFlow(
            directoryURL: directoryURL, domain: domain, accountKey: accountKey, accountURL: accountURL,
            certificateKey: certificateKey
        )
        let setDNS = self.setDNS
        Self.log.info("Starting certificate issuance")
        let result: ACMEIssuanceResult
        do {
            result = try await issueCertificate(with: flow, transport: transport, now: now, sleep: sleep) { name, value in
                do throws(ControlError) {
                    try await setDNS(name, value)
                    return nil
                } catch {
                    return Self.failure(for: error)
                }
            }
        } catch {
            return
        }

        let finishedAt = now()
        switch result {
        case .issued(let pem, let url):
            accountURL = url
            let verified: VerifiedCertificate
            do {
                verified = try VerifiedCertificate(
                    pemChain: pem, maximumByteCount: ACMEInputRules.maximumCertificateChainByteCount,
                    privateKey: certificateKey, domain: domain, at: finishedAt, anchors: anchors
                )
            } catch {
                recordFailure(.invalidCertificate, retryAfter: nil, at: finishedAt)
                break
            }
            try store.save(verified)
            schedule.recordSuccess()
            attemptFailure = nil
            if let facts = latestFacts, Self.eligibility(of: facts) == .eligible(domain) {
                adopt(verified)
            }
            Self.log.info("Received the certificate. Expires \(verified.lifetime.notAfter.formatted(.iso8601), privacy: .public)")
        case .failed(let failure, let retryNotBefore, let url):
            if let url { accountURL = url }
            recordFailure(failure, retryAfter: retryNotBefore, at: finishedAt)
        }
        if factsGeneration != generation {
            schedule.conditionsChanged()
        }
    }

    private func recordFailure(_ failure: CertificateFailure, retryAfter: Date?, at date: Date) {
        attemptFailure = failure
        let (kind, serverDate) = Self.renewalFailure(for: failure)
        schedule.recordFailure(kind, retryAfter: [retryAfter, serverDate].compactMap { $0 }.max(), at: date)
        if let next = schedule.retryUntil, !schedule.isAwaitingChange {
            let seconds = Int(next.timeIntervalSince(date).rounded(.up))
            Self.log.notice("Certificate issuance failed: \(Self.kind(of: failure), privacy: .public). Retrying in \(seconds) seconds")
        } else {
            Self.log.notice("Certificate issuance failed: \(Self.kind(of: failure), privacy: .public). Waiting for conditions to change")
        }
    }

    private func adopt(_ certificate: VerifiedCertificate) {
        held = certificate
        certificateContinuation.yield(TailnetCertificate(certificate))
    }

    private func loadAccountKey() throws(CertificateError) -> P256.Signing.PrivateKey {
        if let accountKey { return accountKey }
        let key: P256.Signing.PrivateKey
        if let stored = try store.accountKey() {
            key = stored
        } else {
            key = P256.Signing.PrivateKey()
            try store.saveAccountKey(key)
        }
        accountKey = key
        return key
    }

    private func receive(_ facts: CertificateFacts) {
        guard facts != latestFacts else { return }
        latestFacts = facts
        factsGeneration += 1
        schedule.conditionsChanged()
        signalWake()
    }

    private func factsEnded() {
        let last = latestFacts
        receive(CertificateFacts(isRunning: false, fqdn: last?.fqdn, certDomains: last?.certDomains ?? [], isMagicDNSEnabled: last?.isMagicDNSEnabled ?? false))
    }

    enum Eligibility: Equatable {
        case eligible(CertificateDomain)
        case blocked(CertificateFailure)
    }

    static func eligibility(of facts: CertificateFacts) -> Eligibility {
        guard facts.isRunning else { return .blocked(.nodeNotRunning) }
        guard facts.isMagicDNSEnabled else { return .blocked(.magicDNSDisabled) }
        guard !facts.certDomains.isEmpty else { return .blocked(.httpsNotEnabled) }
        guard let fqdn = facts.fqdn, facts.certDomains.contains(fqdn), let domain = CertificateDomain(fqdn) else {
            return .blocked(.domainNotAllowed)
        }
        return .eligible(domain)
    }

    static func failure(for error: ControlError) -> CertificateFailure {
        switch error {
        case .http(let status): .controlRejected(status: status)
        case .invalidConfiguration: .domainNotAllowed
        case .connection, .storage, .authKeyRejected, .registrationRejected, .nodeKeyExpired:
            .network("Could not reach the control server")
        }
    }

    static func renewalFailure(for failure: CertificateFailure) -> (RenewalFailure, retryAfter: Date?) {
        switch failure {
        case .magicDNSDisabled, .httpsNotEnabled, .domainNotAllowed: (.needsUserAction, nil)
        case .nodeNotRunning: (.nodeNotRunning, nil)
        case .network, .timedOut, .controlRejected: (.unreachable, nil)
        case .acme(let status, _) where (500..<600).contains(status): (.unreachable, nil)
        case .acme, .validationFailed, .orderFailed, .unexpectedResponse: (.rejected, nil)
        case .rateLimited(let retryAfter): (.rateLimited, retryAfter)
        case .invalidCertificate: (.invalidCertificate, nil)
        }
    }

    static func kind(of failure: CertificateFailure) -> String {
        switch failure {
        case .nodeNotRunning: "nodeNotRunning"
        case .magicDNSDisabled: "magicDNSDisabled"
        case .httpsNotEnabled: "httpsNotEnabled"
        case .domainNotAllowed: "domainNotAllowed"
        case .controlRejected(let status): "controlRejected(\(status))"
        case .acme(let status, _): "acme(\(status))"
        case .rateLimited: "rateLimited"
        case .validationFailed: "validationFailed"
        case .orderFailed: "orderFailed"
        case .unexpectedResponse: "unexpectedResponse"
        case .invalidCertificate: "invalidCertificate"
        case .network: "network"
        case .timedOut: "timedOut"
        }
    }

    private static func kind(of error: CertificateError) -> String {
        switch error {
        case .invalidConfiguration: "invalidConfiguration"
        case .storage: "storage"
        case .accountKeyUnreadable: "accountKeyUnreadable"
        }
    }
}

extension CertificateManager: CustomStringConvertible, CustomReflectable {
    public nonisolated var description: String { "CertificateManager" }

    public nonisolated var customMirror: Mirror {
        Mirror(self, children: [:] as KeyValuePairs<String, Any>, displayStyle: .class)
    }
}
