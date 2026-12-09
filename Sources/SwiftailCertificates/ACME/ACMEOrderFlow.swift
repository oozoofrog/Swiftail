import CryptoKit
import Foundation

enum ACMEIssuanceResult: Sendable, Equatable {
    case issued(certificateChainPEM: [UInt8], accountURL: String)
    case failed(CertificateFailure, retryNotBefore: Date?, accountURL: String?)
}

struct ACMEOrderFlow: Sendable {
    enum Step: Sendable, Equatable {
        case send(ACMEHTTPRequest)
        case wait(until: Date)
        case publishTXT(name: String, value: String)
        case finished(ACMEIssuanceResult)
    }

    static let attemptDuration: TimeInterval = 5 * 60
    static let minimumPollInterval: TimeInterval = 1
    static let maximumBadNonceRetries = 3

    private let directoryURL: String
    private let domain: CertificateDomain
    private let accountKey: P256.Signing.PrivateKey
    private let certificateKey: P256.Signing.PrivateKey

    private(set) var accountURL: String?

    private var deadline = Date.distantFuture
    private var directory: ACMEDirectory?
    private var nonce: String?
    private var serverNotBefore: Date?
    private var pollNotBefore: Date?
    private var inFlight: Request?
    private var queued: Request?
    private var challengeAfterPublication: Request?
    private var awaitingPublication = false
    private var badNonceRetries = 0
    private var ordersCreated = 0
    private var order: OrderState?
    private var csr: CertificateSigningRequest?
    private var result: ACMEIssuanceResult?

    init(
        directoryURL: String,
        domain: CertificateDomain,
        accountKey: P256.Signing.PrivateKey,
        accountURL: String?,
        certificateKey: P256.Signing.PrivateKey
    ) {
        self.directoryURL = directoryURL
        self.domain = domain
        self.accountKey = accountKey
        self.accountURL = accountURL.flatMap { ACMEInputRules.isAcceptableURL($0) ? $0 : nil }
        self.certificateKey = certificateKey
    }

    mutating func start(at now: Date) -> Step {
        guard result == nil, inFlight == nil, deadline == .distantFuture else { return misuse(at: now) }
        deadline = now.addingTimeInterval(Self.attemptDuration)
        guard ACMEInputRules.isAcceptableURL(directoryURL) else { return fail(.unexpectedResponse, at: now) }
        return request(.directory, at: now)
    }

    mutating func receive(_ response: ACMEHTTPResponse, at now: Date) -> Step {
        if let result { return .finished(result) }
        guard let request = inFlight else { return misuse(at: now) }
        inFlight = nil

        if let value = response.firstHeader(named: "Replay-Nonce"), ACMEInputRules.isAcceptableNonce(value) {
            nonce = value
        }
        let retryAfter = response.firstHeader(named: "Retry-After").flatMap { RetryAfter.date(from: $0, receivedAt: now) }
        if let retryAfter {
            serverNotBefore = max(serverNotBefore ?? retryAfter, retryAfter)
        }
        guard now < deadline else { return fail(.timedOut, at: now) }

        guard (200..<300).contains(response.status) else {
            return handleError(response, retryAfter: retryAfter, for: request, at: now)
        }
        if request != .newNonce {
            badNonceRetries = 0
        }
        return handleSuccess(response, for: request, at: now)
    }

    mutating func transportFailed(_ error: ACMETransportError, at now: Date) -> Step {
        if let result { return .finished(result) }
        guard inFlight != nil else { return misuse(at: now) }
        inFlight = nil
        switch error {
        case .network: return fail(.network("ACME server unreachable"), at: now)
        case .timedOut: return fail(.timedOut, at: now)
        case .responseTooLarge, .invalidURL: return fail(.unexpectedResponse, at: now)
        }
    }

    mutating func resume(at now: Date) -> Step {
        if let result { return .finished(result) }
        guard inFlight == nil, let queued else { return misuse(at: now) }
        self.queued = nil
        return request(queued, at: now)
    }

    mutating func txtPublished(at now: Date) -> Step {
        if let result { return .finished(result) }
        guard awaitingPublication else { return misuse(at: now) }
        awaitingPublication = false
        guard now < deadline else { return fail(.timedOut, at: now) }
        if let challenge = challengeAfterPublication {
            challengeAfterPublication = nil
            return request(challenge, at: now)
        }
        return nextAuthorization(at: now)
    }

    mutating func txtPublishingFailed(_ failure: CertificateFailure, at now: Date) -> Step {
        if let result { return .finished(result) }
        guard awaitingPublication else { return misuse(at: now) }
        awaitingPublication = false
        return fail(failure, at: now)
    }

    private enum Request: Sendable, Equatable {
        case directory
        case newNonce
        case findAccount
        case createAccount
        case newOrder
        case authorization(String)
        case challenge(String)
        case order(OrderContext)
        case finalize
        case certificate(String)
        case diagnosis(String)
    }

    private enum OrderContext: Sendable, Equatable {
        case created
        case awaitingReady
        case awaitingIssuance
        case afterOrderNotReady
    }

    private struct OrderState: Sendable {
        let url: String
        var finalizeURL: String
        var authorizations: [String]
        var certificateURL: String?
        var error: ProblemDocument?
        var finalizeAccepted = false
        var repeated = false
        var remainingAuthorizations: [String] = []
        var remainingDiagnoses: [String] = []
    }

    private mutating func request(_ request: Request, at now: Date) -> Step {
        guard now < deadline else { return fail(.timedOut, at: now) }
        var notBefore = serverNotBefore
        if case .order = request, let pollNotBefore {
            notBefore = max(notBefore ?? pollNotBefore, pollNotBefore)
        }
        if let notBefore, notBefore > now {
            guard notBefore < deadline else { return fail(.timedOut, at: now) }
            queued = request
            return .wait(until: notBefore)
        }
        if request != .directory, request != .newNonce, nonce == nil {
            queued = request
            return transmit(.newNonce, at: now)
        }
        return transmit(request, at: now)
    }

    private mutating func transmit(_ request: Request, at now: Date) -> Step {
        switch request {
        case .directory:
            inFlight = request
            return .send(ACMEHTTPRequest(method: .get, url: directoryURL, body: []))
        case .newNonce:
            guard let directory, ACMEInputRules.hasSameOrigin(directory.newNonce, as: directoryURL) else {
                return fail(.unexpectedResponse, at: now)
            }
            inFlight = request
            return .send(ACMEHTTPRequest(method: .head, url: directory.newNonce, body: []))
        default:
            guard let nonce, let parts = signedParts(of: request),
                  ACMEInputRules.hasSameOrigin(parts.url, as: directoryURL)
            else { return fail(.unexpectedResponse, at: now) }
            let jws: JWS
            do {
                jws = try JWS(payload: parts.payload, url: parts.url, nonce: nonce, keyReference: parts.key, signedWith: accountKey)
            } catch {
                return fail(.unexpectedResponse, at: now)
            }
            self.nonce = nil
            inFlight = request
            return .send(ACMEHTTPRequest(method: .post, url: parts.url, body: jws.flattenedJSON, accept: parts.accept))
        }
    }

    private mutating func signedParts(
        of request: Request
    ) -> (url: String, payload: [UInt8], key: JWS.KeyReference, accept: String?)? {
        guard let directory else { return nil }
        if request == .findAccount || request == .createAccount {
            let payload = request == .findAccount ? ACMERequestBody.findAccount : ACMERequestBody.createAccount
            return (directory.newAccount, payload, .publicKey, nil)
        }
        guard let accountURL else { return nil }
        let kid = JWS.KeyReference.accountURL(accountURL)
        switch request {
        case .newOrder:
            return (directory.newOrder, ACMERequestBody.newOrder(domain), kid, nil)
        case .authorization(let url), .diagnosis(let url):
            return (url, ACMERequestBody.postAsGet, kid, nil)
        case .challenge(let url):
            return (url, ACMERequestBody.respondToChallenge, kid, nil)
        case .order:
            guard let order else { return nil }
            return (order.url, ACMERequestBody.postAsGet, kid, nil)
        case .finalize:
            guard let order else { return nil }
            if csr == nil {
                csr = try? CertificateSigningRequest(domain: domain, signedWith: certificateKey)
            }
            guard let csr else { return nil }
            return (order.finalizeURL, ACMERequestBody.finalize(csr), kid, nil)
        case .certificate(let url):
            return (url, ACMERequestBody.postAsGet, kid, "application/pem-certificate-chain")
        case .directory, .newNonce, .findAccount, .createAccount:
            return nil
        }
    }

    private mutating func handleError(
        _ response: ACMEHTTPResponse,
        retryAfter: Date?,
        for request: Request,
        at now: Date
    ) -> Step {
        let problem = ProblemDocument(responseBody: response.body)
        switch problem.kind {
        case .badNonce where badNonceRetries < Self.maximumBadNonceRetries:
            badNonceRetries += 1
            return self.request(request, at: now)
        case .accountDoesNotExist where request == .findAccount:
            return self.request(.createAccount, at: now)
        case .orderNotReady where request == .finalize:
            return self.request(.order(.afterOrderNotReady), at: now)
        case .rateLimited:
            return fail(.rateLimited(retryAfter: retryAfter), at: now)
        default:
            return fail(.acme(status: response.status, type: problem.type), at: now)
        }
    }

    private mutating func handleSuccess(_ response: ACMEHTTPResponse, for request: Request, at now: Date) -> Step {
        switch request {
        case .directory:
            guard response.status == 200, let directory = ACMEDirectory(body: response.body) else { return unexpected(at: now) }
            self.directory = directory
            return self.request(accountURL == nil ? .findAccount : .newOrder, at: now)

        case .newNonce:
            guard response.status == 200 || response.status == 204, nonce != nil, let queued else { return unexpected(at: now) }
            self.queued = nil
            return self.request(queued, at: now)

        case .findAccount, .createAccount:
            let accepted = request == .findAccount ? [200] : [200, 201]
            guard accepted.contains(response.status),
                  let location = response.firstHeader(named: "Location"), ACMEInputRules.isAcceptableURL(location),
                  let status = ACMEAccountStatus(body: response.body)
            else { return unexpected(at: now) }
            guard status == .valid else { return unexpected(at: now) }
            accountURL = location
            return self.request(.newOrder, at: now)

        case .newOrder:
            guard response.status == 201,
                  let location = response.firstHeader(named: "Location"), ACMEInputRules.isAcceptableURL(location),
                  let created = ACMEOrder(body: response.body)
            else { return unexpected(at: now) }
            ordersCreated += 1
            order = OrderState(url: location, finalizeURL: created.finalize, authorizations: created.authorizations)
            return handleOrder(created, context: .created, at: now)

        case .authorization:
            guard response.status == 200, let authorization = ACMEAuthorization(body: response.body) else {
                return unexpected(at: now)
            }
            return handleAuthorization(authorization, at: now)

        case .challenge:
            guard response.status == 200 || response.status == 202 else { return unexpected(at: now) }
            return nextAuthorization(at: now)

        case .order(let context):
            guard response.status == 200, let current = ACMEOrder(body: response.body) else { return unexpected(at: now) }
            return handleOrder(current, context: context, at: now)

        case .finalize:
            guard response.status == 200, let current = ACMEOrder(body: response.body) else { return unexpected(at: now) }
            order?.finalizeAccepted = true
            return handleOrder(current, context: .awaitingIssuance, at: now)

        case .certificate:
            guard response.status == 200, response.body.count <= ACMEInputRules.maximumCertificateChainByteCount,
                  let accountURL
            else { return unexpected(at: now) }
            let issued = ACMEIssuanceResult.issued(certificateChainPEM: response.body, accountURL: accountURL)
            result = issued
            return .finished(issued)

        case .diagnosis:
            guard response.status == 200, let authorization = ACMEAuthorization(body: response.body),
                  isRequestedIdentifier(authorization)
            else { return unexpected(at: now) }
            if authorization.status == .invalid {
                return fail(.validationFailed(type: Self.validationErrorType(authorization)), at: now)
            }
            return nextDiagnosis(at: now)
        }
    }

    private mutating func handleOrder(_ current: ACMEOrder, context: OrderContext, at now: Date) -> Step {
        guard Set(current.identifiers) == [requestedIdentifier], var state = order else { return unexpected(at: now) }
        state.finalizeURL = current.finalize
        state.authorizations = current.authorizations
        state.certificateURL = current.certificate
        state.error = current.error
        order = state

        switch (current.status, context) {
        case (.invalid, .created):
            return fail(.orderFailed(type: current.error?.type ?? ""), at: now)
        case (.invalid, _):
            return diagnose(at: now)

        case (.pending, .created):
            return processAuthorizations(at: now)
        case (.pending, .awaitingReady):
            return poll(.awaitingReady, at: now)
        case (.pending, .awaitingIssuance), (.pending, .afterOrderNotReady):
            guard repeatOnce() else { return unexpected(at: now) }
            return processAuthorizations(at: now)

        case (.ready, .created), (.ready, .awaitingReady):
            return request(.finalize, at: now)
        case (.ready, .awaitingIssuance), (.ready, .afterOrderNotReady):
            guard repeatOnce() else { return unexpected(at: now) }
            return request(.finalize, at: now)

        case (.processing, let c) where c == .awaitingIssuance || (c == .awaitingReady && state.finalizeAccepted):
            return poll(.awaitingIssuance, at: now)
        case (.processing, _):
            return restart(at: now)

        case (.valid, let c) where c == .awaitingIssuance || (c == .awaitingReady && state.finalizeAccepted):
            return download(at: now)
        case (.valid, _):
            return restart(at: now)
        }
    }

    private var requestedIdentifier: ACMEIdentifier {
        ACMEIdentifier(type: "dns", value: domain.name)
    }

    private mutating func repeatOnce() -> Bool {
        guard let state = order, !state.repeated else { return false }
        order?.repeated = true
        return true
    }

    private mutating func poll(_ context: OrderContext, at now: Date) -> Step {
        pollNotBefore = now.addingTimeInterval(Self.minimumPollInterval)
        return request(.order(context), at: now)
    }

    private mutating func restart(at now: Date) -> Step {
        guard ordersCreated < 2 else { return fail(.orderFailed(type: order?.error?.type ?? ""), at: now) }
        order = nil
        pollNotBefore = nil
        return request(.newOrder, at: now)
    }

    private mutating func download(at now: Date) -> Step {
        guard let url = order?.certificateURL else { return unexpected(at: now) }
        return request(.certificate(url), at: now)
    }

    private mutating func processAuthorizations(at now: Date) -> Step {
        guard let authorizations = order?.authorizations, !authorizations.isEmpty else { return unexpected(at: now) }
        order?.remainingAuthorizations = authorizations
        return nextAuthorization(at: now)
    }

    private mutating func nextAuthorization(at now: Date) -> Step {
        guard let url = order?.remainingAuthorizations.first else {
            pollNotBefore = nil
            return request(.order(.awaitingReady), at: now)
        }
        order?.remainingAuthorizations.removeFirst()
        return request(.authorization(url), at: now)
    }

    private mutating func handleAuthorization(_ authorization: ACMEAuthorization, at now: Date) -> Step {
        guard isRequestedIdentifier(authorization) else { return unexpected(at: now) }
        switch authorization.status {
        case .valid:
            return nextAuthorization(at: now)
        case .invalid:
            return fail(.validationFailed(type: Self.validationErrorType(authorization)), at: now)
        case .deactivated, .expired, .revoked:
            return fail(.orderFailed(type: order?.error?.type ?? ""), at: now)
        case .pending:
            guard let challenge = authorization.dns01Challenge?.validated else { return unexpected(at: now) }
            switch challenge.status {
            case .valid:
                return nextAuthorization(at: now)
            case .invalid:
                return fail(.validationFailed(type: authorization.dns01Challenge?.error?.type ?? ""), at: now)
            case .pending:
                return publishTXT(token: challenge.token, thenRespondTo: .challenge(challenge.url))
            case .processing:
                return publishTXT(token: challenge.token, thenRespondTo: nil)
            }
        }
    }

    private func isRequestedIdentifier(_ authorization: ACMEAuthorization) -> Bool {
        authorization.identifier == requestedIdentifier && !authorization.wildcard
    }

    private mutating func publishTXT(token: String, thenRespondTo challenge: Request?) -> Step {
        awaitingPublication = true
        challengeAfterPublication = challenge
        let keyAuthorization = KeyAuthorization(token: token, accountKey: JWK(accountKey.publicKey))
        return .publishTXT(name: domain.challengeRecordName, value: keyAuthorization.dns01TXTValue)
    }

    private static func validationErrorType(_ authorization: ACMEAuthorization) -> String {
        let failed = authorization.dns01Challenge?.error ?? authorization.challenges.lazy.compactMap(\.error).first
        return failed?.type ?? ""
    }

    private mutating func diagnose(at now: Date) -> Step {
        let authorizations = order?.authorizations ?? []
        order?.remainingDiagnoses = authorizations
        return nextDiagnosis(at: now)
    }

    private mutating func nextDiagnosis(at now: Date) -> Step {
        guard let url = order?.remainingDiagnoses.first else {
            return fail(.orderFailed(type: order?.error?.type ?? ""), at: now)
        }
        order?.remainingDiagnoses.removeFirst()
        return request(.diagnosis(url), at: now)
    }

    private mutating func unexpected(at now: Date) -> Step {
        fail(.unexpectedResponse, at: now)
    }

    private mutating func fail(_ failure: CertificateFailure, at now: Date) -> Step {
        let retryNotBefore = serverNotBefore.flatMap { $0 > now ? $0 : nil }
        let failed = ACMEIssuanceResult.failed(failure, retryNotBefore: retryNotBefore, accountURL: accountURL)
        result = failed
        inFlight = nil
        queued = nil
        return .finished(failed)
    }

    private mutating func misuse(at now: Date) -> Step {
        if let result { return .finished(result) }
        return fail(.unexpectedResponse, at: now)
    }
}

extension ACMEOrderFlow: CustomReflectable {
    var customMirror: Mirror {
        Mirror(self, children: [] as [Mirror.Child])
    }
}
