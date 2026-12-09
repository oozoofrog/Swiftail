import SwiftailCrypto

struct PairingJoinerSession: Sendable {
    typealias Instant = ContinuousClock.Instant

    static let decisionTimeout = Duration.seconds(130)

    enum Action: Sendable, Equatable {
        case send([UInt8])
        case awaitingApproval(confirmationCode: String)
        case finish(Result<Approval, PairingError>)
    }

    struct Approval: Sendable, Equatable {
        var stableID: String
        var name: String
    }

    private enum Phase: Sendable {
        case challenge
        case accepted(PairingProofTranscript)
        case decision(PairingTranscript)
        case finished
    }

    let hello: [UInt8]
    private(set) var deadline: Instant?

    private let offer: PairingOffer
    private let nonce: [UInt8]
    private let deviceName: DeviceName
    private let endpoints: PairingEndpoints
    private var phase = Phase.challenge
    private var buffer: [UInt8] = []

    init(
        offer: PairingOffer, deviceName: DeviceName, nonce: [UInt8], endpoints: PairingEndpoints,
        challengeDeadline: Instant
    ) {
        self.offer = offer
        self.nonce = nonce
        self.deviceName = deviceName
        self.endpoints = endpoints
        hello = PairingMessage.Hello(
            commitment: PairingTranscript.commitment(toJoinerNonce: nonce), deviceName: deviceName
        ).encoded
        deadline = challengeDeadline
    }

    mutating func receive(_ bytes: [UInt8], at now: Instant) -> [Action] {
        buffer += bytes
        var actions: [Action] = []
        while true {
            switch phase {
            case .challenge:
                switch PairingMessage.Challenge.parse(buffer) {
                case .incomplete:
                    return actions
                case .invalid:
                    return actions + finish(.failure(.protocolViolation))
                case .complete(let challenge, let length):
                    guard length == buffer.count else { return actions + finish(.failure(.protocolViolation)) }
                    guard challenge.status == .proceed else { return actions + finish(.failure(.rejected)) }
                    buffer = []
                    let proofTranscript = PairingProofTranscript(
                        joinerNonce: nonce, hostCommitment: challenge.commitment, offerHost: offer.host,
                        offerPort: offer.port, deviceName: deviceName.bytes, endpoints: endpoints)
                    phase = .accepted(proofTranscript)
                    deadline = now + Self.decisionTimeout
                    let proof = PairingMessage.Proof(nonce: nonce, code: proofTranscript.proof(secret: offer.secret))
                    return actions + [.send(proof.encoded)]
                }

            case .accepted(let proofTranscript):
                guard buffer.count >= PairingMessage.Accepted.length else { return actions }
                guard let accepted = PairingMessage.Accepted(Array(buffer.prefix(PairingMessage.Accepted.length))),
                      let transcript = proofTranscript.opened(with: accepted.nonce),
                      constantTimeEqual(accepted.code, transcript.accepted(secret: offer.secret))
                else { return actions + finish(.failure(.hostNotVerified)) }
                buffer.removeFirst(PairingMessage.Accepted.length)
                phase = .decision(transcript)
                actions.append(.awaitingApproval(confirmationCode: transcript.confirmationCode(secret: offer.secret)))

            case .decision(let transcript):
                switch PairingMessage.Decision.frame(buffer) {
                case .incomplete:
                    return actions
                case .invalid:
                    return actions + finish(.failure(.protocolViolation))
                case .complete(let frame, let length):
                    guard length == buffer.count else { return actions + finish(.failure(.protocolViolation)) }
                    guard constantTimeEqual(
                        frame.code, transcript.decisionCode(for: frame.body, secret: offer.secret))
                    else { return actions + finish(.failure(.hostNotVerified)) }
                    switch PairingMessage.Decision(body: frame.body) {
                    case .approved(let stableID, let name):
                        return actions + finish(.success(Approval(stableID: stableID, name: name)))
                    case .denied:
                        return actions + finish(.failure(.denied))
                    case .timedOut:
                        return actions + finish(.failure(.timedOut))
                    case nil:
                        return actions + finish(.failure(.protocolViolation))
                    }
                }

            case .finished:
                return actions
            }
        }
    }

    mutating func connectionEnded() -> [Action] {
        switch phase {
        case .challenge: finish(.failure(.unreachable))
        case .accepted: finish(.failure(.rejected))
        case .decision: finish(.failure(.protocolViolation))
        case .finished: []
        }
    }

    mutating func advance(to now: Instant) -> [Action] {
        guard let deadline, now >= deadline else { return [] }
        if case .challenge = phase { return finish(.failure(.unreachable)) }
        return finish(.failure(.timedOut))
    }

    private mutating func finish(_ result: Result<Approval, PairingError>) -> [Action] {
        phase = .finished
        deadline = nil
        buffer = []
        return [.finish(result)]
    }
}
