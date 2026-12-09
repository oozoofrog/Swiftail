import Foundation
import Swiftail
import SwiftailCrypto

struct PairingHostMachine: Sendable {
    typealias SessionID = UInt64
    typealias Instant = ContinuousClock.Instant

    static let sessionLimit = 8
    static let sessionLimitPerPeer = 2
    static let proofTimeout = Duration.seconds(10)
    static let decisionTimeout = Duration.seconds(120)

    enum Action: Sendable {
        case send([UInt8])
        case requestDecision(PairingRequest)
        case save(PairedPeer)
        case finish(Ending)
    }

    enum Ending: String, Sendable {
        case limitReached = "Reached the limit for connections in progress"
        case peerLimitReached = "Reached the limit for connections in progress from this node"
        case unknownPeer = "Peer identity unknown"
        case noOffer = "No open offer"
        case malformed = "Bytes outside the protocol"
        case wrongProof = "Invalid proof"
        case proofTimedOut = "Proof did not arrive before the deadline"
        case disconnected = "Peer disconnected"
        case denied = "App denied approval"
        case decisionTimedOut = "Approval timed out"
        case identityChanged = "Peer identity changed at approval"
        case hostIdentityUnknown = "Host identity unknown"
        case storeFailed = "Could not save to the paired peer list"
        case paired = "Paired"
    }

    private struct OpenOffer: Sendable {
        let serial: UInt64
        let offer: PairingOffer
    }

    private struct Approval: Sendable {
        let transcript: PairingTranscript
        let secret: [UInt8]
        let deviceName: String

        func message(_ decision: PairingMessage.Decision) -> [UInt8] {
            decision.body + transcript.decisionCode(for: decision.body, secret: secret)
        }
    }

    private enum Phase: Sendable {
        case hello(buffer: [UInt8])
        case proof(buffer: [UInt8], hello: PairingMessage.Hello, offerSerial: UInt64)
        case decision(Approval, deadline: Instant)
        case saving(Approval, approved: PairingMessage.Decision)
    }

    private struct Session: Sendable {
        let peer: PeerIdentity
        let endpoints: PairingEndpoints
        let nonce: [UInt8]

        var commitment: [UInt8] { PairingTranscript.commitment(toHostNonce: nonce) }
        let acceptedAt: Instant
        var phase: Phase
    }

    private var offer: OpenOffer?
    private var nextOfferSerial: UInt64 = 0
    private var sessions: [SessionID: Session] = [:]

    var hasOpenOffer: Bool { offer != nil }
    var openOfferExpiry: Date? { offer?.offer.expires }
    var sessionCount: Int { sessions.count }

    mutating func open(_ offer: PairingOffer) {
        nextOfferSerial += 1
        self.offer = OpenOffer(serial: nextOfferSerial, offer: offer)
    }

    mutating func closeOffer() {
        offer = nil
    }

    mutating func expireOffer(at wallClock: Date) -> Bool {
        guard let offer, wallClock >= offer.offer.expires else { return false }
        self.offer = nil
        return true
    }

    mutating func accept(
        _ id: SessionID, from peer: PeerIdentity?, endpoints: PairingEndpoints, nonce: [UInt8], at now: Instant
    ) -> [Action] {
        guard sessions.count < Self.sessionLimit else { return [.finish(.limitReached)] }
        guard let peer else { return [.finish(.unknownPeer)] }
        guard sessions.values.filter({ $0.peer.stableID == peer.stableID }).count < Self.sessionLimitPerPeer else {
            return [.finish(.peerLimitReached)]
        }
        sessions[id] = Session(
            peer: peer, endpoints: endpoints, nonce: nonce, acceptedAt: now, phase: .hello(buffer: []))
        return []
    }

    mutating func receive(_ bytes: [UInt8], on id: SessionID, wallClock: Date, now: Instant) -> [Action] {
        guard var session = sessions[id] else { return [] }
        switch session.phase {
        case .hello(let buffer):
            let buffer = buffer + bytes
            switch PairingMessage.Hello.parse(buffer) {
            case .incomplete:
                session.phase = .hello(buffer: buffer)
                sessions[id] = session
                return []
            case .complete(let hello, let length) where length == buffer.count:
                guard let offer = usableOffer(at: wallClock) else {
                    let challenge = PairingMessage.Challenge(status: .noOffer, commitment: session.commitment)
                    return finish(id, .noOffer, sending: challenge.encoded)
                }
                session.phase = .proof(buffer: [], hello: hello, offerSerial: offer.serial)
                sessions[id] = session
                return [.send(PairingMessage.Challenge(status: .proceed, commitment: session.commitment).encoded)]
            case .complete, .invalid:
                return finish(id, .malformed)
            }

        case .proof(let buffer, let hello, let offerSerial):
            let buffer = buffer + bytes
            guard buffer.count >= PairingMessage.Proof.length else {
                session.phase = .proof(buffer: buffer, hello: hello, offerSerial: offerSerial)
                sessions[id] = session
                return []
            }
            guard let proof = PairingMessage.Proof(buffer),
                  PairingTranscript.commitment(toJoinerNonce: proof.nonce) == hello.commitment
            else { return finish(id, .malformed) }
            guard let offer = usableOffer(at: wallClock), offer.serial == offerSerial else {
                return finish(id, .noOffer)
            }
            let secret = offer.offer.secret
            let proofTranscript = PairingProofTranscript(
                joinerNonce: proof.nonce, hostCommitment: session.commitment, offerHost: offer.offer.host,
                offerPort: offer.offer.port, deviceName: hello.deviceName.bytes, endpoints: session.endpoints)
            guard constantTimeEqual(proof.code, proofTranscript.proof(secret: secret)),
                  let transcript = proofTranscript.opened(with: session.nonce)
            else { return finish(id, .wrongProof) }
            self.offer = nil
            let approval = Approval(transcript: transcript, secret: secret, deviceName: hello.deviceName.text)
            session.phase = .decision(approval, deadline: now + Self.decisionTimeout)
            sessions[id] = session
            let request = PairingRequest(
                peer: session.peer, deviceName: approval.deviceName,
                confirmationCode: transcript.confirmationCode(secret: secret))
            let accepted = PairingMessage.Accepted(nonce: session.nonce, code: transcript.accepted(secret: secret))
            return [.send(accepted.encoded), .requestDecision(request)]

        case .decision, .saving:
            return finish(id, .disconnected)
        }
    }

    mutating func connectionEnded(_ id: SessionID) -> [Action] {
        finish(id, .disconnected)
    }

    func deadline(of id: SessionID) -> Instant? {
        guard let session = sessions[id] else { return nil }
        switch session.phase {
        case .hello, .proof: return session.acceptedAt + Self.proofTimeout
        case .decision(_, let deadline): return deadline
        case .saving: return nil
        }
    }

    mutating func advance(_ id: SessionID, to now: Instant) -> [Action] {
        guard let session = sessions[id], let deadline = deadline(of: id), now >= deadline else { return [] }
        if case .decision(let approval, _) = session.phase {
            return finish(id, .decisionTimedOut, sending: approval.message(.timedOut))
        }
        return finish(id, .proofTimedOut)
    }

    mutating func decided(
        _ id: SessionID, approved: Bool, currentPeer: PeerIdentity?, host: PeerIdentity?, at wallClock: Date
    ) -> [Action] {
        guard var session = sessions[id], case .decision(let approval, _) = session.phase else { return [] }
        guard approved else { return finish(id, .denied, sending: approval.message(.denied)) }
        guard let currentPeer, currentPeer.stableID == session.peer.stableID else {
            return finish(id, .identityChanged, sending: approval.message(.denied))
        }
        guard let host,
              let decision = PairingMessage.Decision.approval(stableID: host.stableID, name: host.computedName)
        else { return finish(id, .hostIdentityUnknown, sending: approval.message(.denied)) }
        session.phase = .saving(approval, approved: decision)
        sessions[id] = session
        return [.save(PairedPeer(peer: currentPeer, deviceName: approval.deviceName, pairedAt: wallClock))]
    }

    mutating func saved(_ id: SessionID, succeeded: Bool) -> [Action] {
        guard let session = sessions[id], case .saving(let approval, let approved) = session.phase else { return [] }
        return succeeded
            ? finish(id, .paired, sending: approval.message(approved))
            : finish(id, .storeFailed, sending: approval.message(.denied))
    }

    private func usableOffer(at wallClock: Date) -> OpenOffer? {
        offer.flatMap { wallClock < $0.offer.expires ? $0 : nil }
    }

    private mutating func finish(_ id: SessionID, _ ending: Ending, sending message: [UInt8]? = nil) -> [Action] {
        let actions = finish(id, ending)
        guard let message, !actions.isEmpty else { return actions }
        return [.send(message)] + actions
    }

    private mutating func finish(_ id: SessionID, _ ending: Ending) -> [Action] {
        guard sessions.removeValue(forKey: id) != nil else { return [] }
        return [.finish(ending)]
    }
}
