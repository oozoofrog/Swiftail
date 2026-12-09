import CryptoKit
import Foundation
import os
import SwiftailBase
import SwiftailIO
import SwiftailTKA

enum AuthKey {
    static func controlValue(of authKey: String) -> String {
        guard let marker = authKey.range(of: "--TL") else { return authKey }
        return String(authKey[..<marker.lowerBound])
    }

    static func wrapped(in authKey: String?) throws(ControlError) -> WrappedAuthKey? {
        guard let authKey else { return nil }
        do {
            return try WrappedAuthKey(parsing: authKey)
        } catch {
            throw .invalidConfiguration("Could not parse the tailnet lock portion of the auth key (after --TL)")
        }
    }
}

extension ControlClient {
    static let maximumRegisterResponseSize = 1 << 20
    static let maximumRejectionLength = 200

    func prepareRegistration() throws(ControlError) {
        wrappedAuthKey = try AuthKey.wrapped(in: configuration.authKey)
        identity = try identityStore.loadOrCreate()
    }

    func register(over connection: ControlConnection) async throws {
        let loginRequest = loginRequests
        var attempt: PendingRegistration
        if let pendingRegistration {
            attempt = pendingRegistration
        } else if !rotateNodeKey, let nodeKey = identity.nodeKey {
            attempt = PendingRegistration(nodeKey: nodeKey, oldNodeKey: .zero, followup: "")
        } else {
            attempt = PendingRegistration(nodeKey: .init(), oldNodeKey: identity.nodePublicKey ?? .zero, followup: "")
        }
        var regenerated = false
        var resignRequested = false
        var previousSignature: [UInt8]?
        var repeatedURLs = 0

        while true {
            let publicKey = NodePublicKey(attempt.nodeKey.publicKey)
            let auth = publicKey == identity.nodePublicKey
                ? nil
                : configuration.authKey.map { RegisterResponseAuth(authKey: AuthKey.controlValue(of: $0)) }
            let signature = try nodeKeySignature(
                for: publicKey, oldNodeKey: attempt.oldNodeKey, resigning: previousSignature, sendsAuthKey: auth != nil
            )
            previousSignature = nil
            let request = RegisterRequest(
                nodeKey: publicKey,
                oldNodeKey: attempt.oldNodeKey,
                nlKey: identity.lockPublicKey,
                auth: auth,
                followup: attempt.followup,
                hostinfo: hostinfo,
                ephemeral: configuration.ephemeral,
                nodeKeySignature: signature
            )
            let httpRequest = connection.jsonRequest("POST", path: "/machine/register", nodeKey: publicKey)
            let body = try Self.encode(request)
            let response: ControlConnection.Response
            if attempt.followup.isEmpty {
                response = try await withControlTimeout(timeouts.request) {
                    try await connection.response(to: httpRequest, body: body, limit: Self.maximumRegisterResponseSize)
                }
            } else {
                response = try await untilLoginRequested(timeout: timeouts.followup) {
                    try await connection.response(to: httpRequest, body: body, limit: Self.maximumRegisterResponseSize)
                }
            }
            try Self.check(status: response.status, retryAfter: response.headers.first { $0.name == "retry-after" }?.value)
            guard let decoded = try? JSONDecoder().decode(RegisterResponse.self, from: Data(response.body)) else {
                throw ControlError.connection("Could not parse the registration response")
            }

            if !decoded.error.isEmpty {
                let message = Self.rejectionMessage(decoded.error, authKey: configuration.authKey)
                throw request.auth == nil ? ControlError.registrationRejected(message) : ControlError.authKeyRejected(message)
            }
            if !decoded.nodeKeySignature.isEmpty {
                guard !resignRequested else { throw ControlError.connection("Server requested re-signing again") }
                resignRequested = true
                previousSignature = decoded.nodeKeySignature
                attempt = PendingRegistration(nodeKey: .init(), oldNodeKey: identity.nodePublicKey ?? .zero, followup: "")
                pendingRegistration = nil
                continue
            }
            if decoded.nodeKeyExpired {
                guard !regenerated else { throw ControlError.nodeKeyExpired }
                regenerated = true
                attempt = PendingRegistration(nodeKey: .init(), oldNodeKey: identity.nodePublicKey ?? .zero, followup: "")
                pendingRegistration = nil
                continue
            }
            if !decoded.authURL.isEmpty {
                guard let url = URL(string: decoded.authURL), ["http", "https"].contains(url.scheme?.lowercased()) else {
                    throw ControlError.connection("Server returned an invalid AuthURL")
                }
                guard loginRequests == loginRequest else { throw SessionInterruption.loginRequested }
                if decoded.authURL == attempt.followup {
                    repeatedURLs += 1
                    try await Task.sleep(for: Backoff.delay(failures: repeatedURLs, maximum: RetryPolicy.maximumBackoff, jitter: .random(in: 0..<1)), clock: .continuous)
                    guard loginRequests == loginRequest else { throw SessionInterruption.loginRequested }
                } else {
                    repeatedURLs = 0
                    eventContinuation.yield(.loginRequired(url))
                }
                attempt.followup = decoded.authURL
                pendingRegistration = attempt
                continue
            }

            identity.nodeKey = attempt.nodeKey
            try identityStore.save(identity)
            pendingRegistration = nil
            if loginRequests == loginRequest {
                rotateNodeKey = false
                needsRegistration = false
            }
            eventContinuation.yield(.registered(publicKey))
            return
        }
    }

    private func nodeKeySignature(
        for nodeKey: NodePublicKey, oldNodeKey: NodePublicKey, resigning previous: [UInt8]?, sendsAuthKey: Bool
    ) throws(ControlError) -> [UInt8] {
        if !oldNodeKey.isZero, let previous {
            do {
                return try NodeKeySignature.resigned(previous, for: nodeKey, with: identity.lockKey)
            } catch {
                Self.lockLog.error("Could not re-sign, so registering without a signature (\(String(describing: error), privacy: .public))")
                return []
            }
        }
        guard sendsAuthKey, let wrappedAuthKey else { return [] }
        do {
            return try wrappedAuthKey.keySignature(for: nodeKey)
        } catch {
            throw .connection("Could not sign the node key with the signed auth key")
        }
    }

    private func untilLoginRequested(
        timeout: Duration,
        _ operation: @escaping @Sendable () async throws -> ControlConnection.Response
    ) async throws -> ControlConnection.Response {
        let (requests, continuation) = AsyncStream.makeStream(of: Void.self, bufferingPolicy: .bufferingNewest(1))
        followupInterrupt = continuation
        defer {
            followupInterrupt = nil
            continuation.finish()
        }
        return try await racing(
            { try await withControlTimeout(timeout, operation) },
            against: requests,
            throwing: SessionInterruption.loginRequested
        )
    }

    static func rejectionMessage(_ message: String, authKey: String?) -> String {
        var message = message
        if let authKey {
            for secret in [authKey, AuthKey.controlValue(of: authKey)] where !secret.isEmpty {
                message = message.replacingOccurrences(of: secret, with: "<redacted>")
            }
        }
        guard message.count > maximumRejectionLength else { return message }
        return String(message.prefix(maximumRejectionLength)) + "…"
    }

    static func check(status: Int, retryAfter: String?) throws {
        switch status {
        case 200:
            return
        case 429:
            throw SessionInterruption.rateLimited(RetryPolicy.retryAfter(retryAfter, now: Date(), jitter: .random(in: 0..<1)))
        case 503 where retryAfter != nil:
            throw SessionInterruption.rateLimited(RetryPolicy.retryAfter(retryAfter, now: Date(), jitter: .random(in: 0..<1)))
        default:
            throw ControlError.http(status: status)
        }
    }

    static func encode(_ value: some Encodable) throws -> [UInt8] {
        do {
            return Array(try JSONEncoder().encode(value))
        } catch {
            throw ControlError.connection("Could not encode the request as JSON")
        }
    }
}
