import Foundation
import SwiftailHTTP2
import SwiftailIO

extension ControlClient {
    static let watchdogTimeout = Duration.seconds(120)
    static let pingTimeout = Duration.seconds(15)

    func uploadStatus(over connection: ControlConnection) async throws {
        let status = localStatus
        let tkaHead = lockHeadText
        guard status != uploadedStatus || tkaHead != uploadedTKAHead else { return }
        guard let nodeKey = nodePublicKey else { throw ControlError.connection("Cannot report state before registration") }
        let request = MapRequest(
            nodeKey: nodeKey,
            discoKey: status.discoKey,
            hostinfo: hostinfo,
            endpoints: status.endpoints,
            endpointTypes: status.endpointTypes,
            omitPeers: true,
            tkaHead: tkaHead
        )
        let httpRequest = connection.jsonRequest("POST", path: "/machine/map", nodeKey: nodeKey)
        let body = try Self.encode(request)
        sentTKAHead = tkaHead
        try await withControlTimeout(timeouts.request) {
            var reader = try await connection.responseStream(to: httpRequest, body: body)
            try Self.check(status: reader.status, retryAfter: reader.header("retry-after"))
            while try await reader.nextChunk() != nil {}
        }
        uploadedStatus = status
        uploadedTKAHead = tkaHead
    }

    func receiveMap(over connection: ControlConnection) async throws {
        guard let nodeKey = nodePublicKey else { throw ControlError.connection("Cannot receive the map before registration") }
        let status = localStatus
        let request = MapRequest(
            compress: "",
            keepAlive: true,
            nodeKey: nodeKey,
            discoKey: status.discoKey,
            stream: true,
            hostinfo: hostinfo,
            endpoints: status.endpoints,
            endpointTypes: status.endpointTypes,
            tkaHead: lockHeadText
        )
        var reader = try await connection.responseStream(
            to: connection.jsonRequest("POST", path: "/machine/map", nodeKey: nodeKey),
            body: Self.encode(request)
        )
        lastMapActivity = .now
        try Self.check(status: reader.status, retryAfter: reader.header("retry-after"))
        mapStreamOpen = true

        var framer = MapResponseFramer()
        var session = MapSession()
        while let chunk = try await reader.nextChunk() {
            lastMapActivity = .now
            let responses: [MapResponse]
            do {
                responses = try framer.receive(chunk)
            } catch {
                throw ControlError.connection("Map frame error: \(error)")
            }
            for response in responses {
                let update: MapSession.Update
                do {
                    update = try session.apply(response, receivedAt: Date())
                } catch {
                    throw ControlError.connection("Error applying the map response: \(error)")
                }
                if let ping = update.pingRequest, queuedPings < Self.queuedPingLimit, let signals {
                    queuedPings += 1
                    signals.yield(.ping(ping))
                }
                try receivedLock(update)
            }
        }
        throw ControlError.connection("Server ended the map stream")
    }

    func accept(_ netmap: Netmap) throws {
        eventContinuation.yield(.netmap(netmap))
        if netmap.selfNode.keyExpiry != selfKeyExpiry {
            selfKeyExpiry = netmap.selfNode.keyExpiry
            selfKeyExpiryChanged?.yield()
        }
        if let expiry = selfKeyExpiry, expiry <= Date() {
            try selfKeyExpired()
        }
        renewedExpiredKey = false
        consecutiveFailures = 0
    }

    private func selfKeyExpired() throws {
        if renewedExpiredKey { throw ControlError.nodeKeyExpired }
        renewedExpiredKey = true
        rotateNodeKey = true
        needsRegistration = true
        throw SessionInterruption.nodeKeyExpired
    }

    func watchMapActivity() async throws {
        while true {
            var deadline = lastMapActivity + Self.watchdogTimeout
            if let expiry = selfKeyExpiry {
                let untilExpiry = expiry.timeIntervalSinceNow
                if untilExpiry < Self.watchdogTimeout / .seconds(1) {
                    deadline = min(deadline, .now + .seconds(max(untilExpiry, 0)))
                }
            }
            let (expiryChanges, continuation) = AsyncStream.makeStream(of: Void.self, bufferingPolicy: .bufferingNewest(1))
            selfKeyExpiryChanged = continuation
            let wake = deadline
            await withTaskGroup(of: Void.self) { group in
                group.addTask { try? await Task.sleep(until: wake, clock: .continuous) }
                group.addTask { for await _ in expiryChanges { return } }
                await group.next()
                group.cancelAll()
            }
            try Task.checkCancellation()
            if let expiry = selfKeyExpiry, expiry <= Date() {
                try selfKeyExpired()
            }
            if lastMapActivity + Self.watchdogTimeout <= .now {
                throw ControlError.connection("No data arrived on the map stream for 120 seconds")
            }
        }
    }

    func handle(_ signals: AsyncStream<SessionSignal>, over connection: ControlConnection) async throws {
        for await signal in signals {
            switch signal {
            case .statusChanged:
                isStatusChangeQueued = false
                try await uploadStatusRetrying(over: connection)
            case .loginRequested:
                throw SessionInterruption.loginRequested
            case .ping(let ping):
                queuedPings -= 1
                guard ping.types.isEmpty, !ping.url.isEmpty, ping.url != lastPingURL else { continue }
                lastPingURL = ping.url
                await answer(ping, over: connection)
            }
        }
    }

    private func uploadStatusRetrying(over connection: ControlConnection) async throws {
        var failures = 0
        while true {
            do {
                try await uploadStatus(over: connection)
                return
            } catch SessionInterruption.rateLimited(let wait) {
                try await Task.sleep(for: wait, clock: .continuous)
            } catch ControlError.http {
                failures += 1
                try await Task.sleep(for: Backoff.delay(failures: failures, maximum: RetryPolicy.maximumBackoff, jitter: .random(in: 0..<1)), clock: .continuous)
            }
        }
    }

    private func answer(_ ping: PingRequest, over connection: ControlConnection) async {
        guard let url = URL(string: ping.url), ["http", "https"].contains(url.scheme?.lowercased()) else { return }
        if ping.urlIsNoise {
            var path = url.path(percentEncoded: true)
            if path.isEmpty { path = "/" }
            if let query = url.query(percentEncoded: true) { path += "?" + query }
            let request = HTTP2ClientConnection.Request(method: "HEAD", path: path, authority: connection.authority)
            _ = try? await withControlTimeout(Self.pingTimeout) {
                try await connection.responseStream(to: request, body: nil).status
            }
        } else {
            var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 15)
            request.httpMethod = "HEAD"
            _ = try? await URLSession.shared.data(for: request)
        }
    }
}
