import CryptoKit
import SwiftailBase
import SwiftailDERP

struct DERPTestNode: Sendable {
    let privateKey: Curve25519.KeyAgreement.PrivateKey
    let publicKey: NodePublicKey
    let client: DERPClient

    init(server: DERPServer, privateKey: Curve25519.KeyAgreement.PrivateKey = Curve25519.KeyAgreement.PrivateKey()) {
        self.privateKey = privateKey
        publicKey = NodePublicKey(privateKey.publicKey)
        client = DERPClient(servers: [server], privateKey: privateKey, isPreferred: true)
    }
}

func running<Result: Sendable>(
    _ node: DERPTestNode, _ body: () async throws -> Result
) async throws -> Result {
    try await withThrowingTaskGroup(of: Void.self) { group in
        group.addTask { await node.client.run() }
        defer { group.cancelAll() }
        return try await body()
    }
}

struct WaitTimeout: Error, CustomStringConvertible {
    let description: String
}

struct DERPWatcher {
    private let stream: AsyncStream<DERPClient.Event>
    private(set) var connectedCount = 0
    private(set) var disconnectedCount = 0

    init(_ node: DERPTestNode) {
        stream = node.client.events
    }

    mutating func waitForConnected(timeout: Duration = .seconds(20)) async throws {
        _ = try await wait("connected", timeout: timeout) { event in
            if case .connected = event { true } else { nil }
        }
    }

    mutating func waitForPacket(_ expected: [UInt8], timeout: Duration = .seconds(20)) async throws -> NodePublicKey {
        try await wait("\(expected.count)-byte packet", timeout: timeout) { event in
            if case let .packet(bytes, from: sender) = event, bytes == expected { sender } else { nil }
        }
    }

    mutating func waitForPeerGone(_ peer: NodePublicKey, timeout: Duration = .seconds(20)) async throws {
        _ = try await wait("peerGone", timeout: timeout) { event in
            if case let .peerGone(gone) = event, gone == peer { true } else { nil }
        }
    }

    private mutating func wait<Value: Sendable>(
        _ description: String, timeout: Duration, _ match: (DERPClient.Event) -> Value?
    ) async throws -> Value {
        let deadline = ContinuousClock.now.advanced(by: timeout)
        while true {
            let remaining = deadline - ContinuousClock.now
            guard remaining > .zero else { throw WaitTimeout(description: "Timed out waiting for \(description) (\(timeout))") }
            let event = try await Self.next(from: stream, waitingFor: description, timeout: remaining)
            switch event {
            case .connected: connectedCount += 1
            case .disconnected: disconnectedCount += 1
            case .attemptFailed, .packet, .peerGone: break
            }
            if let value = match(event) { return value }
        }
    }

    private static func next(
        from stream: AsyncStream<DERPClient.Event>, waitingFor description: String, timeout: Duration
    ) async throws -> DERPClient.Event {
        try await withThrowingTaskGroup(of: DERPClient.Event.self) { group in
            defer { group.cancelAll() }
            group.addTask {
                for await event in stream { return event }
                throw WaitTimeout(description: "Event stream ended while waiting for \(description)")
            }
            group.addTask {
                try await Task.sleep(for: timeout, clock: .continuous)
                throw WaitTimeout(description: "Timed out waiting for \(description) (\(timeout))")
            }
            guard let event = try await group.next() else { throw WaitTimeout(description: "No event for \(description)") }
            return event
        }
    }
}

func establishPath(
    from sender: DERPTestNode, to receiver: DERPTestNode, receiverWatcher: inout DERPWatcher
) async throws {
    let probe = Array("probe".utf8)
    try await withThrowingTaskGroup(of: Void.self) { group in
        group.addTask {
            while true {
                await sender.client.send(probe, to: receiver.publicKey)
                try await Task.sleep(for: .milliseconds(200), clock: .continuous)
            }
        }
        defer { group.cancelAll() }
        _ = try await receiverWatcher.waitForPacket(probe)
    }
}

func samplePacket(size: Int) -> [UInt8] {
    (0..<size).map { UInt8($0 % 251) }
}
