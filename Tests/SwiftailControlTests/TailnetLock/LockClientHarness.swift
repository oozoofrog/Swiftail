import CryptoKit
import Foundation
import Synchronization
import Testing

import SwiftailBase
@testable import SwiftailControl
@testable import SwiftailTKA

struct LockWorld: Sendable {
    let signer = LockTesting.Signer()
    let identity = NodeIdentity(machineKey: .init(), nodeKey: .init())
    let selfKey: NodePublicKey
    let authority: Authority
    let signedPeer = LockTesting.newNodeKey()
    let unsignedPeer = LockTesting.newNodeKey()
    let apiOnlyPeer = LockTesting.newNodeKey()

    init() throws {
        selfKey = try #require(identity.nodePublicKey)
        authority = try Authority(bootstrappingWith: LockTesting.checkpoint(trusting: [signer], signedBy: signer))
    }

    var head: AUMHash { authority.head }

    func peers() throws -> [String] {
        [
            LockTesting.peerJSON(2, key: signedPeer, signature: try signer.signature(for: signedPeer)),
            LockTesting.peerJSON(3, key: unsignedPeer),
            LockTesting.peerJSON(4, key: apiOnlyPeer, apiOnly: true),
        ]
    }

    func map(
        selfSigned: Bool = true, hasCapability: Bool = true, lock: String? = nil, extraPeers: [String] = [], _ extra: String = ""
    ) throws -> String {
        let signature = selfSigned ? try signer.signature(for: selfKey, rotationKey: identity.lockKey.publicKey) : []
        let lockField = lock ?? LockTesting.tkaInfo(head: head)
        return LockTesting.mapJSON(
            selfNode: LockTesting.selfJSON(key: selfKey, signature: signature, hasCapability: hasCapability),
            peers: try peers() + extraPeers, lock: lockField.isEmpty ? nil : lockField, extra
        )
    }

    static let noTKAInfo = ""
}

extension ControlClient.Timeouts {
    static var lockTesting: ControlClient.Timeouts {
        var timeouts = ControlClient.Timeouts()
        timeouts.tkaRequest = .seconds(10)
        timeouts.lockRetry = .milliseconds(50)...Duration.milliseconds(200)
        return timeouts
    }
}

final class LockRun: Sendable {
    let client: ControlClient
    let server: LockFakeControlServer
    let directory: URL
    private let received = Mutex<[Netmap]>([])

    init(client: ControlClient, server: LockFakeControlServer, directory: URL) {
        self.client = client
        self.server = server
        self.directory = directory
    }

    var netmaps: [Netmap] { received.withLock { $0 } }
    fileprivate func record(_ netmap: Netmap) { received.withLock { $0.append(netmap) } }

    var storeURL: URL { directory.appending(path: TailnetLockStore.fileName) }

    func latest(_ what: String, where condition: (Netmap) -> Bool) async throws -> Netmap {
        var matched: Netmap?
        try await eventually(what) {
            matched = netmaps.last.flatMap { condition($0) ? $0 : nil }
            return matched != nil
        }
        return try #require(matched)
    }

    var uploadedHeads: [String] {
        server.requests(to: "/machine/map").map(\.object).filter { $0["Stream"] as? Bool != true }.map { $0["TKAHead"] as? String ?? "" }
    }
}

func eventually(_ what: String, within duration: Duration = .seconds(30), _ condition: () async -> Bool) async throws {
    let deadline = ContinuousClock.now + duration
    while await !condition() {
        guard ContinuousClock.now < deadline else {
            Issue.record("Did not occur within \(duration): \(what)")
            throw CancellationError()
        }
        try await Task.sleep(for: .milliseconds(5))
    }
}

@Suite("Control client: Tailnet lock disablement secret", .serialized, .timeLimit(.minutes(3)))
struct LockDisablementTests {
    typealias Server = LockFakeControlServer
}

func withEnforcingClient(
    _ world: LockWorld, extraPeers: [String] = [], _ body: (LockRun, Netmap) async throws -> Void
) async throws {
    try await withLockClient(world, prepare: { server, _ in
        server.updateLock { $0.authority = world.authority }
        server.setMapResponse(try world.map(extraPeers: extraPeers))
    }) { run in
        try await body(run, try await run.latest("Filtered netmap") { $0.tailnetLock.mode == .enforcing })
    }
}

func withLockClient<T: Sendable>(
    _ world: LockWorld,
    directory: URL? = nil,
    timeouts: ControlClient.Timeouts = .lockTesting,
    prepare: (LockFakeControlServer, URL) throws -> Void,
    _ body: (LockRun) async throws -> T
) async throws -> T {
    let server = try LockFakeControlServer()
    defer { server.close() }
    let stateDirectory = directory ?? FileManager.default.temporaryDirectory.appending(path: "swiftail-lock-\(UUID().uuidString)")
    defer {
        if directory == nil {
            try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: stateDirectory.path)
            try? FileManager.default.removeItem(at: stateDirectory)
        }
    }
    let store = NodeIdentityStore(directory: stateDirectory)
    try store.save(world.identity)
    try prepare(server, stateDirectory)
    let url = try await server.start()
    let client = ControlClient(
        configuration: .init(serverURL: url, hostname: "rd-mac-1a2b3c4d"), identityStore: store, timeouts: timeouts
    )
    let run = LockRun(client: client, server: server, directory: stateDirectory)
    let observing = Task {
        for await event in client.events {
            if case .netmap(let netmap) = event { run.record(netmap) }
        }
    }
    let running = Task { try await client.run() }
    let outcome: Result<T, any Error>
    do {
        outcome = .success(try await body(run))
    } catch {
        outcome = .failure(error)
    }
    running.cancel()
    _ = await running.result
    await observing.value
    return try outcome.get()
}
