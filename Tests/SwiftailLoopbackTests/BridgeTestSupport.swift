import CryptoKit
import Foundation
import SwiftailBase
import SwiftailControl
import SwiftailEngine
import Synchronization
import Testing
@testable import Swiftail
@testable import SwiftailLoopback

enum BridgeTestSupport {
    static let selfIdentity = PeerIdentity(
        stableID: "nStableSelf", name: "rd-mac-1a2b3c4d.tail0001.ts.net", computedName: "rd-mac-1a2b3c4d",
        loginName: "alice@example.com")

    static func netmap(
        selfAddresses: [String] = ["100.64.0.1/32", "fd7a:115c:a1e0::1/128"], withProfile: Bool = true
    ) throws -> Netmap {
        let addresses = selfAddresses.map { "\"\($0)\"" }.joined(separator: ",")
        let key = "nodekey:" + [UInt8](repeating: 0x11, count: 32).hex
        let selfNode = #"{"ID":1,"StableID":"nStableSelf","Name":"rd-mac-1a2b3c4d.tail0001.ts.net.","User":101,"#
            + #""Key":"\#(key)","Addresses":[\#(addresses)],"MachineAuthorized":true}"#
        let profiles = withProfile ? #"{"ID":101,"LoginName":"alice@example.com"}"# : ""
        let json = #"{"Node":\#(selfNode),"Peers":[],"UserProfiles":[\#(profiles)],"Domain":"tail0001.ts.net"}"#
        let response = try JSONDecoder().decode(MapResponse.self, from: Data(json.utf8))
        var session = MapSession()
        return try #require(try session.apply(response, receivedAt: Date()).netmap)
    }

    static func withRunningNode(
        _ netmap: Netmap, _ body: (TailnetNode, _ stop: @escaping @Sendable () async -> Void) async throws -> Void
    ) async throws {
        let directory = FileManager.default.temporaryDirectory.appending(path: "swiftail-bridge-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let configuration = NodeConfiguration(
            stateDirectory: directory, hostname: "rd-mac-1a2b3c4d",
            controlURL: try #require(URL(string: "http://127.0.0.1:9")))
        let node = try TailnetNode(configuration: configuration, device: .inProcess)
        let stopping = Mutex(false)
        let run = Task {
            do throws(NodeError) {
                try await node.run()
            } catch {
                if !stopping.withLock({ $0 }) { Issue.record("run() ended during the test: \(error)") }
            }
        }
        let stop: @Sendable () async -> Void = {
            stopping.withLock { $0 = true }
            run.cancel()
            _ = await run.result
        }
        do {
            try await waitUntil("run() started") { await node.isRunning }
            await node.prepareForTesting(netmap)
            try await body(node, stop)
        } catch {
            await stop()
            throw error
        }
        await stop()
    }

    static func connectedPair(
        _ node: TailnetNode, port: UInt16 = 9_000
    ) async throws -> (client: TailnetConnection, server: TailnetConnection, listener: TailnetListener) {
        let listener = try await node.listen(port: port)
        let client = try await node.connect(to: "100.64.0.1", port: port)
        var connections = listener.makeAsyncIterator()
        let server = try #require(await connections.next())
        return (client, server, listener)
    }

    struct Bridged {
        var client: TailnetConnection
        var server: TailnetConnection
        var listener: TailnetListener
        var peer: PeerConnection
        var forwarding: Task<LoopbackBridgeError?, Never>

        func finished() async -> LoopbackBridgeError? {
            let forwarding = forwarding
            return await withTaskCancellationHandler { await forwarding.value } onCancel: { forwarding.cancel() }
        }
    }

    static func bridge(
        _ node: TailnetNode, _ bridge: LoopbackBridge, to server: PlainLoopbackServer, port: UInt16 = 9_000
    ) async throws -> Bridged {
        let pair = try await connectedPair(node, port: port)
        let forwarding = forward(pair.server, with: bridge, toLoopbackPort: server.port)
        let peer = try await server.next()
        return Bridged(client: pair.client, server: pair.server, listener: pair.listener, peer: peer, forwarding: forwarding)
    }

    static func forward(
        _ connection: TailnetConnection, with bridge: LoopbackBridge, toLoopbackPort port: UInt16
    ) -> Task<LoopbackBridgeError?, Never> {
        Task {
            do throws(LoopbackBridgeError) {
                try await bridge.forward(connection, toLoopbackPort: port)
                return nil
            } catch {
                return error
            }
        }
    }

    static func waitUntil(_ what: String, _ condition: () async -> Bool) async throws {
        for _ in 0..<500 {
            if await condition() { return }
            try await Task.sleep(for: .milliseconds(10))
        }
        Issue.record("Did not happen within 5 seconds: \(what)")
        throw CancellationError()
    }

    static func pattern(_ length: Int, seed: UInt8 = 0) -> [UInt8] {
        (0..<length).map { UInt8(truncatingIfNeeded: ($0 &* 31) ^ ($0 >> 9) &+ Int(seed)) }
    }

    static func digest(_ bytes: [UInt8]) -> SHA256.Digest {
        SHA256.hash(data: bytes)
    }

    static func readToEnd(_ connection: TailnetConnection) async throws -> [UInt8] {
        var received: [UInt8] = []
        while let chunk = try await connection.read() { received += chunk }
        return received
    }

    static func error<T>(_ body: () async throws -> T) async -> ConnectionError? {
        do {
            _ = try await body()
            return nil
        } catch let error as ConnectionError {
            return error
        } catch {
            Issue.record("Expected ConnectionError, got \(error)")
            return nil
        }
    }
}

extension TailnetNode {
    func prepareForTesting(_ netmap: Netmap) {
        engine = TailnetEngine(nodeKey: Curve25519.KeyAgreement.PrivateKey(), discoKey: .zero, now: .now, wallClock: Date())
        apply(netmap)
        announce(stateMachine.connected())
    }
}
