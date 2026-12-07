# Swiftail AI Reference

Source-verified reference for integrating the Swiftail Swift package (`https://github.com/oozoofrog/Swiftail.git`, pre-1.0 `0.1.3`).

## 1. Requirements & Installation

- **Swift:** Swift 6 language mode (`swift-tools-version: 6.0`, strict concurrency, zero warnings).
- **Platforms:** `.iOS(.v18)`, `.macOS(.v15)`.
- **Dependencies:** Zero third-party Swift packages and no C code. Core targets use `CryptoKit`, `Network`, `Foundation`, and `Synchronization`. Optional products add `Security` (`SwiftailCertificates`) and `CoreImage` (`SwiftailPairing`).
- **Scope exclusions:** Subnet routers, exit nodes, Taildrop, Tailscale SSH, Funnel, and Serve are not implemented.

```swift
// Package.swift
dependencies: [
    .package(url: "https://github.com/oozoofrog/Swiftail.git", .upToNextMinor(from: "0.1.3"))
]
```

Use `.upToNextMinor(from: "0.1.3")` while pre-1.0: patch releases preserve API compatibility, minor releases may break it.

## 2. Products & Imports

### App-Facing Products

| Product | Import for |
| --- | --- |
| `Swiftail` | `TailnetNode`, `NodeConfiguration`, `TunnelDevice`, `NodeState`, `NodeStatus`, `NodeEvent`, `NodeError`, `TailnetListener`, `TailnetConnection`, `ConnectionError`, `PeerIdentity` |
| `SwiftailBase` | `IPAddress`, `IPEndpoint`, `IPPrefix`, `PrefixedKey` (`MachinePublicKey`, `NodePublicKey`, `DiscoPublicKey`, `ChallengePublicKey`) |
| `SwiftailCertificates` | `CertificateManager`, `CertificateConfiguration`, `TailnetCertificate`, `CertificateStatus`, `CertificateFailure`, `CertificateError` |
| `SwiftailLoopback` | `LoopbackBridge`, `LoopbackBridge.Origin`, `LoopbackBridgeError` |
| `SwiftailPairing` | `PairingHost`, `PairingJoiner`, `PairingOffer`, `PairingOfferError`, `PairingRequest`, `PairedHost`, `PairedPeer`, `PairingError`, `AuthKeyIssuer`, `TailscaleOAuthClient`, `IssuedAuthKey`, `AuthKeyIssueError` |

`Swiftail` re-exports these public typealiases so apps importing only `Swiftail` do not need to import lower modules for them:

- `IPAddress` (`SwiftailBase.IPAddress`)
- `IPEndpoint` (`SwiftailBase.IPEndpoint`)
- `IPPrefix` (`SwiftailBase.IPPrefix`)
- `ControlError` (`SwiftailControl.ControlError`)
- `TailnetLockStatus` (`SwiftailControl.TailnetLockStatus`)
- `TunnelNetworkSettings` (`SwiftailEngine.TunnelNetworkSettings`)
- `PeerPath` (`SwiftailMagicsock.PeerPath`)

### Building-Block & Internal Targets

- Lower-level library products exist for modular use: `SwiftailControl`, `SwiftailEngine`, `SwiftailMagicsock`, `SwiftailDERP`, `SwiftailWireGuard`, `SwiftailHTTP2`, `SwiftailCrypto`. Most apps do not import them directly.
- Internal targets with no library products: `SwiftailTKA`, `SwiftailIO`, `SwiftailNetstack`.

## 3. Core Node API (`Swiftail`)

### `NodeConfiguration`

```swift
public struct NodeConfiguration: Sendable {
    public static let defaultControlURL: URL // https://controlplane.tailscale.com
    public var stateDirectory: URL           // file URL; protect from other users (0700 created if missing)
    public var hostname: String              // nonempty
    public var controlURL: URL               // http:// or https:// (use http:// only for local test servers)
    public var authKey: String?              // first registration / new node key only; never persisted
    public var ephemeral: Bool               // default: false
}
```

- `NodeConfiguration` redacts `authKey` in `description` and `customMirror`.
- Two nodes in the same process cannot run or log out concurrently with the same `stateDirectory` (`NodeError.stateDirectoryInUse`).
- Use an OS-protected directory (app sandbox container or iOS App Group container).

### `TunnelDevice`

| Case | MTU | Purpose |
| --- | --- | --- |
| `.inProcess` | Fixed `1280` | Pure-Swift TCP stack inside the app process. Required for `listen(port:)`, `connect(to:port:)`, and `PairingHost`. Drops ICMP/UDP; `inboundPackets` emits nothing. |
| `.utun(fileDescriptor: Int32, mtu: Int = 1280)` | `1280...1420` | Network Extension packet tunnel. `init` validates via read-only syscalls; `run()` duplicates the fd and closes only the duplicate on stop. |
| `.memory(mtu: Int = 1280)` | `1280...1420` | In-memory packet I/O via `send(_:)` and `inboundPackets` (primarily for tests). Default parameter of `TailnetNode.init`. |

### `TailnetNode` Actor

Key methods and properties:

- `init(configuration: NodeConfiguration, device: TunnelDevice = .memory()) throws(NodeError)` — Validates configuration and device without creating files, sockets, or tasks.
- `static func hasSavedIdentity(in stateDirectory: URL) throws(NodeError) -> Bool` — Checks whether `identity.json` contains a registered node key without creating files or sockets.
- `func run() async throws(NodeError)` — Registers, streams netmaps, and runs the data plane inside structured concurrency. **Call once per `TailnetNode` instance** (a second call throws `.invalidConfiguration`). Cancel the calling `Task` to stop cleanly. Transient disconnects retry internally; only terminal failures throw.
- `func logOut() async throws(NodeError)` — Requests server-side key expiration. Call before `run()` starts or after `run()` finishes (never concurrently in the same process). Does not delete local files and does not retry.
- `func startInteractiveLogin()` — Requests a fresh interactive login URL even if already registered; delivered via `NodeEvent.stateChanged(.needsLogin(url))`.
- `func setDefaultInterface(_ interface: NWInterface)` — Reports the device's current satisfied `NWPathMonitor` interface so sockets, DERP, and control rebind on Wi-Fi/cellular changes. Safe to call on every satisfied path update; ignores the node's own `utun`.
- `var status: NodeStatus` — Snapshot with `state`, `addresses`, `fqdn`, `stableID`, `certDomains`, `peerCount`, `networkSettings`, and `tailnetLock`.
- `nonisolated var events: AsyncStream<NodeEvent>` — **Single subscriber.** Buffer limit 64 (drops oldest); retains one coalesced `.statusChanged` at the tail outside that limit. Ends when `run()` ends.
- `nonisolated var networkSettings: AsyncStream<TunnelNetworkSettings>` — **Single subscriber.** Emits deduplicated tunnel settings (latest 1) for `NEPacketTunnelNetworkSettings`.
- `nonisolated var inboundPackets: AsyncStream<[UInt8]>` — **Single subscriber.** Emits packets for `.memory` devices only (buffer 256).
- `func send(_ ipPacket: [UInt8])` — Sends an IP packet for `.memory` devices only.
- `func whoIs(_ address: IPAddress) -> PeerIdentity?` — Maps a data-plane peer or local tailnet address to its WireGuard-authenticated `PeerIdentity` (`stableID`, `name`, `computedName`, `loginName`). Returns `nil` for subnet routes, expired/absent peers, or ambiguous addresses.
- `func path(toPeerNamed fqdn: String) -> PeerPath?` and `func path(toPeerWithStableID stableID: String) -> PeerPath?` — Returns `.direct(IPEndpoint)` or `.relayed(derpRegion: Int64)`, or `nil` if absent or idle (>45s since last send).

### `NodeState`, `NodeEvent`, and Tailnet Lock

- `NodeState`: `.starting`, `.needsLogin(URL)`, `.needsMachineAuth`, `.running`.
- Event delivery order for a single netmap/state update:
  1. `.tailnetLockChanged(TailnetLockStatus)`
  2. `.peerPathChanged(fqdn: String, path: PeerPath?)`
  3. `.stateChanged(NodeState)`
  4. `.statusChanged`
- **Tailnet Lock caveat:** A locked node still reaches `NodeState.running`. Always check `status.tailnetLock`:
  - `mode == .disabled`: Tailnet Lock is off.
  - `mode == .enforcing` with `signingRequest == nil`: node is signed and active.
  - `mode == .enforcing` with `signingRequest != nil` (`isLockedOut == true`): display `tailscale lock sign <signingRequest.nodeKey> <signingRequest.lockKey>` for a signing device.
  - `mode == .unverified`: all peers are withheld; inspect `issue` (`.acquiringState`, `.unreadableStoredState`, `.storedStateDiverged`).

### Typed Throws Inside `Task`

Because `Task { ... }` infers `any Error` unless explicitly typed, write:

```swift
let runTask = Task {
    do throws(NodeError) {
        try await node.run()
    } catch {
        // `error` has concrete type `NodeError`
        handleNodeFailure(error)
    }
}
```

### Minimal In-Process Server & Client Snippet

```swift
import Foundation
import Swiftail

func runInProcessEcho(stateDirectory: URL, authKey: String?) async throws {
    let config = NodeConfiguration(
        stateDirectory: stateDirectory,
        hostname: "rd-mac-1a2b3c4d",
        authKey: authKey
    )
    let node = try TailnetNode(configuration: config, device: .inProcess)

    try await withThrowingTaskGroup(of: Void.self) { group in
        group.addTask {
            try await node.run()
        }
        group.addTask {
            for await event in node.events {
                if case .stateChanged(let state) = event {
                    switch state {
                    case .needsLogin(let url):
                        _ = url // Present login URL to user; never log it.
                    case .needsMachineAuth, .starting, .running:
                        break
                    }
                }
            }
        }

        let listener = try await node.listen(port: 8080)
        for await connection in listener {
            group.addTask {
                defer { Task { await connection.close() } }
                guard let peer = await node.whoIs(connection.remoteEndpoint.address) else {
                    await connection.abort()
                    return
                }
                _ = peer.stableID // Use stableID for allowlist checks.
                while let bytes = try? await connection.read() {
                    try? await connection.write(bytes)
                }
            }
        }
    }
}

func dialPeer(node: TailnetNode) async throws(ConnectionError) {
    let connection = try await node.connect(to: "rd-phone-1a2b3c4d", port: 8080)
    try await connection.write(Array("hello\n".utf8))
    try await connection.finishWriting()
    _ = try await connection.read()
    await connection.close()
}
```

### Minimal Packet Tunnel (`utun`) Snippet

```swift
import Foundation
import Network
import Swiftail

func runPacketTunnel(
    stateDirectory: URL,
    utunFileDescriptor: Int32,
    applySettings: @escaping @Sendable (TunnelNetworkSettings) async -> Void
) async throws(NodeError) {
    let config = NodeConfiguration(stateDirectory: stateDirectory, hostname: "rd-phone-1a2b3c4d")
    let node = try TailnetNode(configuration: config, device: .utun(fileDescriptor: utunFileDescriptor, mtu: 1280))

    let monitor = NWPathMonitor()
    monitor.pathUpdateHandler = { path in
        guard path.status == .satisfied, let interface = path.availableInterfaces.first else { return }
        Task { await node.setDefaultInterface(interface) }
    }
    monitor.start(queue: DispatchQueue(label: "swiftail.path-monitor"))
    defer { monitor.cancel() }

    await withTaskGroup(of: Void.self) { group in
        group.addTask {
            for await settings in node.networkSettings {
                await applySettings(settings)
            }
        }
        do throws(NodeError) {
            try await node.run()
        } catch {
            group.cancelAll()
        }
        group.cancelAll()
    }
}
```

## 4. In-Process TCP (`TailnetListener`, `TailnetConnection`, `ConnectionError`)

- `node.listen(port: UInt16) throws(ConnectionError) -> TailnetListener`
  - Requires `.inProcess` device and `port != 0`. Callable before `run()`.
  - Limit: 16 concurrent listeners per node; up to 32 unaccepted established connections queued per listener.
  - `TailnetListener` conforms to `AsyncSequence` (`Element == TailnetConnection`, `Failure == Never`). Only one task may iterate at a time. Call `close()` when done (`deinit` closes asynchronously).
- `node.connect(to host: String, port: UInt16) async throws(ConnectionError) -> TailnetConnection`
  - Requires `.inProcess` device, `port != 0`, nonempty `host`, and `NodeState.running`.
  - `host` can be a tailnet IP (`"100.64.0.1"`), short name (`"rd-mac-1a2b3c4d"`), or FQDN (`"rd-mac-1a2b3c4d.tail0001.ts.net"`). Does not query system DNS or dial non-tailnet addresses.
  - Limits: 256 total connections, 64 per peer.
- `TailnetConnection`:
  - `localEndpoint: IPEndpoint`, `remoteEndpoint: IPEndpoint`.
  - `read(upTo maximumLength: Int = 65_536) async throws(ConnectionError) -> [UInt8]?` — Returns `nil` after peer FIN and drained buffer. Flow control stalls peer at 256 KiB if unread.
  - `write(_ bytes: [UInt8]) async throws(ConnectionError)` — Waits for 256 KiB send buffer space. Canceling a waiting `write` **aborts the connection with RST** and throws `.cancelled` because partial acceptance is ambiguous.
  - `finishWriting() async throws(ConnectionError)` — Sends FIN after buffered writes; reads may continue.
  - `close() async` — Graceful FIN close (does not throw).
  - `abort() async` — Immediate RST close (does not throw).
  - **Concurrency:** At most one `read` and one `write` concurrently; a second call in the same direction throws `.concurrentUse`.
  - **Deinit:** Dropping a `TailnetConnection` without calling `close()` aborts it with RST.
- `ConnectionError` cases: `.invalidConfiguration(String)`, `.notRunning`, `.unknownHost`, `.addressInUse`, `.limitReached`, `.refused`, `.timedOut`, `.reset`, `.peerRemoved`, `.closed`, `.cancelled`, `.concurrentUse`.

## 5. TLS Certificates (`SwiftailCertificates`)

`CertificateManager` obtains and renews `ts.net` certificates via ACME DNS-01 (Let's Encrypt by default) and persists them under `<stateDirectory>/certs/`.

- `init(node: TailnetNode, configuration: CertificateConfiguration = CertificateConfiguration()) throws(CertificateError)` — Use one manager per node.
- `func run() async throws(CertificateError)` — Run alongside `node.run()` in the same structured task group. Call once; cancel its Task to stop. Issuance failures are recorded in `status.lastFailure` and retried with backoff rather than thrown.
- `nonisolated var certificates: AsyncStream<TailnetCertificate>` — **Single subscriber.** Emits the valid stored certificate first, then each renewal (renews at 2/3 of lifetime).
- `var status: CertificateStatus` — `domain`, `notAfter`, `lastFailure: CertificateFailure?`, `nextAttempt`.
- `func retryNow()` — Wakes waits after user fixes tailnet settings (respects ACME `Retry-After`).
- `TailnetCertificate`: `domain`, `chain: [[UInt8]]` (DER leaf first, intermediates next, root stripped), `privateKey: P256.Signing.PrivateKey` (convert via `x963Representation` for `SecKeyCreateWithData`), `notBefore`, `notAfter`.

```swift
import Swiftail
import SwiftailCertificates

func runCertificates(node: TailnetNode) async throws {
    let manager = try CertificateManager(node: node)
    try await withThrowingTaskGroup(of: Void.self) { group in
        group.addTask { try await manager.run() }
        group.addTask {
            for await cert in manager.certificates {
                _ = (cert.domain, cert.chain.count, cert.notAfter)
            }
        }
        try await group.next()
        group.cancelAll()
    }
}
```

## 6. Loopback Bridge (`SwiftailLoopback`)

`LoopbackBridge` forwards `TailnetConnection` streams to a local `127.0.0.1` `NWListener` (for example, to terminate TLS/HTTP with Apple's `Network` stack) while authenticating each loopback connection with a one-time 32-byte token.

**Mandatory server requirements:**

1. Bind `NWListener` **only to `127.0.0.1`** (`requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)`) and let the OS choose the port.
2. Append `bridge.makeListenerProtocolOptions()` **at the end** of `parameters.defaultProtocolStack.applicationProtocols` (below TLS, directly above TCP). Putting it before TLS breaks the handshake. Use one `LoopbackBridge` per listener.
3. On each accepted `NWConnection`, call `bridge.origin(of: connection)` **once after `.ready` and before reading the request**. If it returns `nil`, cancel/abort immediately. A second call always returns `nil`.
4. Use `origin.peer` (`PeerIdentity`) for authorization instead of repeating `whoIs` per request.
5. Call `connection.cancel()` and release references to ended `NWConnection` instances so pre-ready rejected sockets close their file descriptors.

```swift
import Network
import Swiftail
import SwiftailLoopback

func makeBridgedListener(node: TailnetNode, tlsOptions: NWProtocolTLS.Options) throws -> (LoopbackBridge, NWListener) {
    let bridge = LoopbackBridge(node: node)
    let parameters = NWParameters(tls: tlsOptions, tcp: .init())
    parameters.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)
    // Append at the END so the admission framer sits below TLS, directly above TCP.
    parameters.defaultProtocolStack.applicationProtocols.append(bridge.makeListenerProtocolOptions())
    let listener = try NWListener(using: parameters)
    return (bridge, listener)
}
```

- `bridge.forward(connection, toLoopbackPort: port) async throws(LoopbackBridgeError)` — Max 256 concurrent connections; aborts `connection` with RST on `.unknownPeer`, `.limitReached`, `.loopbackUnavailable(String)`, or `.cancelled`.

## 7. App-to-App Pairing (`SwiftailPairing`)

### Host (`PairingHost` Actor)

- Requires a `TailnetNode` with `.inProcess` device, nonzero `port`, and a private `storeDirectory` (exclusive per-process claim; stores `paired-peers.json`).
- `init(node:port:storeDirectory:decide:) async throws(PairingError)` — `decide` receives `PairingRequest` (`peer: PeerIdentity`, `deviceName: String`, `confirmationCode: String` 6-digit SAS) and returns `Bool`. Handle task cancellation promptly inside `decide` (120s approval timeout or peer disconnect cancels it).
- `run() async throws(PairingError)` — Listens on `port`, serves pairing handshakes, and expires open offers until canceled.
- `openOffer(lifetime: Duration = .seconds(300), authKey: String? = nil) async throws(PairingError) -> PairingOffer` — Lifetime must be 1–3600s; immediately invalidates any prior offer. Generates link via `offer.url(base:)` and QR image via `offer.qrCode(base:) -> CGImage?` (render with `.interpolation(.none)`).
- `closeOffer()`, `events: AsyncStream<PairingHost.Event>` (single subscriber, outlives `run()`), `pairedPeers: [PairedPeer]`, `pairedPeer(withStableID:) -> PairedPeer?`, `removePairedPeer(withStableID:) throws(PairingError)`.
- Verify future app connections via `await node.whoIs(connection.remoteEndpoint.address)?.stableID` matched against `host.pairedPeer(withStableID:)`.

### Optional Single-Use Auth Key Issuance (`AuthKeyIssuer`)

```swift
import SwiftailPairing

func issueJoinerKey(clientID: String, clientSecret: String) async throws(AuthKeyIssueError) -> IssuedAuthKey {
    let client = TailscaleOAuthClient(id: clientID, secret: clientSecret, tags: ["tag:example"])
    let issuer = try AuthKeyIssuer(client: client)
    return try await issuer.issue(lifetime: .seconds(300))
}
```

- `clientSecret` must start with `tskey-client-`, and `tags` must contain at least one valid `tag:...`.
- Auth keys grant tailnet admission independently of `PairingHost`'s `decide` approval; match key lifetime to offer lifetime and restrict the tag via tailnet ACLs.
- Wrapped Tailnet Lock auth keys (`--TL`) are rejected in offers (`PairingOfferError.wrappedAuthKey`).

### Joiner (`PairingJoiner`)

- Parse scanned link or QR string with `try PairingOffer(link: text)` (throws `PairingOfferError`).
- **In-process node:** `try await PairingJoiner.pair(with: offer, deviceName: "My Device", node: node) { code in ... }`
- **Packet tunnel / OS socket:** `try await PairingJoiner.pair(with: offer, deviceName: "My Device", localAddresses: status.addresses) { code in ... }` (also available with single `localAddress: IPAddress`; validates endpoints are inside tailnet ranges before sending payload, throwing `.notOnTailnet` otherwise).
- Retries dialing every 1 second for up to 60 seconds waiting for `challenge`, then up to 130 seconds for approval; returns `PairedHost` (`host`, `stableID`, `name`, `pairedAt`, `Codable`).

## 8. Concurrency & Error Summary

- **No `@MainActor` in library:** All Swiftail actors run on the default cooperative executor. Hop to `@MainActor` explicitly in UI callbacks (e.g., `awaitingApproval`, `decide`, `events` consumers).
- **Single-subscriber streams:** `TailnetNode.events`, `TailnetNode.networkSettings`, `TailnetNode.inboundPackets`, `CertificateManager.certificates`, and `PairingHost.events` support one consumer only. Canceling the consumer finishes the stream.
- **Error taxonomy:**
  - `NodeError`: `.control(ControlError)`, `.invalidConfiguration(String)`, `.udpUnavailable(String)`, `.stateDirectoryInUse`, `.tunnelDeviceClosed(String)`
  - `ControlError`: `.invalidConfiguration(String)`, `.storage(String)`, `.connection(String)`, `.http(status: Int)`, `.authKeyRejected(String)`, `.registrationRejected(String)`, `.nodeKeyExpired`
  - `ConnectionError`: `.invalidConfiguration(String)`, `.notRunning`, `.unknownHost`, `.addressInUse`, `.limitReached`, `.refused`, `.timedOut`, `.reset`, `.peerRemoved`, `.closed`, `.cancelled`, `.concurrentUse`
  - `CertificateError`: `.invalidConfiguration(String)`, `.storage(String)`, `.accountKeyUnreadable`
  - `CertificateFailure`: `.nodeNotRunning`, `.magicDNSDisabled`, `.httpsNotEnabled`, `.domainNotAllowed`, `.controlRejected(status:)`, `.acme(status:type:)`, `.rateLimited(retryAfter:)`, `.validationFailed(type:)`, `.orderFailed(type:)`, `.unexpectedResponse`, `.invalidCertificate`, `.network(String)`, `.timedOut`
  - `LoopbackBridgeError`: `.unknownPeer`, `.limitReached`, `.loopbackUnavailable(String)`, `.cancelled`
  - `PairingError`: `.invalidConfiguration(String)`, `.invalidAuthKey`, `.notRunning`, `.storeUnreadable`, `.storeInUse`, `.storeWriteFailed`, `.unreachable`, `.notOnTailnet`, `.rejected`, `.hostNotVerified`, `.denied`, `.timedOut`, `.protocolViolation`, `.cancelled`
  - `PairingOfferError`: `.notAnOffer`, `.invalidHost`, `.invalidPort`, `.invalidSecret`, `.invalidExpiry`, `.invalidAuthKey`, `.wrappedAuthKey`
  - `AuthKeyIssueError`: `.invalidClient`, `.invalidTags`, `.invalidLifetime`, `.invalidBaseURL`, `.clientRejected`, `.unauthorized`, `.forbidden`, `.http(status:)`, `.invalidResponse`, `.network`, `.cancelled`
- **Secret handling:** Never log `NodeConfiguration.authKey`, `.needsLogin(url)`, `PairingOffer.url(base:)`, `PairingOffer.qrCode(base:)`, `TailscaleOAuthClient.secret`, `IssuedAuthKey.key`, or `TailnetCertificate.privateKey`.
