---
name: swiftail
description: Integrate, configure, or debug the Swiftail Swift package (pure Swift Tailscale tailnet node for iOS 18+ and macOS 15+). Use when adding Swiftail to Package.swift, running TailnetNode in-process or in an NEPacketTunnelProvider (utun), using listen/connect TCP sockets, authenticating peers with whoIs, managing ts.net certificates with CertificateManager, bridging TLS listeners with LoopbackBridge, or implementing QR/link pairing with SwiftailPairing.
---

# Swiftail Integration Guide

Pure Swift Tailscale tailnet node library (Swift 6, iOS 18+ / macOS 15+, zero third-party packages, no C code, pre-1.0).

Read [docs/ai-reference.md](../../docs/ai-reference.md) for full API signatures, error cases, and runnable code snippets, and [llms.txt](../../llms.txt) for links to all module contracts.

## Quick Setup

- **Version pinning:** Use `.upToNextMinor(from: "0.1.3")` while pre-1.0.
- **Imports:**
  - `import Swiftail` — `TailnetNode`, `NodeConfiguration`, `TunnelDevice`, `TailnetListener`, `TailnetConnection`, `PeerIdentity`, plus re-exported `IPAddress`, `IPEndpoint`, `IPPrefix`, `ControlError`, `TailnetLockStatus`, `TunnelNetworkSettings`, `PeerPath`.
  - `import SwiftailBase` — Only needed if using `PrefixedKey` (`NodePublicKey`, etc.) directly.
  - `import SwiftailCertificates` — `CertificateManager` for ACME DNS-01 `ts.net` certificates.
  - `import SwiftailLoopback` — `LoopbackBridge` to forward tailnet TCP to a local `127.0.0.1` `NWListener`.
  - `import SwiftailPairing` — `PairingHost`, `PairingJoiner`, `PairingOffer`, `AuthKeyIssuer`.

## Integration Checklist

1. **Choose `TunnelDevice` mode:**
   - `.inProcess` (fixed MTU 1280) for app-process TCP (`listen(port:)`, `connect(to:port:)`, `PairingHost`).
   - `.utun(fileDescriptor:mtu:)` (MTU `1280...1420`) for `NEPacketTunnelProvider`; apply `node.networkSettings` and forward `NWPathMonitor` updates to `node.setDefaultInterface(_:)`.
   - `.memory(mtu:)` for tests only.
2. **Protect `stateDirectory`:** Pass a private file URL (app container or App Group, not writable by other users). Never run two `TailnetNode` instances or `logOut()` concurrently against the same directory in one process (`.stateDirectoryInUse`).
3. **Run with structured concurrency & typed throws:**
   - Call `node.run()` once per instance; cancel its `Task` to stop cleanly.
   - Inside `Task { }`, write `do throws(NodeError) { try await node.run() } catch { ... }` to preserve concrete `NodeError`.
   - Consume `events`, `networkSettings`, `certificates`, and `PairingHost.events` from **one subscriber only**.
   - None of Swiftail's actors are `@MainActor`; hop to `@MainActor` explicitly when updating UI.
4. **Handle Tailnet Lock and peer identity:**
   - A locked node still reaches `NodeState.running`. Always check `status.tailnetLock` (`mode`, `signingRequest`, `issue`).
   - Authenticate accepted connections via `await node.whoIs(connection.remoteEndpoint.address)` and authorize by `PeerIdentity.stableID` (not mutable names).
5. **Respect `TailnetConnection` rules:**
   - Run at most one `read` and one `write` concurrently (otherwise `.concurrentUse`).
   - Call `close()` or `abort()` explicitly (`deinit` aborts with RST). Canceling a waiting `write(_:)` aborts with RST and throws `.cancelled`.
6. **Configure `LoopbackBridge` strictly:**
   - Bind `NWListener` only to `127.0.0.1` with an OS-assigned port.
   - Append `bridge.makeListenerProtocolOptions()` **at the end** of `NWParameters.defaultProtocolStack.applicationProtocols` (below TLS, above TCP).
   - Call `bridge.origin(of: connection)` **once** after `.ready` and before reading; abort if `nil`; cancel and release ended `NWConnection` instances.
7. **Configure `CertificateManager` and `SwiftailPairing` safely:**
   - Run `CertificateManager.run()` in the same task group as `node.run()`; inspect `status.lastFailure` and call `retryNow()` after user fixes tailnet settings.
   - For pairing, treat `PairingOffer.url(base:)`, `qrCode(base:)`, `authKey`, and `TailscaleOAuthClient.secret` as secrets (never log).
   - Always verify the 6-digit `confirmationCode` (SAS) before approving in `PairingHost`'s `decide` closure, and handle task cancellation inside `decide`.
   - If issuing auth keys with `AuthKeyIssuer`, require at least one `tag:` and scope that tag in tailnet ACLs because auth keys admit devices to the tailnet independently of pairing approval.
