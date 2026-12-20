import CryptoKit
import Foundation
import Swiftail
import SwiftailBase
import SwiftailLoopback
import Testing

@Suite("Opt-in A/B throughput benchmarks of the Swift netstack against Go gVisor",
       .enabled(if: tailnetBinary != nil && ProcessInfo.processInfo.environment["SWIFTAIL_RUN_BENCHMARKS"] == "1",
                "Set SWIFTAIL_RUN_BENCHMARKS=1 and SWIFTAIL_TAILNET to run the benchmarks"),
       .serialized, .timeLimit(.minutes(240)))
struct NetstackBenchmarkTests {
    private static let large: UInt64 = 104_857_600

    @Test("Direct path: 100MiB one-way Swift→Go, Go→Swift, Go→Go and 100MiB×2 bidirectional Swift↔Go, Go↔Go, interleaved")
    func directOneWayAndBidirectional() async throws {
        let settings = try BenchSettings()
        try await withBenchGate(impaired: false, neverDirectUDP: false) { gate in
            let fqdn = try await netstackPrepare(gate)
            try await benchConfirmPaths(gate, .direct, fqdn: fqdn)
            var report = BenchReport(scenario: "direct", settings: settings)
            try await report.run(gate, arms: [.swiftToGo, .goToSwift, .goToGo, .swiftGoBidirectional, .goGoBidirectional], size: Self.large)
            try await benchConfirmPaths(gate, .direct, fqdn: fqdn)
            report.summarize()
        }
    }

    @Test("DERP only: 100MiB Swift→Go, Go→Swift, Swift↔Go, and Go→Go, interleaved")
    func derpOneWay() async throws {
        let settings = try BenchSettings()
        try await withBenchGate(impaired: false, neverDirectUDP: true) { gate in
            let fqdn = try await netstackPrepare(gate, relayed: true)
            try await benchConfirmPaths(gate, .relayed, fqdn: fqdn)
            var report = BenchReport(scenario: "derp", settings: settings)
            try await report.run(gate, arms: [.swiftToGo, .goToSwift, .swiftGoBidirectional, .goToGo], size: Self.large)
            try await benchConfirmPaths(gate, .relayed, fqdn: fqdn)
            report.summarize()
        }
    }

    @Test("60ms RTT with 0% and 1% loss through the same UDP impairment proxy: one-way Swift→Go, Go→Swift, Go→Go, interleaved")
    func impairedLoss60msRTT() async throws {
        let settings = try BenchSettings()
        try await withBenchGate(impaired: true, neverDirectUDP: false) { gate in
            let fqdn = try await netstackPrepare(gate)
            try await benchConfirmPaths(gate, .proxied, fqdn: fqdn)
            let cases: [(loss: Double, size: UInt64)] = [
                (0.0, settings.impairedBytes),
                (0.01, settings.loss1Bytes),
            ]
            for entry in cases {
                let impairment = BenchImpairment(loss: entry.loss, oneWayDelayMs: 30.0)
                var report = BenchReport(scenario: "impaired-rtt60ms-loss\(Int(entry.loss * 100))pct", settings: settings)
                try await report.run(gate, arms: [.swiftToGo, .goToSwift, .goToGo], size: entry.size, impairment: impairment)
                try await benchConfirmPaths(gate, .proxied, fqdn: fqdn)
                report.summarize()
            }
        }
    }

    @Test("LoopbackBridge over DERP only: one-way TLS download from the Swift .inProcess node through LoopbackBridge to a Go tsnet peer")
    func loopbackBridgeDERP() async throws {
        let settings = try BenchSettings()
        let length = settings.bridgeBytes
        let seed: UInt64 = 0x4252_4448
        let expected = IPAContent(seed: seed).digest(offset: 0, length: length)
        try await withHostGate { gate in
            _ = try await gate.tool.command(.init(cmd: "setNeverDirectUDP", enabled: true), expecting: "neverDirectUDP")
            let fqdn = try await netstackPrepare(gate.gate, relayed: true)
            try await benchConfirmPaths(gate.gate, .relayed, fqdn: fqdn)
            let manager = try gate.makeManager(transport: gate.makeTransport())
            let (task, certificate, _) = try await runManager(manager)
            let bridge = LoopbackBridge(node: gate.node)
            let sessions = HostSessions()
            let server = try await MinimalHTTPServer.start(.tls, certificate: certificate, label: "bench-derp", bridge: bridge, sessions: sessions,
                                                           domain: HostGate.fqdn, ipaSeed: seed, ipaLength: length)
            let acceptor = BridgeAcceptor(listener: try await gate.node.listen(port: 443), bridge: bridge, port: server.port)
            do {
                _ = try await gate.http("go-peer-a", path: "/sessions", method: "POST")
                let token = try requireValue(sessions.issued.last, "POST /sessions issued no token").token
                let warmup = min(length, 8_388_608)
                let warm = try await gate.http("go-peer-a", path: "/ipa?token=\(token)", range: "bytes=0-\(warmup - 1)", timeout: 600)
                try #require(warm.status == 206 && warm.bodyLength == warmup)
                var report = BenchReport(scenario: "loopback-bridge-derp-tls", settings: settings)
                report.environment()
                for run in 1...settings.bridgeRuns {
                    let probe = try await BenchProbe.start(gate.tool)
                    let started = ContinuousClock.now
                    let response = try await gate.http("go-peer-a", path: "/ipa?token=\(token)", timeout: 3_600)
                    let seconds = started.duration(to: .now).netstackSeconds
                    let verified = response.status == 200 && response.bodyLength == length && response.bodySHA256 == expected
                    let sample = try await probe.finish(gate.tool, bytes: length, seconds: seconds, verified: verified,
                                                        detail: "goElapsedMs=\(response.elapsedMs ?? -1)")
                    report.record(.bridgeDownload, run: run, sample)
                    try #require(verified, "DERP LoopbackBridge download: status \(response.status ?? 0), \(response.bodyLength ?? 0) of \(length) bytes, SHA-256 match \(response.bodySHA256 == expected)")
                }
                report.summarize()
            } catch {
                await acceptor.close()
                server.close()
                await stopManager(task)
                throw error
            }
            await acceptor.close()
            server.close()
            await stopManager(task)
        }
    }

    @Test("25ms RTT with 0%, 1%, and 5% loss through the same UDP impairment proxy: one-way Swift→Go, Go→Swift, Go→Go, interleaved")
    func impairedLoss25msRTT() async throws {
        let settings = try BenchSettings()
        try await withBenchGate(impaired: true, neverDirectUDP: false) { gate in
            let fqdn = try await netstackPrepare(gate)
            try await benchConfirmPaths(gate, .proxied, fqdn: fqdn)
            let cases: [(loss: Double, size: UInt64)] = [
                (0.0, settings.impairedBytes),
                (0.01, settings.loss1Bytes),
                (0.05, settings.loss5Bytes),
            ]
            for entry in cases {
                let impairment = BenchImpairment(loss: entry.loss, oneWayDelayMs: 12.5)
                var report = BenchReport(scenario: "impaired-rtt25ms-loss\(Int(entry.loss * 100))pct", settings: settings)
                try await report.run(gate, arms: [.swiftToGo, .goToSwift, .goToGo], size: entry.size, impairment: impairment)
                try await benchConfirmPaths(gate, .proxied, fqdn: fqdn)
                report.summarize()
            }
        }
    }

    @Test("LoopbackBridge: one-way TLS download from the Swift .inProcess node through LoopbackBridge to a Go tsnet peer")
    func loopbackBridge4GiB() async throws {
        let settings = try BenchSettings()
        let length = settings.bridgeBytes
        let seed: UInt64 = 0x4252_4447
        let expected = IPAContent(seed: seed).digest(offset: 0, length: length)
        try await withHostGate { gate in
            _ = try await netstackPrepare(gate.gate)
            let manager = try gate.makeManager(transport: gate.makeTransport())
            let (task, certificate, _) = try await runManager(manager)
            let bridge = LoopbackBridge(node: gate.node)
            let sessions = HostSessions()
            let server = try await MinimalHTTPServer.start(.tls, certificate: certificate, label: "bench", bridge: bridge, sessions: sessions,
                                                           domain: HostGate.fqdn, ipaSeed: seed, ipaLength: length)
            let acceptor = BridgeAcceptor(listener: try await gate.node.listen(port: 443), bridge: bridge, port: server.port)
            do {
                _ = try await gate.http("go-peer-a", path: "/sessions", method: "POST")
                let token = try requireValue(sessions.issued.last, "POST /sessions issued no token").token
                let warmup = min(length, 8_388_608)
                let warm = try await gate.http("go-peer-a", path: "/ipa?token=\(token)", range: "bytes=0-\(warmup - 1)", timeout: 600)
                try #require(warm.status == 206 && warm.bodyLength == warmup)
                var report = BenchReport(scenario: "loopback-bridge-tls", settings: settings)
                report.environment()
                for run in 1...settings.bridgeRuns {
                    let probe = try await BenchProbe.start(gate.tool)
                    let started = ContinuousClock.now
                    let response = try await gate.http("go-peer-a", path: "/ipa?token=\(token)", timeout: 3_600)
                    let seconds = started.duration(to: .now).netstackSeconds
                    let verified = response.status == 200 && response.bodyLength == length && response.bodySHA256 == expected
                    let sample = try await probe.finish(gate.tool, bytes: length, seconds: seconds, verified: verified,
                                                        detail: "goElapsedMs=\(response.elapsedMs ?? -1)")
                    report.record(.bridgeDownload, run: run, sample)
                    try #require(verified, "LoopbackBridge download: status \(response.status ?? 0), \(response.bodyLength ?? 0) of \(length) bytes, SHA-256 match \(response.bodySHA256 == expected)")
                }
                report.summarize()
            } catch {
                await acceptor.close()
                server.close()
                await stopManager(task)
                throw error
            }
            await acceptor.close()
            server.close()
            await stopManager(task)
        }
    }
}

private struct BenchSettings: Sendable {
    let runs: Int
    let bridgeRuns: Int
    let bridgeBytes: UInt64
    let impairedBytes: UInt64
    let loss1Bytes: UInt64
    let loss5Bytes: UInt64

    init(environment: [String: String] = ProcessInfo.processInfo.environment) throws {
        let count = Int(try Self.value(environment, "SWIFTAIL_BENCH_RUNS", default: 5, range: 1...1_000))
        runs = count
        bridgeRuns = Int(try Self.value(environment, "SWIFTAIL_BENCH_BRIDGE_RUNS", default: UInt64(count), range: 1...1_000))
        bridgeBytes = try Self.value(environment, "SWIFTAIL_BRIDGE_BYTES", default: 4_294_967_296, range: 1...4_294_967_296)
        let impaired = try Self.value(environment, "SWIFTAIL_BENCH_IMPAIRED_BYTES", default: 20_971_520, range: 65_536...104_857_600)
        impairedBytes = impaired
        loss1Bytes = try Self.value(environment, "SWIFTAIL_BENCH_LOSS1_BYTES", default: impaired, range: 65_536...104_857_600)
        loss5Bytes = try Self.value(environment, "SWIFTAIL_BENCH_LOSS5_BYTES", default: impaired, range: 65_536...104_857_600)
    }

    private static func value(_ environment: [String: String], _ name: String, default fallback: UInt64,
                              range: ClosedRange<UInt64>) throws -> UInt64 {
        guard let text = environment[name] else { return fallback }
        guard let value = UInt64(text), range.contains(value) else {
            throw GateFailure("\(name) must be an integer in \(range.lowerBound)…\(range.upperBound)")
        }
        return value
    }
}

private struct BenchImpairment: Sendable {
    let loss: Double
    let oneWayDelayMs: Double

    func apply(_ tool: GoTailnet, seed: UInt64) async throws {
        _ = try await tool.command(.init(cmd: "impair", seed: seed, loss: loss, oneWayDelayMs: oneWayDelayMs), expecting: "impair")
    }

    static func clear(_ tool: GoTailnet) async throws {
        _ = try await tool.command(.init(cmd: "impair", loss: 0, oneWayDelayMs: 0), expecting: "impair")
    }
}

private struct BenchPattern: Sendable {
    static let chunk = 32_768
    static let seed: UInt64 = 0x5357_4254
    let halves: [[UInt8]]

    init() {
        var stream = NetstackStream(seed: Self.seed)
        halves = [stream.bytes(Self.chunk), stream.bytes(Self.chunk)]
    }

    func chunk(at offset: UInt64, count: Int) -> [UInt8] {
        let half = halves[Int(offset / UInt64(Self.chunk) % 2)]
        return count == Self.chunk ? half : Array(half.prefix(count))
    }

    func digest(count: UInt64) -> String {
        var hash = SHA256()
        var done: UInt64 = 0
        while done < count {
            let size = Int(min(UInt64(Self.chunk), count - done))
            hash.update(data: chunk(at: done, count: size))
            done += UInt64(size)
        }
        return Array(hash.finalize()).hex
    }
}

private enum BenchArm: String, Sendable {
    case swiftToGo = "swift-to-go"
    case goToSwift = "go-to-swift"
    case goToGo = "go-to-go"
    case swiftGoBidirectional = "swift-go-bidir"
    case goGoBidirectional = "go-go-bidir"
    case bridgeDownload = "bridge-tls-download"

    func counts(_ size: UInt64) -> (send: UInt64, receive: UInt64) {
        switch self {
        case .swiftToGo, .goToGo: (size, 0)
        case .goToSwift, .bridgeDownload: (0, size)
        case .swiftGoBidirectional, .goGoBidirectional: (size, size)
        }
    }

    var receiverLane: String {
        switch self {
        case .goToSwift: "external"
        default: "go-peer-a"
        }
    }

    var dialsFromGo: Bool { self == .goToGo || self == .goGoBidirectional }
}

private struct BenchSample: Sendable {
    let bytes: UInt64
    let seconds: Double
    let swiftCPU: Double
    let goCPU: Double
    let initialFootprint: UInt64
    let peakFootprint: UInt64
    let verified: Bool
    let detail: String

    var mebibytesPerSecond: Double { Double(bytes) / seconds / 1_048_576 }
    var megabytesPerSecond: Double { Double(bytes) / seconds / 1_000_000 }
}

private struct BenchProbe {
    let swiftCPU: Double
    let goCPU: Double
    let initialFootprint: UInt64
    let sampler: FootprintSampler

    static func start(_ tool: GoTailnet) async throws -> BenchProbe {
        let goCPU = try await benchGoCPU(tool)
        let resources = NetstackResources.sample()
        return BenchProbe(swiftCPU: resources.cpuSeconds, goCPU: goCPU, initialFootprint: resources.footprint ?? 0,
                          sampler: FootprintSampler.start())
    }

    func finish(_ tool: GoTailnet, bytes: UInt64, seconds: Double, verified: Bool, detail: String = "") async throws -> BenchSample {
        let swift = NetstackResources.sample().cpuSeconds - swiftCPU
        let go = try await benchGoCPU(tool) - goCPU
        let peak = await sampler.stop()
        return BenchSample(bytes: bytes, seconds: seconds, swiftCPU: swift, goCPU: go, initialFootprint: initialFootprint,
                           peakFootprint: peak, verified: verified, detail: detail)
    }
}

private struct BenchReport {
    let scenario: String
    let settings: BenchSettings
    private let pattern = BenchPattern()
    private var samples: [(arm: BenchArm, sample: BenchSample)] = []
    private var digests: [UInt64: String] = [:]
    private static let port: UInt16 = 9_300

    init(scenario: String, settings: BenchSettings) {
        self.scenario = scenario
        self.settings = settings
    }

    func environment() {
        let processes = ProcessInfo.processInfo
        benchPrint("[bench-env] scenario=\(scenario) runs=\(settings.runs) cpus=\(processes.processorCount) activeCPUs=\(processes.activeProcessorCount) physicalMemory=\(processes.physicalMemory) uptime=\"\(benchUptime())\"")
    }

    mutating func run(_ gate: Gate, arms: [BenchArm], size: UInt64, impairment: BenchImpairment? = nil) async throws {
        environment()
        _ = try await gate.tool.command(.init(cmd: "peerServe", name: "go-peer-a", port: Self.port, timeoutSec: 3_600, verify: "sha256"),
                                        expecting: "peerServe")
        for arm in arms {
            _ = try await transfer(gate, arm: arm, size: min(size, 8_388_608), impairment: nil, seed: 0)
        }
        for run in 1...settings.runs {
            for arm in arms {
                let sample = try await transfer(gate, arm: arm, size: size, impairment: impairment, seed: UInt64(run))
                record(arm, run: run, sample)
                try #require(sample.verified, "\(scenario) \(arm.rawValue) run \(run): byte counts or SHA-256 differ (\(sample.detail))")
            }
        }
        _ = try await gate.tool.command(.init(cmd: "peerClose", name: "go-peer-a", port: Self.port), expecting: "peerClose")
    }

    mutating func record(_ arm: BenchArm, run: Int, _ sample: BenchSample) {
        samples.append((arm, sample))
        benchPrint("[bench] scenario=\(scenario) arm=\(arm.rawValue) run=\(run)/\(settings.runs) bytes=\(sample.bytes) seconds=\(benchFormat(sample.seconds, 6)) MiBps=\(benchFormat(sample.mebibytesPerSecond)) MBps=\(benchFormat(sample.megabytesPerSecond)) swiftCPU=\(benchFormat(sample.swiftCPU, 3)) goCPU=\(benchFormat(sample.goCPU, 3)) totalCPU=\(benchFormat(sample.swiftCPU + sample.goCPU, 3)) footprintInitial=\(sample.initialFootprint) footprintPeak=\(sample.peakFootprint) check=\(sample.verified ? "bytes+sha256-ok" : "MISMATCH") \(sample.detail)")
    }

    func summarize() {
        var arms: [BenchArm] = []
        for entry in samples where !arms.contains(entry.arm) { arms.append(entry.arm) }
        for arm in arms {
            let values = samples.filter { $0.arm == arm }.map(\.sample)
            let rates = values.map(\.mebibytesPerSecond)
            let seconds = values.map(\.seconds)
            let verified = values.allSatisfy(\.verified)
            benchPrint("[bench-summary] scenario=\(scenario) arm=\(arm.rawValue) runs=\(values.count) medianMiBps=\(benchFormat(benchMedian(rates))) minMiBps=\(benchFormat(rates.min() ?? 0)) maxMiBps=\(benchFormat(rates.max() ?? 0)) medianMBps=\(benchFormat(benchMedian(values.map(\.megabytesPerSecond)))) medianSeconds=\(benchFormat(benchMedian(seconds), 6)) minSeconds=\(benchFormat(seconds.min() ?? 0, 6)) maxSeconds=\(benchFormat(seconds.max() ?? 0, 6)) medianSwiftCPU=\(benchFormat(benchMedian(values.map(\.swiftCPU)), 3)) medianGoCPU=\(benchFormat(benchMedian(values.map(\.goCPU)), 3)) maxFootprintPeak=\(values.map(\.peakFootprint).max() ?? 0) check=\(verified ? "bytes+sha256-ok" : "MISMATCH")")
        }
    }

    private mutating func digest(_ count: UInt64) -> String {
        if let known = digests[count] { return known }
        let value = pattern.digest(count: count)
        digests[count] = value
        return value
    }

    private mutating func transfer(_ gate: Gate, arm: BenchArm, size: UInt64, impairment: BenchImpairment?,
                                   seed: UInt64) async throws -> BenchSample {
        let (send, receive) = arm.counts(size)
        let expected = (send: digest(send), receive: digest(receive))
        let probe = try await BenchProbe.start(gate.tool)
        let outcome = arm.dialsFromGo
            ? try await goDial(gate, send: send, receive: receive, expected: expected, impairment: impairment, seed: seed)
            : try await swiftDial(gate, send: send, receive: receive, expected: expected, impairment: impairment, seed: seed)
        var detail = outcome.detail
        var verified = outcome.verified
        if let impairment {
            let status = try await gate.tool.command(.init(cmd: "impairStatus"), expecting: "impairStatus")
            try await BenchImpairment.clear(gate.tool)
            let lanes = status.lanes ?? []
            let receiver = lanes.first { $0.name == arm.receiverLane }
            verified = verified && lanes.allSatisfy { $0.overflow == 0 } && (receiver?.bytes ?? 0) >= send + receive
                && (impairment.loss == 0 || lanes.contains { $0.lost > 0 })
            detail += " lossRate=\(impairment.loss) rttMs=\(impairment.oneWayDelayMs * 2) lanes="
                + lanes.map { "\($0.name):packets=\($0.packets),lost=\($0.lost),overflow=\($0.overflow),bytes=\($0.bytes)" }.joined(separator: ";")
        }
        return try await probe.finish(gate.tool, bytes: send + receive, seconds: outcome.seconds, verified: verified, detail: detail)
    }

    private func swiftDial(_ gate: Gate, send: UInt64, receive: UInt64, expected: (send: String, receive: String),
                           impairment: BenchImpairment?, seed: UInt64) async throws -> (seconds: Double, verified: Bool, detail: String) {
        let floor = try await benchTransfers(gate.tool).map(\.transferID).max() ?? 0
        let connection = try await netstackDeadline("Benchmark connect") {
            try await gate.node.connect(to: gate.peer.address().description, port: Self.port)
        }
        do {
            try await impairment?.apply(gate.tool, seed: seed)
            let pattern = self.pattern
            let (seconds, sent, received) = try await netstackDeadline("Benchmark Swift dial", seconds: 3_600) {
                try await connection.write(NetstackStream.header(count: receive, seed: BenchPattern.seed))
                let started = ContinuousClock.now
                async let incoming = benchReceive(connection, limit: receive)
                let outgoing = try await benchSend(connection, count: send, pattern: pattern)
                let digest = try await incoming
                return (started.duration(to: .now).netstackSeconds, outgoing, digest)
            }
            let local = connection.localEndpoint.description
            let peer = try await benchTransfer(gate.tool, "Go listener record") {
                $0.transferID > floor && $0.name == "go-peer-a" && $0.remote == local
            }
            await connection.close()
            let verified = sent.count == send && sent.sha256 == expected.send && peer.received == send && peer.receivedSHA256 == expected.send
                && received.count == receive && received.sha256 == expected.receive && peer.sent == receive && peer.sentSHA256 == expected.receive
            return (seconds, verified, "timedBy=swift-dialer goListenerTransferUs=\(peer.transferUs ?? -1)")
        } catch {
            await connection.abort()
            throw error
        }
    }

    private func goDial(_ gate: Gate, send: UInt64, receive: UInt64, expected: (send: String, receive: String),
                        impairment: BenchImpairment?, seed: UInt64) async throws -> (seconds: Double, verified: Bool, detail: String) {
        let witness = try requireValue(gate.witness, "The benchmark gate needs go-peer-b")
        let dial = try await gate.tool.command(.init(cmd: "peerDial", name: "go-peer-b", to: try gate.peer.address().description,
            port: Self.port, send: send, seed: BenchPattern.seed, timeoutSec: 3_600, verify: "sha256", receive: receive, hold: true),
            expecting: "peerDial")
        let id = try requireValue(dial.transferID, "peerDial returned no transferID")
        _ = try await benchTransfer(gate.tool, "Held Go dial", states: ["held"]) { $0.transferID == id }
        try await impairment?.apply(gate.tool, seed: seed)
        _ = try await gate.tool.command(.init(cmd: "peerRelease", transferID: id), expecting: "peerRelease")
        let dialer = try await benchTransfer(gate.tool, "Go dialer record") { $0.transferID == id }
        let source = "\(try witness.address().description):"
        let listener = try await benchTransfer(gate.tool, "Go listener record") {
            $0.name == "go-peer-a" && $0.transferID > id && $0.remote.hasPrefix(source)
        }
        let microseconds = try requireValue(dialer.transferUs, "The Go dialer record has no transferUs")
        let verified = dialer.sent == send && dialer.sentSHA256 == expected.send && listener.received == send && listener.receivedSHA256 == expected.send
            && dialer.received == receive && dialer.receivedSHA256 == expected.receive && listener.sent == receive && listener.sentSHA256 == expected.receive
        return (Double(microseconds) / 1_000_000, verified, "timedBy=go-dialer goListenerTransferUs=\(listener.transferUs ?? -1)")
    }
}

private enum BenchPath { case direct, relayed, proxied }

private func benchConfirmPaths(_ gate: Gate, _ expected: BenchPath, fqdn: String) async throws {
    let witness = try requireValue(gate.witness, "The benchmark gate needs go-peer-b")
    let proxies = expected == .proxied ? try await benchProxies(gate.tool) : [:]
    let deadline = ContinuousClock.now + .seconds(30)
    var observed = ""
    repeat {
        let connection = try await netstackDeadline("Benchmark path probe connect") {
            try await gate.node.connect(to: gate.peer.address().description, port: 9_100)
        }
        try await connection.write(NetstackStream.header(count: 3, seed: 1))
        try await netstackExchange(gate, connection: connection, stage: "Benchmark path probe", sendCount: 3, receiveCount: 3)
        _ = try await gate.tool.command(.init(cmd: "peerDial", name: "go-peer-b", to: try gate.peer.address().description, port: 9_100,
                                              send: 3, seed: 1, timeoutSec: 10), expecting: "peerDial")
        let swift = await gate.node.path(toPeerNamed: fqdn)
        let a = try await gate.tool.command(.init(cmd: "peerStatus", name: "go-peer-a"), expecting: "peerStatus").peers ?? []
        let b = try await gate.tool.command(.init(cmd: "peerStatus", name: "go-peer-b"), expecting: "peerStatus").peers ?? []
        let aToSwift = a.first { $0.nodeKey == gate.local.key }?.curAddr
        let aToB = a.first { $0.nodeKey == witness.key }?.curAddr
        let bToA = b.first { $0.nodeKey == gate.peer.key }?.curAddr
        let goAddresses = [aToSwift, aToB, bToA]
        let matched: Bool
        switch (expected, swift) {
        case (.direct, .direct?):
            matched = goAddresses.allSatisfy { $0?.isEmpty == false }
        case (.relayed, .relayed(derpRegion: 1)?):
            matched = goAddresses.allSatisfy { $0 == "" }
        case (.proxied, .direct(let endpoint)?):
            matched = endpoint.description == proxies["go-peer-a"] && aToSwift == proxies["external"]
                && bToA == proxies["go-peer-a"] && aToB == proxies["go-peer-b"]
        default:
            matched = false
        }
        observed = "Swift \(String(describing: swift)), Go a→Swift \(aToSwift ?? "missing"), a→b \(aToB ?? "missing"), b→a \(bToA ?? "missing"), proxies \(proxies)"
        if matched {
            await gate.tool.checkpoint("Benchmark paths confirmed (\(expected)): \(observed)")
            return
        }
        try await Task.sleep(for: .milliseconds(200))
    } while ContinuousClock.now < deadline
    throw GateFailure("Benchmark paths did not reach \(expected) within 30 seconds: \(observed)")
}

private func benchProxies(_ tool: GoTailnet) async throws -> [String: String] {
    var proxies: [String: String] = [:]
    try await netstackWait("Impairment proxies for go-peer-a, go-peer-b, and the Swift node") {
        let mappings = try await tool.command(.init(cmd: "impairStatus"), expecting: "impairStatus").mappings ?? []
        proxies = Dictionary(mappings.map { ($0.name, $0.proxy) }, uniquingKeysWith: { first, _ in first })
        return mappings.count == 3 && Set(mappings.map(\.name)) == ["go-peer-a", "go-peer-b", "external"]
    }
    return proxies
}

private func benchTransfer(_ tool: GoTailnet, _ stage: String, states: Set<String> = ["complete"],
                           seconds: Int = 3_600, _ predicate: (GoTailnet.Transfer) -> Bool) async throws -> GoTailnet.Transfer {
    var found: GoTailnet.Transfer?
    try await netstackWait(stage, seconds: seconds) {
        let transfers = try await benchTransfers(tool)
        guard let transfer = transfers.first(where: predicate) else { return false }
        if transfer.state == "error" { throw GateFailure("\(stage): Go error \(redacted(transfer.error))") }
        found = transfer
        return states.contains(transfer.state)
    }
    return try requireValue(found)
}

private func benchTransfers(_ tool: GoTailnet) async throws -> [GoTailnet.Transfer] {
    let event = try await tool.command(.init(cmd: "transfers"), expecting: "transfers")
    return try requireValue(event.transfers, "transfers returned no list")
}

private func benchGoCPU(_ tool: GoTailnet) async throws -> Double {
    let event = try await tool.command(.init(cmd: "procStats"), expecting: "procStats")
    return try requireValue(event.cpuSeconds, "procStats returned no cpuSeconds")
}

private func benchSend(_ connection: TailnetConnection, count: UInt64, pattern: BenchPattern) async throws -> NetstackDigest {
    var hash = SHA256()
    var sent: UInt64 = 0
    while sent < count {
        let bytes = pattern.chunk(at: sent, count: Int(min(UInt64(BenchPattern.chunk), count - sent)))
        try await connection.write(bytes)
        hash.update(data: bytes)
        sent += UInt64(bytes.count)
    }
    try await connection.finishWriting()
    return .init(count: sent, sha256: Array(hash.finalize()).hex)
}

private func benchReceive(_ connection: TailnetConnection, limit: UInt64) async throws -> NetstackDigest {
    var hash = SHA256()
    var received: UInt64 = 0
    while let bytes = try await connection.read(upTo: BenchPattern.chunk) {
        received += UInt64(bytes.count)
        guard received <= limit else { throw GateFailure("Received \(received) bytes, more than the expected \(limit)") }
        hash.update(data: bytes)
    }
    return .init(count: received, sha256: Array(hash.finalize()).hex)
}

private func withBenchGate(impaired: Bool, neverDirectUDP: Bool, _ body: (Gate) async throws -> Void) async throws {
    let directory = FileManager.default.temporaryDirectory.appending(path: "swiftail-bench-\(UUID().uuidString)")
    let tool = GoTailnet(temporaryDirectory: directory)
    defer {
        if FileManager.default.fileExists(atPath: directory.path) {
            do { try FileManager.default.removeItem(at: directory) }
            catch { Issue.record("Could not clean up the benchmark state directory: \(redacted(String(describing: error)))") }
        }
    }
    var run: Task<Void, any Error>?
    do {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let ready = try await tool.start()
        if impaired { _ = try await tool.command(.init(cmd: "impairStart"), expecting: "impairStart") }
        if neverDirectUDP { _ = try await tool.command(.init(cmd: "setNeverDirectUDP", enabled: true), expecting: "neverDirectUDP") }
        let peer = try GatePeer(await tool.command(.init(cmd: "addPeer", name: "go-peer-a"), expecting: "peer"))
        let witness = try GatePeer(await tool.command(.init(cmd: "addPeer", name: "go-peer-b"), expecting: "peer"))
        let node = try TailnetNode(configuration: .init(stateDirectory: directory, hostname: "rd-mac-1a2b3c4d",
                                                      controlURL: try #require(ready.controlURL)), device: .inProcess)
        if impaired {
            var ports: Set<UInt16> = []
            try await netstackWait("Real UDP ports of both Go peers") {
                let mappings = try await tool.command(.init(cmd: "impairStatus"), expecting: "impairStatus").mappings ?? []
                ports = Set(mappings.filter { $0.name != "external" }.compactMap { IPEndpoint($0.real)?.port })
                return ports.count == 2
            }
            await node.setBlockedUDPPorts(ports)
        }
        run = Task { try await node.run() }
        let addresses = try await running(node)
        let runningAt = ContinuousClock.now
        let nodes = try #require(await tool.command(.init(cmd: "nodes"), expecting: "nodes").nodes)
        let local = try #require(nodes.first { Set($0.addresses) == Set(addresses.map(\.description)) })
        let gate = Gate(tool: tool, node: node, local: GatePeer(key: local.nodeKey, addresses: addresses), peer: peer,
                        witness: witness, runningAt: runningAt, controlURL: ready.controlURL)
        try await body(gate)
        run?.cancel()
        await tool.stop()
        _ = await run?.result
    } catch {
        run?.cancel()
        await tool.stop()
        let result = await run?.result
        var detail = redacted(String(describing: error))
        if case .failure(let failure) = result { detail += "\nTailnetNode.run: \(redacted(String(describing: failure)))" }
        throw GateFailure("\(detail)\n\(await tool.diagnostics())")
    }
}

private func benchMedian(_ values: [Double]) -> Double {
    let sorted = values.sorted()
    guard !sorted.isEmpty else { return 0 }
    let middle = sorted.count / 2
    return sorted.count.isMultiple(of: 2) ? (sorted[middle - 1] + sorted[middle]) / 2 : sorted[middle]
}

private func benchFormat(_ value: Double, _ digits: Int = 2) -> String {
    String(format: "%.\(digits)f", value)
}

private func benchUptime() -> String {
    let process = Process()
    let output = Pipe()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/uptime")
    process.standardOutput = output
    do {
        try process.run()
        process.waitUntilExit()
        let data = try output.fileHandleForReading.readToEnd() ?? Data()
        return String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    } catch {
        return "unavailable"
    }
}

private func benchPrint(_ line: String) {
    try? FileHandle.standardOutput.write(contentsOf: Data("\(line)\n".utf8))
}
