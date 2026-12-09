import SwiftailNetstack
import Testing

@Suite("Realistic round-trip loss recovery baseline", .serialized)
struct RealisticRoundTripBaselineTests {
    struct Scenario: Sendable, CustomTestStringConvertible {
        let roundTrip: Int
        let burst: Int?

        var testDescription: String {
            "rtt=\(roundTrip)ms, loss=\(burst.map { "burst k=\($0)" } ?? "random 1%")"
        }

        var policies: (client: LinkSimulator.Policy, server: LinkSimulator.Policy) {
            let delay = Duration.microseconds(roundTrip * 500)
            guard let burst else {
                return (.init(delay: delay, lossPercent: 1), .init(delay: delay, lossPercent: 1))
            }
            let start = RealisticRoundTripBaselineTests.burstStart
            let rule = LinkSimulator.DropRule(occurrences: Set(start..<start + burst)) { !$0.payload.isEmpty }
            return (.init(delay: delay, rules: [rule]), .init(delay: delay))
        }
    }

    static let size = 1_048_576
    static let burstStart = 200
    static let scenarios: [Scenario] = [5, 30, 80].flatMap { roundTrip in
        [nil, 5, 15, 30].map { Scenario(roundTrip: roundTrip, burst: $0) }
    }

    @Test("Transfers 1MiB intact at a realistic RTT under random or burst loss and reports the recovery baseline", arguments: scenarios)
    func baseline(_ scenario: Scenario) throws {
        let policies = scenario.policies
        var link = try LinkSimulator(seed: 0x5EED, clientPolicy: policies.client, serverPolicy: policies.server)
        link.recordsTransmissions = false
        try link.open()
        let start = link.elapsed
        let payload = scenarioBytes(Self.size, salt: 41)
        var accepted = 0
        var received: [UInt8] = []
        received.reserveCapacity(Self.size)
        try link.run(for: .seconds(600), application: { link in
            if accepted < payload.count, try link.connection(.client).writableByteCount > 0 {
                accepted += try link.write(payload[accepted...], from: .client)
            }
            while case let chunk = try link.read(from: .server), !chunk.isEmpty {
                received += chunk
            }
        }, until: { link in
            received.count == payload.count && link.connections[0]?.unacknowledgedSendByteCount == 0
        })
        let completion = link.elapsed - start
        let statistics = try link.connection(.client).statistics
        let causes = [
            statistics.retransmissionTimeoutsDuringRecovery, statistics.retransmissionTimeoutsRepeated,
            statistics.retransmissionTimeoutsAtTail, statistics.retransmissionTimeoutsWithDuplicateAcks,
        ]
        #expect(Self.hash(received) == Self.hash(payload))
        #expect(received == payload)
        #expect(statistics.sentBytes == Self.size)
        #expect(causes.reduce(0, +) <= statistics.retransmissionTimeouts)
        if scenario.burst != nil { #expect(link.droppedCounts == [scenario.burst ?? 0, 0]) }
        print(
            "Baseline \(scenario.testDescription): completion=\(completion), dropped=\(link.droppedCounts), "
                + "retransmitted=\(statistics.retransmittedBytes)B, RTO=\(statistics.retransmissionTimeouts) "
                + "(recovery \(causes[0]), repeated \(causes[1]), tail \(causes[2]), duplicate ACKs \(causes[3]), "
                + "no feedback \(statistics.retransmissionTimeouts - causes.reduce(0, +))), "
                + "fast retransmits=\(statistics.fastRetransmits), "
                + "partial ACK retransmits=\(statistics.partialAcknowledgmentRetransmits), "
                + "duplicate ACKs=\(statistics.duplicateAcknowledgments), "
                + "SACK-excluded=\(statistics.sackExcludedDuplicateAcknowledgments), "
                + "peak cwnd=\(statistics.maximumCongestionWindow)B")
    }

    private static func hash(_ bytes: [UInt8]) -> UInt64 {
        bytes.reduce(0xCBF2_9CE4_8422_2325) { ($0 ^ UInt64($1)) &* 0x100_0000_01B3 }
    }
}
