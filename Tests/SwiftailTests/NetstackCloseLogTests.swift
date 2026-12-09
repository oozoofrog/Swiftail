import Foundation
import SwiftailNetstack
import Testing
@testable import Swiftail

@Suite("Node TCP connection close log")
struct NetstackCloseLogTests {
    private static func statistics(openedAt: ContinuousClock.Instant) -> TCPConnection.Statistics {
        var statistics = TCPConnection.Statistics(openedAt: openedAt)
        statistics.sackPermitted = true
        statistics.sentBytes = 262_144
        statistics.retransmittedBytes = 1_200
        statistics.retransmissionTimeouts = 5
        statistics.sackExcludedDuplicateAcknowledgments = 4
        statistics.retransmissionTimeoutsDuringRecovery = 1
        statistics.retransmissionTimeoutsRepeated = 1
        statistics.retransmissionTimeoutsAtTail = 1
        statistics.retransmissionTimeoutsWithDuplicateAcks = 1
        statistics.maximumCongestionWindow = 143_840
        return statistics
    }

    @Test("The line for an application-held connection has no suffix. The line for a connection that closed after release ends with `, closed after release`")
    func releasedSuffix() {
        let openedAt = ContinuousClock.now
        let statistics = Self.statistics(openedAt: openedAt)
        let held = statistics.closeLogLine(
            reason: .aborted, closedAt: openedAt + .milliseconds(240), afterRelease: false)
        #expect(
            held
                == "Connection ended: aborted, lifetime 240ms, sent 262144B, retransmitted 1200B, RTO 5, fast retransmits 0, "
                + "partial ACK retransmits 0, duplicate ACKs 0, ACKs with SACK 0, SACK negotiated true, peak cwnd 143840B, ssthresh reductions 0, "
                + "SACK-excluded duplicate ACKs 4, RTO in recovery 1, RTO repeated 1, RTO at tail 1, RTO after duplicate ACKs 1")
        let released = statistics.closeLogLine(
            reason: .finished, closedAt: openedAt + .milliseconds(240), afterRelease: true)
        #expect(released == held.replacingOccurrences(of: "aborted", with: "finished") + ", closed after release")
    }
}
