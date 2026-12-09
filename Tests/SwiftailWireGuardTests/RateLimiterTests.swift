import Testing

import SwiftailBase
@testable import SwiftailWireGuard

@Suite("Per-source rate limiting")
struct RateLimiterTests {
    @Test("Go TestRatelimiter allows a burst of 5, 1 every 50 ms, and 2 after 100 ms")
    func goSchedule() throws {
        let packetCost = Duration.milliseconds(50)
        let schedule: [(wait: Duration, allowed: Bool)] = [
            (.zero, true), (.zero, true), (.zero, true), (.zero, true), (.zero, true),
            (.zero, false),
            (packetCost, true),
            (.zero, false),
            (packetCost * 2, true),
            (.zero, true),
            (.zero, false),
        ]
        let hosts = try ["127.0.0.1", "192.168.1.1", "172.167.2.3", "97.231.252.215", "248.97.91.167", "188.208.233.47",
                         "104.2.183.179", "72.129.46.120", "2001:0db8:0a0b:12f0:0000:0000:0000:0001",
                         "f5c2:818f:c052:655a:9860:b136:6894:25f0", "b2d7:15ab:48a7:b07c:a541:f144:a9fe:54fc",
                         "a47b:786e:1671:a22b:d6f9:4ab0:abc7:c918", "ea1e:d155:7f7a:98fb:2bf5:9483:80f6:5445",
                         "3f0e:54a2:f5b4:cd19:a21d:58e1:3746:84c4"].map { try #require(IPAddress($0)).bytes }

        var limiter = RateLimiter()
        var now = t0
        for (step, entry) in schedule.enumerated() {
            now += entry.wait + .nanoseconds(1)
            for host in hosts {
                let result = limiter.allow(host, at: now)
                #expect(result == entry.allowed, "Step \(step)")
            }
        }
    }

    @Test("A full table rejects new hosts and accepts them after deleting entries idle for more than 1 second")
    func tableLimit() {
        var limiter = RateLimiter()
        func host(_ i: Int) -> [UInt8] { [10, UInt8(i >> 16 & 0xFF), UInt8(i >> 8 & 0xFF), UInt8(i & 0xFF)] }
        func allow(_ host: [UInt8], at now: ContinuousClock.Instant) -> Bool { limiter.allow(host, at: now) }
        for i in 0..<RateLimiter.maximumEntries {
            #expect(allow(host(i), at: t0))
        }
        let newcomer = host(RateLimiter.maximumEntries)
        #expect(!allow(newcomer, at: t0))
        #expect(!allow(newcomer, at: t0 + .seconds(1)))
        #expect(allow(host(0), at: t0 + .seconds(1)))
        #expect(allow(newcomer, at: t0 + .seconds(1) + .nanoseconds(1)))
        #expect(allow(host(1), at: t0 + .seconds(1) + .nanoseconds(2)))
    }
}
