import Testing

@testable import SwiftailWireGuard

@Suite("Replay protection window")
struct ReplayFilterTests {
    private static let rejectAfterMessages: UInt64 = .max - (1 << 13)
    private static let windowSize = ReplayFilter.windowSize

    @Test("Constants match wireguard-go")
    func constants() {
        #expect(Self.windowSize == 8128)
        #expect(Self.rejectAfterMessages == Constants.rejectAfterMessages)
    }

    @Test("34 fixed cases")
    func fixedSequence() {
        let limit = Self.windowSize + 1
        let reject = Self.rejectAfterMessages
        let cases: [(counter: UInt64, accepted: Bool)] = [
            (0, true),
            (1, true),
            (1, false),
            (9, true),
            (8, true),
            (7, true),
            (7, false),
            (limit, true),
            (limit - 1, true),
            (limit - 1, false),
            (limit - 2, true),
            (2, true),
            (2, false),
            (limit + 16, true),
            (3, false),
            (limit + 16, false),
            (limit * 4, true),
            (limit * 4 - (limit - 1), true),
            (10, false),
            (limit * 4 - limit, false),
            (limit * 4 - (limit + 1), false),
            (limit * 4 - (limit - 2), true),
            (limit * 4 + 1 - limit, false),
            (0, false),
            (reject, false),
            (reject - 1, true),
            (reject, false),
            (reject - 1, false),
            (reject - 2, true),
            (reject + 1, false),
            (reject + 2, false),
            (reject - 2, false),
            (reject - 3, true),
            (0, false),
        ]
        var filter = ReplayFilter()
        for (number, testCase) in cases.enumerated() {
            let accepted = filter.accept(testCase.counter, limit: reject)
            #expect(accepted == testCase.accepted, "Case \(number + 1): counter \(testCase.counter)")
        }
    }

    @Test("bulk 1: 1 through window size in order, then 0")
    func bulk1() {
        var filter = ReplayFilter()
        expectAll(&filter, 1...Self.windowSize)
        #expect(accept(&filter, 0))
        #expect(!accept(&filter, 0))
    }

    @Test("bulk 2: 2 through window+1 in order, then 1 and 0")
    func bulk2() {
        var filter = ReplayFilter()
        expectAll(&filter, 2...(Self.windowSize + 1))
        #expect(accept(&filter, 1))
        #expect(!accept(&filter, 0))
    }

    @Test("bulk 3: window+1 down to 1")
    func bulk3() {
        var filter = ReplayFilter()
        expectAll(&filter, (1...(Self.windowSize + 1)).reversed())
    }

    @Test("bulk 4: window+2 down to 2, then 0")
    func bulk4() {
        var filter = ReplayFilter()
        expectAll(&filter, (2...(Self.windowSize + 2)).reversed())
        #expect(!accept(&filter, 0))
    }

    @Test("bulk 5: window down to 1, window+1, then 0")
    func bulk5() {
        var filter = ReplayFilter()
        expectAll(&filter, (1...Self.windowSize).reversed())
        #expect(accept(&filter, Self.windowSize + 1))
        #expect(!accept(&filter, 0))
    }

    @Test("bulk 6: window down to 1, 0, then window+1")
    func bulk6() {
        var filter = ReplayFilter()
        expectAll(&filter, (1...Self.windowSize).reversed())
        #expect(accept(&filter, 0))
        #expect(accept(&filter, Self.windowSize + 1))
    }

    private func accept(_ filter: inout ReplayFilter, _ counter: UInt64) -> Bool {
        filter.accept(counter, limit: Self.rejectAfterMessages)
    }

    private func expectAll(_ filter: inout ReplayFilter, _ counters: some Sequence<UInt64>) {
        let rejected = counters.first { !filter.accept($0, limit: Self.rejectAfterMessages) }
        #expect(rejected == nil, "Rejected counter: \(String(describing: rejected))")
    }
}
