import Testing

@testable import SwiftailIO

@Suite("Bounded async queue")
struct BoundedAsyncQueueTests {
    @Test("push(contentsOf:) without a waiting consumer buffers every element in order")
    func pushContentsBuffersInOrder() {
        let queue = BoundedAsyncQueue<Int>(countLimit: 8)
        queue.push(contentsOf: [1, 2, 3])
        queue.push(contentsOf: [])
        queue.push(contentsOf: [4])
        #expect(queue.backlog.count == 4)
        #expect(queue.takeAll() == [1, 2, 3, 4])
        #expect(queue.takeAll().isEmpty)
    }

    @Test("push(contentsOf:) hands the first element to a waiting consumer and leaves the rest for takeAll")
    func pushContentsWakesWaiter() async {
        let queue = BoundedAsyncQueue<Int>(countLimit: 8)
        let consumer = Task { await queue.next() }
        try? await Task.sleep(for: .milliseconds(50))
        queue.push(contentsOf: [10, 11, 12])
        #expect(await consumer.value == 10)
        #expect(queue.takeAll() == [11, 12])
    }

    @Test("push(contentsOf:) gives one element to each waiting consumer before buffering the rest")
    func pushContentsWakesEveryWaiter() async {
        let queue = BoundedAsyncQueue<Int>(countLimit: 8, allowsMultipleWaiters: true)
        let first = Task { await queue.next() }
        let second = Task { await queue.next() }
        try? await Task.sleep(for: .milliseconds(50))
        queue.push(contentsOf: [1, 2, 3])
        let received = Set([await first.value, await second.value].compactMap { $0 })
        #expect(received == [1, 2])
        #expect(queue.takeAll() == [3])
    }

    @Test("push(contentsOf:) evicts the oldest elements past the count and byte limits, as repeated push does")
    func pushContentsHonorsLimits() {
        let counted = BoundedAsyncQueue<Int>(countLimit: 3)
        counted.push(contentsOf: Array(0..<5))
        #expect(counted.takeAll() == [2, 3, 4])

        let sized = BoundedAsyncQueue<[UInt8]>(countLimit: 8, byteLimit: 4, byteCount: \.count)
        sized.push(contentsOf: [[1, 1], [2, 2], [3, 3]])
        #expect(sized.takeAll() == [[2, 2], [3, 3]])
    }

    @Test("take(upTo:) removes at most the given number of the oldest elements and leaves the rest queued")
    func takeUpToLimit() {
        let queue = BoundedAsyncQueue<Int>(countLimit: 8)
        queue.push(contentsOf: Array(0..<5))
        #expect(queue.take(upTo: 0).isEmpty)
        #expect(queue.take(upTo: 3) == [0, 1, 2])
        #expect(queue.backlog.count == 2)
        #expect(queue.take(upTo: 10) == [3, 4])
        #expect(queue.take(upTo: 1).isEmpty)
        queue.push(5)
        #expect(queue.takeAll() == [5])
    }

    @Test("push(contentsOf:) after finish is ignored")
    func pushContentsAfterFinish() async {
        let queue = BoundedAsyncQueue<Int>(countLimit: 8)
        queue.finish()
        queue.push(contentsOf: [1, 2])
        #expect(queue.backlog.count == 0)
        #expect(await queue.next() == nil)
    }
}
