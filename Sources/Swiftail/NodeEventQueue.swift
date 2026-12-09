import SwiftailIO

final class NodeEventQueue: Sendable {
    private let queue = BoundedAsyncQueue<NodeEvent>(
        countLimit: TailnetNode.eventBufferLimit,
        isCoalesced: { $0 == .statusChanged },
        allowsMultipleWaiters: true
    )

    func push(_ event: NodeEvent) { queue.push(event) }
    func finish() { queue.finish(discardingBuffered: false) }
    func next() async -> NodeEvent? { await queue.next() }
}
