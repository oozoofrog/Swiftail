public final class TailnetListener: AsyncSequence, Sendable {
    public typealias Element = TailnetConnection
    public typealias Failure = Never

    public let port: UInt16
    let node: TailnetNode
    let token: UInt64

    init(node: TailnetNode, token: UInt64, port: UInt16) {
        self.node = node
        self.token = token
        self.port = port
    }

    deinit {
        node.handleReleases.yield(.listener(token))
    }

    public func close() async {
        await node.closeListener(token)
    }

    public func makeAsyncIterator() -> Iterator {
        Iterator(listener: self)
    }

    public struct Iterator: AsyncIteratorProtocol {
        let listener: TailnetListener

        public mutating func next() async -> TailnetConnection? {
            await listener.node.nextConnection(from: listener.token)
        }
    }
}
