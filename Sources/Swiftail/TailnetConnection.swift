import SwiftailBase
import SwiftailNetstack

public final class TailnetConnection: Sendable {
    public let localEndpoint: IPEndpoint
    public let remoteEndpoint: IPEndpoint
    let node: TailnetNode
    let id: TCPStack.ConnectionID

    init(node: TailnetNode, id: TCPStack.ConnectionID, localEndpoint: IPEndpoint, remoteEndpoint: IPEndpoint) {
        self.node = node
        self.id = id
        self.localEndpoint = localEndpoint
        self.remoteEndpoint = remoteEndpoint
    }

    deinit {
        node.handleReleases.yield(.connection(id))
    }

    public func read(upTo maximumLength: Int = 65_536) async throws(ConnectionError) -> [UInt8]? {
        try await node.readConnection(id, upTo: maximumLength)
    }

    public func write(_ bytes: [UInt8]) async throws(ConnectionError) {
        try await node.writeConnection(id, bytes)
    }

    public func finishWriting() async throws(ConnectionError) {
        try await node.finishWritingConnection(id)
    }

    public func close() async {
        await node.closeConnection(id, aborting: false)
    }

    public func abort() async {
        await node.closeConnection(id, aborting: true)
    }
}
