import SwiftailBase
import SwiftailDERP
import SwiftailIO
import SwiftailMagicsock

extension TailnetNode {
    struct DERPLink: Sendable {
        let region: Int64
        let servers: [DERPServer]
        let client: DERPClient
        let outbox: DERPOutbox
    }

    struct DERPDatagram: Sendable {
        var bytes: [UInt8]
        var peer: NodePublicKey
    }

    final class DERPOutbox: Sendable {
        private let queue = BoundedAsyncQueue<DERPDatagram>(
            countLimit: TailnetNode.outboundDatagramLimit,
            byteLimit: TailnetNode.outboundByteLimit,
            byteCount: \.bytes.count,
            evictZeroByteItemsOnByteLimit: true,
            allowsMultipleWaiters: false
        )

        func push(_ datagram: DERPDatagram) { queue.push(datagram) }
        func push(contentsOf datagrams: [DERPDatagram]) { queue.push(contentsOf: datagrams) }
        private let closedSignal = AsyncStream.makeStream(of: Void.self)

        func close() {
            queue.finish(discardingBuffered: true)
            closedSignal.continuation.finish()
        }

        func waitUntilClosed() async {
            for await _ in closedSignal.stream {}
        }

        func next() async -> DERPDatagram? { await queue.next() }

        func nextBatch() async -> [(peer: NodePublicKey, packet: [UInt8])]? {
            guard let first = await queue.next() else { return nil }
            return ([first] + queue.take(upTo: DERPClient.queuedPacketLimit - 1)).map { ($0.peer, $0.bytes) }
        }

        var backlog: (count: Int, bytes: Int) { queue.backlog }
    }

    @discardableResult
    func openDERPLink(to region: Int64) -> DERPLink? {
        if let link = derpLinks[region] { return link }
        let servers = DERPServer.servers(of: lastNetmap?.derpMap?.regions?[region])
        guard let nodeKey, !servers.isEmpty else { return nil }
        let link = DERPLink(
            region: region,
            servers: servers,
            client: DERPClient(servers: servers, privateKey: nodeKey, isPreferred: region == homeRegion, interface: defaultInterface),
            outbox: DERPOutbox()
        )
        derpLinks[region] = link
        openedDERPLinks.yield(link)
        return link
    }

    func closeDERPLink(to region: Int64) {
        connectedDERPRegions.remove(region)
        derpLinks.removeValue(forKey: region)?.outbox.close()
    }

    func closeAllDERPLinks() {
        for region in derpLinks.keys { closeDERPLink(to: region) }
    }

    func sendDERP(_ bytes: [UInt8], to peer: NodePublicKey, region: Int64) {
        outgoingDERP[region, default: []].append(DERPDatagram(bytes: bytes, peer: peer))
    }

    func flushDERP() {
        guard !outgoingDERP.isEmpty else { return }
        for (region, datagrams) in outgoingDERP { openDERPLink(to: region)?.outbox.push(contentsOf: datagrams) }
        outgoingDERP.removeAll(keepingCapacity: true)
    }

    func maintainDERP() async {
        await withDiscardingTaskGroup { group in
            for await link in openedDERPLinks.stream {
                group.addTask { await self.serve(link) }
            }
        }
    }

    private func serve(_ link: DERPLink) async {
        await withTaskGroup(of: Void.self) { group in
            group.addTask { await link.client.run() }
            group.addTask {
                for await event in link.client.events { await self.handle(event, from: link) }
            }
            group.addTask {
                while let batch = await link.outbox.nextBatch() { await link.client.send(batch) }
            }
            group.addTask { await link.outbox.waitUntilClosed() }
            await group.next()
            group.cancelAll()
        }
    }

    private func handle(_ first: DERPClient.Event, from link: DERPLink) {
        let now = ContinuousClock.now
        beginProcessing()
        handle(first, from: link, at: now)
        for event in link.client.takeQueuedEvents() { handle(event, from: link, at: now) }
        endProcessing(at: now)
    }

    private func handle(_ event: DERPClient.Event, from link: DERPLink, at now: ContinuousClock.Instant) {
        let isCurrent = derpLinks[link.region]?.client === link.client
        switch event {
        case let .packet(bytes, from: peer):
            process(magicsock?.receiveDERP(bytes, from: peer, region: link.region, at: now) ?? [], at: now)
        case .connected:
            guard isCurrent else { return }
            Self.log.info("DERP region \(link.region, privacy: .public): connected")
            connectedDERPRegions.insert(link.region)
            if link.region == homeRegion { announce(stateMachine.connected()) }
        case .disconnected:
            guard isCurrent else { return }
            Self.log.info("DERP region \(link.region, privacy: .public): disconnected, reconnecting")
            connectedDERPRegions.remove(link.region)
        case let .attemptFailed(failure, consecutiveFailures):
            guard isCurrent, consecutiveFailures == 1 || consecutiveFailures.isMultiple(of: 10) else { return }
            Self.log.info(
                "DERP region \(link.region, privacy: .public): connection failed (\(String(describing: failure), privacy: .public)), \(consecutiveFailures, privacy: .public) consecutive failures"
            )
        case .peerGone:
            break
        }
    }
}
