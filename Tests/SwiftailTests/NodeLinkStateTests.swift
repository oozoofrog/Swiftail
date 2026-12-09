import CryptoKit
import Foundation
import SwiftailBase
import SwiftailControl
import Testing
@testable import Swiftail

@Suite("Node connection state")
struct NodeLinkStateTests {
    private static let derpNode =
        #"{"Name":"1a","RegionID":1,"HostName":"derp.example.com","IPv4":"127.0.0.1","IPv6":"none","DERPPort":8443}"#

    private static func netmap(regions: String) throws -> Netmap {
        try NodeTestSupport.netmap(regions: regions)
    }

    @Test("After running, a netmap that removes the home region leaves running in effect without emitting it again")
    func homeLossKeepsRunning() async throws {
        let node = try TailnetNode(configuration: try NodeTestSupport.unusedConfiguration())
        await node.apply(try Self.netmap(regions: #""1":{"RegionID":1,"Nodes":[\#(Self.derpNode)]}"#))
        await node.markHomeDERPConnectedForTesting()
        await node.apply(try Self.netmap(regions: ""))

        #expect(await node.status.state == .running)
        node.eventQueue.finish()
        let seen = await NodeTestSupport.drain(node.events)
        #expect(seen == [.stateChanged(.running), .statusChanged])
    }

    @Test("Closes a region's connection when its server definition changes, and reopens it to the new server if it is home. An identical definition leaves the connection intact")
    func redefinedRegionIsReopened() async throws {
        let node = try TailnetNode(configuration: try NodeTestSupport.unusedConfiguration())
        func region(_ id: Int, host: String) -> String {
            #""\#(id)":{"RegionID":\#(id),"Nodes":[{"Name":"\#(id)a","RegionID":\#(id),"HostName":"\#(host)","IPv4":"127.0.0.1","IPv6":"none","DERPPort":8443}]}"#
        }
        await node.setNodeKeyForTesting(Curve25519.KeyAgreement.PrivateKey())
        await node.apply(try Self.netmap(regions: region(1, host: "a.example.com") + "," + region(2, host: "b.example.com")))
        await node.homeRegionChanged(to: 1)
        await node.openDERPLink(to: 2)
        let home = try #require(await node.derpLinks[1])
        let other = try #require(await node.derpLinks[2])

        await node.apply(try Self.netmap(regions: region(1, host: "a.example.com") + "," + region(2, host: "b.example.com")))
        #expect(await node.derpLinks[1]?.client === home.client)
        #expect(await node.derpLinks[2]?.client === other.client)

        await node.apply(try Self.netmap(regions: region(1, host: "c.example.com") + "," + region(2, host: "d.example.com")))
        let reopened = try #require(await node.derpLinks[1])
        #expect(reopened.client !== home.client)
        #expect(reopened.servers.map(\.hostName) == ["c.example.com"])
        #expect(await node.derpLinks[2] == nil)
    }
}

private extension TailnetNode {
    func setNodeKeyForTesting(_ key: Curve25519.KeyAgreement.PrivateKey) {
        nodeKey = key
    }

    func markHomeDERPConnectedForTesting() {
        announce(stateMachine.connected())
    }
}
