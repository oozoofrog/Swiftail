import SwiftailBase
import SwiftailControl

public struct PacketFilter: Sendable {
    public enum Verdict: Sendable, Equatable {
        case accept
        case drop(DropReason)
    }

    public enum DropReason: Sendable, Equatable {
        case notForUs, noRuleMatched, multicastOrLinkLocal
    }

    private var matches: [FilterMatch]
    private var localAddresses: Set<IPAddress>
    private var flows = FlowTable()

    public static var allowNone: PacketFilter {
        PacketFilter(matches: [], localAddresses: [])
    }

    public init(rules: [FilterRule], localAddresses: [IPAddress]) {
        self.init(matches: FilterMatch.matches(from: rules), localAddresses: Set(localAddresses))
    }

    private init(matches: [FilterMatch], localAddresses: Set<IPAddress>) {
        self.matches = matches
        self.localAddresses = localAddresses
    }

    public mutating func checkInbound(_ packet: IPPacket) -> Verdict {
        if Self.isMulticastOrLinkLocal(packet.destination) { return .drop(.multicastOrLinkLocal) }
        guard localAddresses.contains(packet.destination) else { return .drop(.notForUs) }
        return isAllowed(packet) ? .accept : .drop(.noRuleMatched)
    }

    public mutating func recordOutbound(_ packet: IPPacket) {
        guard packet.transportProtocol == .udp || packet.transportProtocol == .sctp else { return }
        flows.recordReply(to: packet)
    }

    public mutating func replaceRules(_ rules: [FilterRule], localAddresses: [IPAddress]) {
        matches = FilterMatch.matches(from: rules)
        self.localAddresses = Set(localAddresses)
    }

    private mutating func isAllowed(_ packet: IPPacket) -> Bool {
        switch packet.transportProtocol {
        case .tcp: !packet.isTCPSYN || matches.contains { $0.matches(packet) }
        case .udp, .sctp: flows.containsFlow(of: packet) || matches.contains { $0.matches(packet) }
        case .icmpv4, .icmpv6: Self.isICMPReplyOrError(packet) || matches.contains { $0.matchesAddresses(of: packet) }
        case .tsmp: true
        case .other: matches.contains { $0.matchesAllPorts(of: packet) }
        }
    }

    private static func isICMPReplyOrError(_ packet: IPPacket) -> Bool {
        guard let (type, code) = packet.icmpTypeAndCode else { return false }
        if packet.transportProtocol == .icmpv4 {
            return (type == 0 && code == 0) || [3, 11, 12].contains(type)
        }
        return (type == 129 && code == 0) || (1...4).contains(type)
    }

    private static func isMulticastOrLinkLocal(_ address: IPAddress) -> Bool {
        let bytes = address.bytes
        if address.isIPv4 {
            return bytes[0] & 0xF0 == 224 || (bytes[0] == 169 && bytes[1] == 254)
        }
        return bytes[0] == 0xFF || (bytes[0] == 0xFE && bytes[1] & 0xC0 == 0x80)
    }
}

struct FlowTable: Sendable {
    struct Flow: Hashable, Sendable {
        let protocolNumber: UInt8
        let source: IPAddress
        let sourcePort: UInt16
        let destination: IPAddress
        let destinationPort: UInt16
    }

    static let capacity = 512

    private var lastUse: [Flow: UInt64] = [:]
    private var clock: UInt64 = 0

    mutating func recordReply(to outbound: IPPacket) {
        let reply = Flow(
            protocolNumber: outbound.protocolNumber,
            source: outbound.destination,
            sourcePort: outbound.destinationPort,
            destination: outbound.source,
            destinationPort: outbound.sourcePort
        )
        if lastUse[reply] == nil, lastUse.count >= Self.capacity,
           let oldest = lastUse.min(by: { $0.value < $1.value })?.key {
            lastUse[oldest] = nil
        }
        touch(reply)
    }

    mutating func containsFlow(of inbound: IPPacket) -> Bool {
        let flow = Flow(
            protocolNumber: inbound.protocolNumber,
            source: inbound.source,
            sourcePort: inbound.sourcePort,
            destination: inbound.destination,
            destinationPort: inbound.destinationPort
        )
        guard lastUse[flow] != nil else { return false }
        touch(flow)
        return true
    }

    private mutating func touch(_ flow: Flow) {
        clock += 1
        lastUse[flow] = clock
    }
}
