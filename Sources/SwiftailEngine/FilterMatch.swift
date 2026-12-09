import SwiftailBase
import SwiftailControl

struct AddressRange: Sendable, Equatable {
    private let lower: [UInt8]
    private let upper: [UInt8]

    private init(lower: [UInt8], upper: [UInt8]) {
        self.lower = lower
        self.upper = upper
    }

    init(_ address: IPAddress) {
        lower = address.bytes
        upper = address.bytes
    }

    init(_ prefix: IPPrefix) {
        lower = prefix.address.bytes
        upper = prefix.address.bytes.enumerated().map { index, byte in
            byte | UInt8(truncatingIfNeeded: 0xFF >> min(max(prefix.length - index * 8, 0), 8))
        }
    }

    init?(from lower: IPAddress, through upper: IPAddress) {
        guard lower.bytes.count == upper.bytes.count, !upper.bytes.lexicographicallyPrecedes(lower.bytes) else { return nil }
        self.lower = lower.bytes
        self.upper = upper.bytes
    }

    func contains(_ address: IPAddress) -> Bool {
        address.bytes.count == lower.count
            && !address.bytes.lexicographicallyPrecedes(lower)
            && !upper.lexicographicallyPrecedes(address.bytes)
    }

    static func ranges(parsing text: String) -> [AddressRange] {
        if text == "*" { return [everything(byteCount: 4), everything(byteCount: 16)] }
        if text.hasPrefix("cap:") { return [] }
        if text.contains("/") {
            guard let prefix = IPPrefix(text), IPAddress(String(text.prefix { $0 != "/" })) == prefix.address else { return [] }
            return [AddressRange(prefix)]
        }
        let ends = text.split(separator: "-", omittingEmptySubsequences: false)
        if ends.count == 2 {
            guard let lower = IPAddress(String(ends[0])), let upper = IPAddress(String(ends[1])),
                  let range = AddressRange(from: lower, through: upper)
            else { return [] }
            return [range]
        }
        return IPAddress(text).map { [AddressRange($0)] } ?? []
    }

    private static func everything(byteCount: Int) -> AddressRange {
        AddressRange(lower: [UInt8](repeating: 0, count: byteCount), upper: [UInt8](repeating: 0xFF, count: byteCount))
    }
}

struct FilterMatch: Sendable {
    struct Destination: Sendable {
        let addresses: AddressRange
        let firstPort: UInt16
        let lastPort: UInt16

        func contains(port: UInt16) -> Bool { firstPort <= port && port <= lastPort }
        var coversAllPorts: Bool { firstPort == 0 && lastPort == .max }
    }

    let protocols: Set<UInt8>
    let sources: [AddressRange]
    let destinations: [Destination]

    private static let defaultProtocols: Set<UInt8> = [6, 17, 1, 58]

    func matches(_ packet: IPPacket) -> Bool {
        protocols.contains(packet.protocolNumber) && containsSource(of: packet)
            && destinations.contains { $0.addresses.contains(packet.destination) && $0.contains(port: packet.destinationPort) }
    }

    func matchesAddresses(of packet: IPPacket) -> Bool {
        containsSource(of: packet) && destinations.contains { $0.addresses.contains(packet.destination) }
    }

    func matchesAllPorts(of packet: IPPacket) -> Bool {
        protocols.contains(packet.protocolNumber) && containsSource(of: packet)
            && destinations.contains { $0.coversAllPorts && $0.addresses.contains(packet.destination) }
    }

    private func containsSource(of packet: IPPacket) -> Bool {
        sources.contains { $0.contains(packet.source) }
    }

    static func matches(from rules: [FilterRule]) -> [FilterMatch] {
        guard rules.allSatisfy({ $0.srcBits.isEmpty && $0.dstPorts.allSatisfy { $0.bits == nil } }) else { return [] }
        return rules.compactMap(FilterMatch.init(rule:))
    }

    private init?(rule: FilterRule) {
        let sources = rule.srcIPs.flatMap(AddressRange.ranges(parsing:))
        let destinations = rule.dstPorts.flatMap { port in
            AddressRange.ranges(parsing: port.ip).map {
                Destination(addresses: $0, firstPort: port.ports.first, lastPort: port.ports.last)
            }
        }
        guard !sources.isEmpty, !destinations.isEmpty else { return nil }
        self.sources = sources
        self.destinations = destinations
        protocols = rule.ipProto.isEmpty ? Self.defaultProtocols : Set(rule.ipProto.compactMap(UInt8.init(exactly:)))
    }
}
