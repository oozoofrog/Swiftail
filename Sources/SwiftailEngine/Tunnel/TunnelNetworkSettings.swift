import Foundation
import SwiftailBase
import SwiftailControl

public struct TunnelNetworkSettings: Sendable, Equatable {
    public var addresses: [IPPrefix]
    public var routes: [IPPrefix]
    public var dnsServers: [IPAddress]
    public var dnsMatchDomains: [String]
    public var mtu: Int

    public init?(netmap: Netmap, mtu: Int, at now: Date) {
        var addresses: [IPPrefix] = []
        for prefix in netmap.selfNode.addresses where prefix.isSingleAddress && !addresses.contains(prefix) {
            addresses.append(prefix)
        }
        guard !addresses.isEmpty else { return nil }
        let hasIPv4 = addresses.contains { $0.address.isIPv4 }
        let hasIPv6 = addresses.contains { !$0.address.isIPv4 }

        self.addresses = addresses
        routes = Self.routes(
            for: EnginePeer.peers(in: netmap, at: now),
            oneCGNAT: netmap.selfNode.capMap["one-cgnat?v=true"] != nil,
            hasIPv4: hasIPv4, hasIPv6: hasIPv6)
        dnsServers = []
        dnsMatchDomains = []
        self.mtu = mtu

        let zones = Self.localZones(in: netmap, at: now)
        if !zones.isEmpty {
            let ipv4Only = netmap.selfNode.capMap["force-register-magicdns-ipv4-only"] != nil
            dnsServers = Self.dnsServers(hasIPv4: hasIPv4, hasIPv6: hasIPv6, ipv4Only: ipv4Only)
            dnsMatchDomains = zones.map { String($0.dropLast()) }
        }
    }

    static func dnsServers(hasIPv4: Bool, hasIPv6: Bool, ipv4Only: Bool) -> [IPAddress] {
        let wantsIPv6 = hasIPv6 && !(ipv4Only && hasIPv4)
        return [hasIPv4 ? ServiceIP.ipv4 : nil, wantsIPv6 ? ServiceIP.ipv6 : nil].compactMap(\.self)
    }

    static func localZones(in netmap: Netmap, at now: Date) -> [String] {
        guard let dns = netmap.dnsConfig, !netmap.selfNode.isExpired(at: now) else { return [] }

        var zones: Set<String> = []
        var routeKeys: [String] = []
        if dns.proxied {
            for zone in magicDNSZones(selfName: netmap.selfNode.name) {
                zones.insert(zone)
                routeKeys.append(zone)
            }
        }
        for (suffix, resolvers) in dns.routes {
            guard let zone = zoneName(suffix) else { continue }
            routeKeys.append(zone)
            if resolvers.isEmpty, zone != "." { zones.insert(zone) }
        }
        for record in dns.extraRecords {
            guard record.addressValue != nil,
                  let name = zoneName(record.name), name != ".",
                  !routeKeys.contains(where: { $0 == name || $0 == "." || name.hasSuffix("." + $0) })
            else { continue }
            zones.insert(name)
            routeKeys.append(name)
        }
        return zones.sorted { $0.utf8.lexicographicallyPrecedes($1.utf8) }
    }

    private static func magicDNSZones(selfName: String) -> [String] {
        let suffix = Netmap.magicDNSSuffix(ofNodeName: selfName)
        guard !suffix.isEmpty, let suffixZone = zoneName(suffix), suffixZone != "." else { return [] }
        return [suffixZone, "0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa."] + (64...127).map { "\($0).100.in-addr.arpa." }
    }

    private static func zoneName(_ text: String) -> String? {
        var name = text.utf8[...]
        if name.first == UInt8(ascii: ".") { name = name.dropFirst() }
        if name.last == UInt8(ascii: ".") { name = name.dropLast() }
        if name.isEmpty { return "." }
        guard name.count + 1 <= 254,
              name.allSatisfy({ $0 > 0x20 && $0 < 0x7F }),
              name.split(separator: UInt8(ascii: "."), omittingEmptySubsequences: false).allSatisfy({ (1...63).contains($0.count) })
        else { return nil }
        return String(decoding: name.map(\.asciiLowercased), as: UTF8.self) + "."
    }

    static let cgnatThreshold = 10_000

    static func routes(for peers: [EnginePeer], oneCGNAT: Bool, hasIPv4: Bool, hasIPv6: Bool) -> [IPPrefix] {
        let serviceRoutes = Self.serviceRoutes(hasIPv4: hasIPv4, hasIPv6: hasIPv6)
        let cgnatRange = IPPrefix("100.64.0.0/10")
        let tailscaleULA = IPPrefix("fd7a:115c:a1e0::/48")

        var cgnatHosts: Set<IPPrefix> = []
        var hasULAHost = false
        var others: Set<IPPrefix> = []
        for prefix in peers.lazy.flatMap(\.allowedIPs) where !allServiceRoutes.contains(prefix) {
            if prefix.isSingleAddress, cgnatRange?.contains(prefix.address) == true {
                cgnatHosts.insert(prefix)
            } else if prefix.isSingleAddress, tailscaleULA?.contains(prefix.address) == true {
                hasULAHost = true
            } else {
                others.insert(prefix)
            }
        }

        var routes = others
        if cgnatHosts.count > (oneCGNAT ? 1 : Self.cgnatThreshold) {
            routes.formUnion([cgnatRange].compactMap(\.self))
        } else {
            routes.formUnion(cgnatHosts)
        }
        if hasULAHost { routes.formUnion([tailscaleULA].compactMap(\.self)) }

        return routes.filter { $0.address.isIPv4 ? hasIPv4 : hasIPv6 }.sorted(by: precedes) + serviceRoutes
    }

    private static func serviceRoutes(hasIPv4: Bool, hasIPv6: Bool) -> [IPPrefix] {
        [hasIPv4 ? IPPrefix("\(ServiceIP.ipv4Text)/32") : nil, hasIPv6 ? IPPrefix("\(ServiceIP.ipv6Text)/128") : nil].compactMap(\.self)
    }

    private static var allServiceRoutes: [IPPrefix] {
        serviceRoutes(hasIPv4: true, hasIPv6: true)
    }

    private static func precedes(_ lhs: IPPrefix, _ rhs: IPPrefix) -> Bool {
        if lhs.address.isIPv4 != rhs.address.isIPv4 { return lhs.address.isIPv4 }
        if lhs.address.bytes != rhs.address.bytes { return lhs.address.bytes.lexicographicallyPrecedes(rhs.address.bytes) }
        return lhs.length < rhs.length
    }
}

extension DNSRecord {
    var addressValue: IPAddress? {
        ["", "A", "AAAA"].contains(type) ? IPAddress(value) : nil
    }
}
