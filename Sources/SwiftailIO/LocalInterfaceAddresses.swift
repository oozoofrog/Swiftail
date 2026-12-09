import Darwin
import SwiftailBase

package enum LocalInterfaceAddresses {
    struct Interface: Sendable, Equatable {
        var name: String
        var isUp: Bool
        var isLoopback: Bool
        var addresses: [IPAddress]
    }

    package static func current() throws(SocketError) -> (regular: [IPAddress], loopback: [IPAddress]) {
        select(from: try interfaces())
    }

    static func select(from interfaces: [Interface]) -> (regular: [IPAddress], loopback: [IPAddress]) {
        var regular: [IPAddress] = []
        var linkLocal: [IPAddress] = []
        var loopback: [IPAddress] = []
        for interface in interfaces where interface.isUp && !isProblematic(interface.name) {
            for address in interface.addresses where address.isIPv4 && !address.isTailscaleAddress {
                if interface.isLoopback || address.bytes[0] == 127 {
                    loopback.append(address)
                } else if address.bytes[0] == 169 && address.bytes[1] == 254 {
                    linkLocal.append(address)
                } else {
                    regular.append(address)
                }
            }
        }
        if regular.isEmpty { regular = linkLocal }
        return (regular.sorted(by: ascending), loopback.sorted(by: ascending))
    }

    private static func isProblematic(_ name: String) -> Bool {
        name.hasPrefix("zt") || name == "wt0"
    }

    private static func ascending(_ first: IPAddress, _ second: IPAddress) -> Bool {
        first.bytes.lexicographicallyPrecedes(second.bytes)
    }

    private static func interfaces() throws(SocketError) -> [Interface] {
        var first: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&first) == 0 else { throw .readFailed("getifaddrs: \(errnoName(errno))") }
        defer { freeifaddrs(first) }

        var interfaces: [Interface] = []
        var cursor = first
        while let entry = cursor?.pointee {
            cursor = entry.ifa_next
            guard let socketAddress = entry.ifa_addr, socketAddress.pointee.sa_family == sa_family_t(AF_INET) else { continue }
            let host = socketAddress.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { UInt32(bigEndian: $0.pointee.sin_addr.s_addr) }
            guard let address = IPAddress(bytes: host.bigEndianBytes) else { continue }
            let flags = Int32(truncatingIfNeeded: entry.ifa_flags)
            interfaces.append(Interface(
                name: String(cString: entry.ifa_name),
                isUp: flags & IFF_UP != 0,
                isLoopback: flags & IFF_LOOPBACK != 0,
                addresses: [address]
            ))
        }
        return interfaces
    }
}
