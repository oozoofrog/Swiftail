public struct IPEndpoint: Hashable, Sendable, LosslessStringConvertible {
    public var address: IPAddress
    public var port: UInt16

    public init(address: IPAddress, port: UInt16) {
        self.address = address
        self.port = port
    }

    public init?(_ description: String) {
        guard let colon = description.lastIndex(of: ":"),
              let port = Self.parsePort(description[description.index(after: colon)...])
        else { return nil }
        let host = description[..<colon]
        let address: IPAddress?
        if host.hasPrefix("["), host.hasSuffix("]"), host.count >= 2 {
            address = IPAddress(String(host.dropFirst().dropLast())).flatMap { $0.isIPv4 ? nil : $0 }
        } else {
            address = IPAddress(String(host)).flatMap { $0.isIPv4 ? $0 : nil }
        }
        guard let address else { return nil }
        self.init(address: address, port: port)
    }

    public var description: String {
        address.isIPv4 ? "\(address):\(port)" : "[\(address)]:\(port)"
    }

    private static func parsePort(_ text: Substring) -> UInt16? {
        guard (1...5).contains(text.count), text.allSatisfy({ ("0"..."9").contains($0) }) else { return nil }
        return UInt16(text)
    }
}
