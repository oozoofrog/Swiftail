import SwiftailBase

struct TSMPDiscoKeyAdvertisement: Sendable, Equatable {
    static let protocolNumber: UInt8 = 99
    static let type = UInt8(ascii: "a")
    static let payloadLength = 33

    var source: IPAddress
    var destination: IPAddress
    var key: DiscoPublicKey

    init?(selfAddresses: [IPPrefix], destination: IPAddress, key: DiscoPublicKey) {
        guard !key.isZero,
              let source = selfAddresses.first(where: { $0.isSingleAddress && $0.address.isIPv4 == destination.isIPv4 })?.address
        else { return nil }
        self.source = source
        self.destination = destination
        self.key = key
    }

    init?(parsing packet: IPPacket) {
        guard packet.transportProtocol == .tsmp else { return nil }
        let payload = packet.bytes[packet.transportOffset...]
        guard payload.count >= Self.payloadLength, payload.first == Self.type,
              let key = DiscoPublicKey(rawValue: payload.dropFirst().prefix(DiscoPublicKey.byteCount))
        else { return nil }
        source = packet.source
        destination = packet.destination
        self.key = key
    }

    var bytes: [UInt8] {
        let payload = [Self.type] + key.rawValue
        let header = IPHeader.makeHeader(
            source: source, destination: destination, protocolNumber: Self.protocolNumber, payloadLength: payload.count
        ) ?? []
        return header + payload
    }
}
