import Foundation
import Testing

import SwiftailBase
@testable import SwiftailEngine

@Suite("Service IP replies compared with Go reference values")
struct ServiceIPReplyGoVectorTests {
    static let echo4Request = "450000211234000040013b9b64400005646464640800f8240007000370696e6721"
    static let echo4Reply = "45000021edcb0000400160036464646464400005000000250007000370696e6721"
    static let echo6Request = "60012345000c3a40fd7a115ca1e000000000000000000005fd7a115ca1e00000000000000000005380003f170007000370696e67"
    static let echo6Reply = "600edcba000c3a40fd7a115ca1e000000000000000000053fd7a115ca1e00000000000000000000581003e170007000370696e67"
    static let udp4Request = "45000031beef000040118ebf6440000564646464cfdb0035001dee02abcd01000001000000000000036162630000010001"
    static let udp4Answer = "abcd858000010001000000000361626300000100010378"
    static let udp4Reply = "450000334110000040110c9d64646464644000050035cfdb001ff179abcd858000010001000000000361626300000100010378"
    static let udp6Request = "60054321001d1140fd7a115ca1e000000000000000000005fd7a115ca1e000000000000000000053cfdb0035001d9e49abcd010000010000000000000361626300001c0001"
    static let udp6Answer = "abcd858000010001000000000361626300001c000103"
    static let udp6Reply = "600abcde001e1140fd7a115ca1e000000000000000000053fd7a115ca1e0000000000000000000050035cfdb001e19c3abcd858000010001000000000361626300001c000103"
    static let rst4Syn = "00509c40000000000000abce501400003a640000"
    static let rst6Syn = "00509c40000000000000abce5014000005ab0000"
    static let rst4Ack = "00509c40112233440000000050040000a1dc0000"
    static let rst6Ack = "00509c401122334400000000500400006d230000"

    @Test("The ICMPv4 echo reply matches Go byte for byte")
    func echo4() throws {
        let reply = try #require(ServiceIPReply.icmpEchoReply(inReplyTo: ReplyFixture.parse(ReplyFixture.bytes(hex: Self.echo4Request))))
        #expect(reply == ReplyFixture.bytes(hex: Self.echo4Reply))
    }

    @Test("The ICMPv6 echo reply matches Go byte for byte")
    func echo6() throws {
        let reply = try #require(ServiceIPReply.icmpEchoReply(inReplyTo: ReplyFixture.parse(ReplyFixture.bytes(hex: Self.echo6Request))))
        #expect(reply == ReplyFixture.bytes(hex: Self.echo6Reply))
    }

    @Test("The IPv4 UDP reply matches Go byte for byte")
    func udp4() throws {
        let request = try ReplyFixture.parse(ReplyFixture.bytes(hex: Self.udp4Request))
        let reply = try #require(ServiceIPReply.udp(payload: ReplyFixture.bytes(hex: Self.udp4Answer), inReplyTo: request))
        #expect(reply == ReplyFixture.bytes(hex: Self.udp4Reply))
    }

    @Test("The IPv6 UDP reply matches Go byte for byte")
    func udp6() throws {
        let request = try ReplyFixture.parse(ReplyFixture.bytes(hex: Self.udp6Request))
        let reply = try #require(ServiceIPReply.udp(payload: ReplyFixture.bytes(hex: Self.udp6Answer), inReplyTo: request))
        #expect(reply == ReplyFixture.bytes(hex: Self.udp6Reply))
    }

    @Test("The TCP RST segment matches gVisor (RST+ACK for SYN and RST for ACK)")
    func tcpResetSegments() throws {
        let cases: [(client: String, service: String, name: String, request: [UInt8], expected: String)] = [
            ("100.64.0.5", "100.100.100.100", "IPv4 SYN",
             ReplyFixture.tcpRequest(from: "100.64.0.5", 40000, to: "100.100.100.100", 80, sequence: 0xABCD, flags: 0x02), Self.rst4Syn),
            ("fd7a:115c:a1e0::5", "fd7a:115c:a1e0::53", "IPv6 SYN",
             ReplyFixture.tcpRequest(from: "fd7a:115c:a1e0::5", 40000, to: "fd7a:115c:a1e0::53", 80, sequence: 0xABCD, flags: 0x02), Self.rst6Syn),
            ("100.64.0.5", "100.100.100.100", "IPv4 ACK",
             ReplyFixture.tcpRequest(from: "100.64.0.5", 40000, to: "100.100.100.100", 80, sequence: 7, acknowledgement: 0x1122_3344, flags: 0x10), Self.rst4Ack),
            ("fd7a:115c:a1e0::5", "fd7a:115c:a1e0::53", "IPv6 ACK",
             ReplyFixture.tcpRequest(from: "fd7a:115c:a1e0::5", 40000, to: "fd7a:115c:a1e0::53", 80, sequence: 7, acknowledgement: 0x1122_3344, flags: 0x10), Self.rst6Ack),
        ]
        for (client, service, name, request, expected) in cases {
            let reply = try #require(ServiceIPReply.tcpReset(inReplyTo: ReplyFixture.parse(request)), "\(name)")
            let decoded = try ReplyFixture.Decoded(reply)
            #expect(decoded.transport == ReplyFixture.bytes(hex: expected), "\(name)")
            let serviceAddress = try ReplyFixture.ip(service).bytes
            let clientAddress = try ReplyFixture.ip(client).bytes
            #expect(decoded.source == serviceAddress && decoded.destination == clientAddress, "\(name)")
        }
    }
}

private let families: [(name: String, client: String, service: String)] = [
    ("IPv4", "100.64.0.5", "100.100.100.100"),
    ("IPv6", "fd7a:115c:a1e0::5", "fd7a:115c:a1e0::53"),
]

@Suite("Service IP UDP replies")
struct ServiceIPReplyUDPTests {
    @Test("Swap addresses and ports and produce a valid length field and checksum")
    func swapsEndpoints() throws {
        for (name, client, service) in families {
            let payload: [UInt8] = Array(0..<37)
            let request = try ReplyFixture.parse(TestPacket.udp(from: client, 53211, to: service, 53, payload: [1, 2, 3]))
            let reply = try ReplyFixture.Decoded(#require(ServiceIPReply.udp(payload: payload, inReplyTo: request)))
            #expect(reply.protocolNumber == 17, "\(name)")
            let serviceBytes = try ReplyFixture.ip(service).bytes
            let clientBytes = try ReplyFixture.ip(client).bytes
            #expect(reply.source == serviceBytes && reply.destination == clientBytes, "\(name)")
            #expect(reply.hopLimit == 64, "\(name)")
            #expect(reply.word(0) == 53 && reply.word(2) == 53211, "\(name) ports")
            #expect(Int(reply.word(4)) == reply.transport.count && reply.transport.count == 8 + payload.count, "\(name) length field")
            #expect(Array(reply.transport[8...]) == payload, "\(name)")
            #expect(reply.word(6) != 0 && reply.transportChecksumIsValid, "\(name) checksum")
        }
    }

    @Test("The reply parses as IPPacket with the ports swapped")
    func replyParses() throws {
        for (name, client, service) in families {
            let request = try ReplyFixture.parse(TestPacket.udp(from: client, 40001, to: service, 53))
            let reply = try ReplyFixture.parse(#require(ServiceIPReply.udp(payload: [9], inReplyTo: request)))
            #expect(reply.transportProtocol == .udp && reply.sourcePort == 53 && reply.destinationPort == 40001, "\(name)")
            #expect(reply.source == request.destination && reply.destination == request.source, "\(name)")
        }
    }

    @Test("Invert the request bits for IP identification and flow label. Omit request IPv4 options and IPv6 traffic class")
    func identificationAndHeaderOptions() throws {
        let plain = try ReplyFixture.parse(TestPacket.udp(from: "100.64.0.5", 1, to: "100.100.100.100", 53))
        let v4 = try ReplyFixture.Decoded(#require(ServiceIPReply.udp(payload: [], inReplyTo: plain)))
        #expect(v4.identification == 0xFFFF)
        let withOptions = try ReplyFixture.parse(TestPacket.ipv4(
            from: "100.64.0.5", to: "100.100.100.100", protocolNumber: 17,
            transport: [0, 1, 0, 53, 0, 8, 0, 0], options: [1, 1, 1, 1]))
        let optionReply = try ReplyFixture.Decoded(#require(ServiceIPReply.udp(payload: [7], inReplyTo: withOptions)))
        #expect(optionReply.transport.count == 9 && optionReply.transportChecksumIsValid)

        let flowZero = try ReplyFixture.parse(TestPacket.udp(from: "fd7a:115c:a1e0::5", 1, to: "fd7a:115c:a1e0::53", 53))
        #expect(try ReplyFixture.Decoded(#require(ServiceIPReply.udp(payload: [], inReplyTo: flowZero))).identification == 0xFFFFF)
        var classed = TestPacket.udp(from: "fd7a:115c:a1e0::5", 1, to: "fd7a:115c:a1e0::53", 53)
        classed.replaceSubrange(0..<4, with: [0x6A, 0xB1, 0x23, 0x45])
        let classedReply = try ReplyFixture.Decoded(#require(ServiceIPReply.udp(payload: [], inReplyTo: ReplyFixture.parse(classed))))
        #expect(classedReply.identification == 0xEDCBA)
    }

    @Test("Checksums for empty, odd-length, and large payloads")
    func payloadShapes() throws {
        for (name, client, service) in families {
            let request = try ReplyFixture.parse(TestPacket.udp(from: client, 1, to: service, 53))
            for count in [0, 1, 2, 511, 512, 1001, 1200] {
                let payload = (0..<count).map { UInt8(truncatingIfNeeded: $0 &* 7 &+ 3) }
                let reply = try ReplyFixture.Decoded(#require(ServiceIPReply.udp(payload: payload, inReplyTo: request)))
                #expect(reply.transport.count == 8 + count && reply.transportChecksumIsValid, "\(name) \(count)")
            }
        }
    }

    @Test("Write 0xFFFF when the computed checksum is 0")
    func zeroChecksumBecomesAllOnes() throws {
        for (name, client, service) in families {
            let request = try ReplyFixture.parse(TestPacket.udp(from: client, 1000, to: service, 53))
            var payload: [UInt8] = [0x12, 0x34, 0x56, 0x78, 0, 0]
            let udp = TestPacket.bigEndian(53) + TestPacket.bigEndian(1000) + TestPacket.bigEndian(UInt16(8 + payload.count)) + [0, 0] + payload
            let pseudo = try ReplyFixture.pseudoHeader(
                source: ReplyFixture.ip(service).bytes, destination: ReplyFixture.ip(client).bytes, protocolNumber: 17, length: udp.count)
            let rest = ReplyFixture.onesComplementSum(pseudo + udp)
            payload.replaceSubrange(4..<6, with: TestPacket.bigEndian(~rest))

            let reply = try ReplyFixture.Decoded(#require(ServiceIPReply.udp(payload: payload, inReplyTo: request)))
            #expect(reply.word(6) == 0xFFFF, "\(name)")
            #expect(reply.transportChecksumIsValid, "\(name)")
        }
    }

    @Test("Return nil if the payload does not fit in one packet. IPv4 allows up to 65,507 bytes and IPv6 up to 65,527 bytes")
    func sizeLimits() throws {
        let v4 = try ReplyFixture.parse(TestPacket.udp(from: "100.64.0.5", 1, to: "100.100.100.100", 53))
        let fits4 = try #require(ServiceIPReply.udp(payload: [UInt8](repeating: 0xA5, count: 65_507), inReplyTo: v4))
        #expect(fits4.count == 65_535)
        #expect(try ReplyFixture.Decoded(fits4).transportChecksumIsValid)
        #expect(ServiceIPReply.udp(payload: [UInt8](repeating: 0, count: 65_508), inReplyTo: v4) == nil)

        let v6 = try ReplyFixture.parse(TestPacket.udp(from: "fd7a:115c:a1e0::5", 1, to: "fd7a:115c:a1e0::53", 53))
        let fits6 = try #require(ServiceIPReply.udp(payload: [UInt8](repeating: 0xA5, count: 65_527), inReplyTo: v6))
        #expect(fits6.count == 40 + 65_535)
        #expect(try ReplyFixture.Decoded(fits6).transportChecksumIsValid)
        #expect(ServiceIPReply.udp(payload: [UInt8](repeating: 0, count: 65_528), inReplyTo: v6) == nil)
    }

    @Test("Generate replies only for UDP requests")
    func rejectsNonUDP() throws {
        for (name, client, service) in families {
            let tcp = try ReplyFixture.parse(ReplyFixture.tcpRequest(from: client, 1, to: service, 53, sequence: 1, flags: 0x02))
            let echo = try ReplyFixture.parse(ReplyFixture.echoRequest(from: client, to: service, body: [0, 1, 0, 1]))
            #expect(ServiceIPReply.udp(payload: [1], inReplyTo: tcp) == nil, "\(name)")
            #expect(ServiceIPReply.udp(payload: [1], inReplyTo: echo) == nil, "\(name)")
        }
    }
}

@Suite("Service IP ICMP echo replies")
struct ServiceIPReplyEchoTests {
    @Test("Echo replies preserve identifier, sequence, and payload and swap addresses")
    func echoesPayload() throws {
        for (name, client, service) in families {
            let isIPv4 = client == "100.64.0.5"
            let body: [UInt8] = [0xBE, 0xEF, 0x01, 0x02] + (0..<31).map { UInt8($0) }
            let request = try ReplyFixture.parse(ReplyFixture.echoRequest(from: client, to: service, body: body))
            let reply = try ReplyFixture.Decoded(#require(ServiceIPReply.icmpEchoReply(inReplyTo: request)))
            #expect(reply.protocolNumber == (isIPv4 ? 1 : 58), "\(name)")
            let serviceBytes = try ReplyFixture.ip(service).bytes
            let clientBytes = try ReplyFixture.ip(client).bytes
            #expect(reply.source == serviceBytes && reply.destination == clientBytes, "\(name)")
            #expect(reply.hopLimit == 64, "\(name)")
            #expect(reply.transport[0] == (isIPv4 ? 0 : 129) && reply.transport[1] == 0, "\(name) type·code")
            #expect(Array(reply.transport[4...]) == body, "\(name) identifier·sequence·payload")
            #expect(reply.transportChecksumIsValid, "\(name)")
            #expect(reply.identification == (isIPv4 ? 0xFFFF : 0xFFFFF), "\(name)")
        }
    }

    @Test("Echo with no payload (8-byte header) and with odd-length or large payloads")
    func shapes() throws {
        for (name, client, service) in families {
            for dataCount in [0, 1, 2, 56, 1001, 1400] {
                let body: [UInt8] = [0, 9, 0, 3] + (0..<dataCount).map { UInt8(truncatingIfNeeded: $0 &* 13) }
                let request = try ReplyFixture.parse(ReplyFixture.echoRequest(from: client, to: service, body: body))
                let reply = try ReplyFixture.Decoded(#require(ServiceIPReply.icmpEchoReply(inReplyTo: request)))
                #expect(Array(reply.transport[4...]) == body && reply.transportChecksumIsValid, "\(name) \(dataCount)")
            }
        }
    }

    @Test("Reply without overflow even at the packet length limit")
    func maximumSize() throws {
        let body4 = [UInt8](repeating: 0xFF, count: 65_535 - 20 - 4)
        let reply4 = try #require(ServiceIPReply.icmpEchoReply(inReplyTo: ReplyFixture.parse(ReplyFixture.echoRequest(from: "100.64.0.5", to: "100.100.100.100", body: body4))))
        #expect(reply4.count == 65_535)
        #expect(try ReplyFixture.Decoded(reply4).transportChecksumIsValid)

        let body6 = [UInt8](repeating: 0xFF, count: 65_535 - 4)
        let reply6 = try #require(ServiceIPReply.icmpEchoReply(inReplyTo: ReplyFixture.parse(ReplyFixture.echoRequest(from: "fd7a:115c:a1e0::5", to: "fd7a:115c:a1e0::53", body: body6))))
        #expect(reply6.count == 40 + 65_535)
        #expect(try ReplyFixture.Decoded(reply6).transportChecksumIsValid)
    }

    @Test("Only ICMP echo requests receive replies")
    func ignoresOtherICMP() throws {
        let body: [UInt8] = [0, 1, 0, 1]
        for (type, code) in [(8, 1), (0, 0), (3, 1), (13, 0), (255, 0)] as [(UInt8, UInt8)] {
            let request = try ReplyFixture.parse(ReplyFixture.echoRequest(from: "100.64.0.5", to: "100.100.100.100", body: body, type: type, code: code))
            #expect(ServiceIPReply.icmpEchoReply(inReplyTo: request) == nil, "v4 type \(type) code \(code)")
        }
        for (type, code) in [(128, 1), (129, 0), (135, 0), (133, 0), (1, 0)] as [(UInt8, UInt8)] {
            let request = try ReplyFixture.parse(ReplyFixture.echoRequest(from: "fd7a:115c:a1e0::5", to: "fd7a:115c:a1e0::53", body: body, type: type, code: code))
            #expect(ServiceIPReply.icmpEchoReply(inReplyTo: request) == nil, "v6 type \(type) code \(code)")
        }
        let crossed4 = try ReplyFixture.parse(TestPacket.ip(from: "100.64.0.5", to: "100.100.100.100", protocolNumber: 58, transport: [128, 0, 0, 0, 0, 1, 0, 1]))
        #expect(ServiceIPReply.icmpEchoReply(inReplyTo: crossed4) == nil)
        let crossed6 = try ReplyFixture.parse(TestPacket.ip(from: "fd7a:115c:a1e0::5", to: "fd7a:115c:a1e0::53", protocolNumber: 1, transport: [8, 0, 0, 0, 0, 1, 0, 1]))
        #expect(ServiceIPReply.icmpEchoReply(inReplyTo: crossed6) == nil)
    }

    @Test("Generate replies only for ICMP requests")
    func rejectsNonICMP() throws {
        for (name, client, service) in families {
            let udp = try ReplyFixture.parse(TestPacket.udp(from: client, 1, to: service, 53))
            let tcp = try ReplyFixture.parse(ReplyFixture.tcpRequest(from: client, 1, to: service, 53, sequence: 1, flags: 0x02))
            #expect(ServiceIPReply.icmpEchoReply(inReplyTo: udp) == nil, "\(name)")
            #expect(ServiceIPReply.icmpEchoReply(inReplyTo: tcp) == nil, "\(name)")
        }
    }
}

@Suite("Service IP TCP RST replies")
struct ServiceIPReplyResetTests {
    private static let syn: UInt8 = 0x02, fin: UInt8 = 0x01, rst: UInt8 = 0x04, ack: UInt8 = 0x10

    private func reset(
        _ family: (name: String, client: String, service: String), sequence: UInt32, acknowledgement: UInt32 = 0, flags: UInt8,
        options: [UInt8] = [], payload: [UInt8] = [], ports: (UInt16, UInt16) = (40000, 80)
    ) throws -> (seq: UInt32, ack: UInt32, flags: UInt8) {
        let request = ReplyFixture.tcpRequest(
            from: family.client, ports.0, to: family.service, ports.1, sequence: sequence, acknowledgement: acknowledgement,
            flags: flags, options: options, payload: payload)
        let reply = try ReplyFixture.Decoded(#require(ServiceIPReply.tcpReset(inReplyTo: ReplyFixture.parse(request)), "\(family.name)"))
        #expect(reply.protocolNumber == 6 && reply.hopLimit == 64, "\(family.name)")
        let serviceBytes = try ReplyFixture.ip(family.service).bytes
        let clientBytes = try ReplyFixture.ip(family.client).bytes
        #expect(reply.source == serviceBytes && reply.destination == clientBytes, "\(family.name) addresses")
        #expect(reply.transport.count == 20, "\(family.name) header without options and no payload")
        #expect(reply.word(0) == ports.1 && reply.word(2) == ports.0, "\(family.name) ports")
        #expect(reply.transport[12] == 0x50, "\(family.name) data offset 5")
        #expect(reply.word(14) == 0 && reply.word(18) == 0, "\(family.name) window 0, urgent 0")
        #expect(reply.transportChecksumIsValid, "\(family.name) checksum")
        return (reply.long(4), reply.long(8), reply.transport[13])
    }

    @Test("Without ACK, seq 0, ack = SEG.SEQ + SEG.LEN (SYN counts as 1), and RST+ACK")
    func withoutACK() throws {
        for family in families {
            let syn = try reset(family, sequence: 0x1000, flags: Self.syn)
            #expect(syn.seq == 0 && syn.ack == 0x1001 && syn.flags == Self.rst | Self.ack, "\(family.name) SYN")
            let data = try reset(family, sequence: 0x1000, flags: 0, payload: [UInt8](repeating: 1, count: 100))
            #expect(data.seq == 0 && data.ack == 0x1000 + 100 && data.flags == 0x14, "\(family.name) payload")
            let fin = try reset(family, sequence: 0x1000, flags: Self.fin)
            #expect(fin.ack == 0x1001, "\(family.name) FIN")
            let both = try reset(family, sequence: 0x1000, flags: Self.syn | Self.fin, payload: [1, 2, 3])
            #expect(both.ack == 0x1000 + 3 + 2, "\(family.name) SYN+FIN+payload")
            let ignoredAck = try reset(family, sequence: 5, acknowledgement: 0xDEAD_BEEF, flags: Self.syn)
            #expect(ignoredAck.seq == 0 && ignoredAck.ack == 6, "\(family.name)")
        }
    }

    @Test("With ACK, seq = SEG.ACK, RST only, and ack 0")
    func withACK() throws {
        for family in families {
            for (label, flags, payload) in [("ACK", Self.ack, []), ("SYN+ACK", Self.syn | Self.ack, []), ("FIN+ACK", Self.fin | Self.ack, []), ("data", Self.ack, [UInt8](repeating: 9, count: 40))] as [(String, UInt8, [UInt8])] {
                let result = try reset(family, sequence: 7, acknowledgement: 0x1122_3344, flags: flags, payload: payload)
                #expect(result.seq == 0x1122_3344 && result.ack == 0 && result.flags == Self.rst, "\(family.name) \(label)")
            }
            let zeroAck = try reset(family, sequence: 7, acknowledgement: 0, flags: Self.ack)
            #expect(zeroAck.seq == 0 && zeroAck.flags == Self.rst, "\(family.name) ACK 0")
            let maxAck = try reset(family, sequence: 7, acknowledgement: .max, flags: Self.ack)
            #expect(maxAck.seq == .max, "\(family.name) maximum ACK")
        }
    }

    @Test("SEG.SEQ + SEG.LEN wraps on UInt32 overflow")
    func wrapsAround() throws {
        for family in families {
            #expect(try reset(family, sequence: 0xFFFF_FFFE, flags: 0, payload: [1, 2, 3]).ack == 1, "\(family.name) payload")
            #expect(try reset(family, sequence: 0xFFFF_FFFF, flags: Self.syn).ack == 0, "\(family.name) SYN")
            #expect(try reset(family, sequence: 0xFFFF_FFFB, flags: Self.syn | Self.fin, payload: [1, 2, 3]).ack == 0, "\(family.name) SYN+FIN+payload")
            #expect(try reset(family, sequence: .max, flags: 0).ack == .max, "\(family.name) length 0")
        }
    }

    @Test("TCP options do not count toward payload length")
    func optionsAreNotPayload() throws {
        for family in families {
            let result = try reset(family, sequence: 100, flags: 0, options: [UInt8](repeating: 1, count: 12), payload: [1, 2, 3, 4, 5])
            #expect(result.ack == 105, "\(family.name)")
            let syn = try reset(family, sequence: 100, flags: Self.syn, options: [2, 4, 5, 0xB4])
            #expect(syn.ack == 101, "\(family.name) SYN with an MSS option")
        }
    }

    @Test("Reply to segments on any port, swapping the ports")
    func anyPort() throws {
        for family in families {
            for ports in [(1, 53), (50000, 53), (443, 8080), (0, 0), (65535, 65535)] as [(UInt16, UInt16)] {
                _ = try reset(family, sequence: 1, flags: Self.syn, ports: ports)
            }
        }
    }

    @Test("RST gets no reply")
    func ignoresReset() throws {
        for (name, client, service) in families {
            for flags in [Self.rst, Self.rst | Self.ack, Self.rst | Self.syn, Self.rst | Self.fin | Self.ack] {
                let request = try ReplyFixture.parse(ReplyFixture.tcpRequest(from: client, 1, to: service, 80, sequence: 1, acknowledgement: 2, flags: flags))
                #expect(ServiceIPReply.tcpReset(inReplyTo: request) == nil, "\(name) flags \(flags)")
            }
        }
    }

    @Test("Generate replies only for TCP requests")
    func rejectsNonTCP() throws {
        for (name, client, service) in families {
            let udp = try ReplyFixture.parse(TestPacket.udp(from: client, 1, to: service, 53))
            let echo = try ReplyFixture.parse(ReplyFixture.echoRequest(from: client, to: service, body: [0, 1, 0, 1]))
            let sctp = try ReplyFixture.parse(TestPacket.sctp(from: client, 1, to: service, 2))
            #expect(ServiceIPReply.tcpReset(inReplyTo: udp) == nil, "\(name)")
            #expect(ServiceIPReply.tcpReset(inReplyTo: echo) == nil, "\(name)")
            #expect(ServiceIPReply.tcpReset(inReplyTo: sctp) == nil, "\(name)")
        }
    }
}

@Suite("Service IP reply checksum computation")
struct TransportChecksumTests {
    @Test("Fixed vectors from RFC 1071 §3 and odd lengths")
    func knownVectors() {
        #expect(InternetChecksum.checksum(of: [0x00, 0x01, 0xF2, 0x03, 0xF4, 0xF5, 0xF6, 0xF7]) == 0x220D)
        #expect(InternetChecksum.checksum(of: [0x12, 0x34, 0x56]) == ~UInt16(0x1234 + 0x5600))
        #expect(InternetChecksum.checksum(of: []) == 0xFFFF)
        #expect(InternetChecksum.checksum(of: [UInt8](repeating: 0xFF, count: 70_000)) == 0)
    }

    @Test("Match the independent implementation on random input")
    func matchesIndependentSum() {
        var random = FuzzRandom(seed: 11)
        for length in [0, 1, 2, 3, 20, 63, 1500, 65_535] {
            let bytes = random.bytes(length)
            #expect(InternetChecksum.checksum(of: bytes) == ~ReplyFixture.onesComplementSum(bytes), "Length\(length)")
        }
    }
}
