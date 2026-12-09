import CryptoKit
import Foundation
import Testing

import SwiftailBase
@testable import SwiftailWireGuard

let t0 = ContinuousClock.now

struct Pair {
    enum Side {
        case alice, bob

        var other: Side { self == .alice ? .bob : .alice }
    }

    static let aliceAddress = "100.64.0.1"
    static let bobAddress = "100.64.0.2"

    var alice: WireGuardDevice
    var bob: WireGuardDevice

    init(at now: ContinuousClock.Instant = t0) {
        alice = WireGuardDevice(privateKey: .init(), now: now, wallClock: Date(timeIntervalSince1970: 1_800_000_000))
        bob = WireGuardDevice(privateKey: .init(), now: now, wallClock: Date(timeIntervalSince1970: 1_700_000_000.5))
        alice.addPeer(bob.publicKey, allowedIPs: [IPPrefix("\(Self.bobAddress)/32")].compactMap { $0 })
        bob.addPeer(alice.publicKey, allowedIPs: [IPPrefix("\(Self.aliceAddress)/32")].compactMap { $0 })
    }

    subscript(side: Side) -> WireGuardDevice {
        get { side == .alice ? alice : bob }
        set {
            if side == .alice { alice = newValue } else { bob = newValue }
        }
    }

    func key(_ side: Side) -> PublicKey { self[side].publicKey }

    func packet(from side: Side, payload: [UInt8] = [0xAB, 0xCD]) -> [UInt8] {
        ipv4Packet(
            source: side == .alice ? Self.aliceAddress : Self.bobAddress,
            destination: side == .alice ? Self.bobAddress : Self.aliceAddress,
            payload: payload
        )
    }

    @discardableResult
    mutating func deliver(_ outputs: [WireGuardDevice.Output], from side: Side, at now: ContinuousClock.Instant) throws -> [Side: [[UInt8]]] {
        var delivered: [Side: [[UInt8]]] = [.alice: [], .bob: []]
        var queue = outputs.map { (from: side, output: $0) }
        while !queue.isEmpty {
            let (sender, output) = queue.removeFirst()
            switch output {
            case let .datagram(bytes, to: destination):
                #expect(destination == key(sender.other))
                let replies = try self[sender.other].receive(bytes, at: now)
                queue += replies.map { (from: sender.other, output: $0) }
            case let .cookieReply(bytes):
                let replies = try self[sender.other].receive(bytes, at: now)
                queue += replies.map { (from: sender.other, output: $0) }
            case let .ipPacket(bytes, from: source):
                #expect(source == key(sender.other))
                delivered[sender, default: []].append(bytes)
            case .rejectedIPPacket:
                break
            }
        }
        return delivered
    }

    mutating func establish(initiator: Side = .alice, at now: ContinuousClock.Instant = t0) throws {
        let packet = packet(from: initiator)
        let outputs = try self[initiator].send(packet, to: key(initiator.other), at: now)
        let delivered = try deliver(outputs, from: initiator, at: now)
        #expect(delivered[initiator.other] == [packet])
    }

    func keypairs(of side: Side) -> Keypairs? {
        self[side].peers[key(side.other)]?.keypairs
    }
}

extension WireGuardDevice.Source {
    static let test = Self(address: [192, 0, 2, 1, 0x51, 0xA2], host: [192, 0, 2, 1])
}

extension WireGuardDevice {
    mutating func receive(_ datagram: [UInt8], at now: ContinuousClock.Instant) throws(WireGuardError) -> [Output] {
        try receive(datagram, from: .test, at: now)
    }
}

func ipv4Packet(source: String, destination: String, payload: [UInt8]) -> [UInt8] {
    let total = 20 + payload.count
    let src = IPAddress(source)?.bytes ?? []
    let dst = IPAddress(destination)?.bytes ?? []
    return [0x45, 0, UInt8(total >> 8), UInt8(total & 0xFF), 0, 0, 0, 0, 64, 17, 0, 0] + src + dst + payload
}

func ipv6Packet(source: String, destination: String, payload: [UInt8]) -> [UInt8] {
    let src = IPAddress(source)?.bytes ?? []
    let dst = IPAddress(destination)?.bytes ?? []
    return [0x60, 0, 0, 0, UInt8(payload.count >> 8), UInt8(payload.count & 0xFF), 17, 64] + src + dst + payload
}

extension [WireGuardDevice.Output] {
    var datagrams: [[UInt8]] {
        compactMap {
            if case let .datagram(bytes, to: _) = $0 { bytes } else { nil }
        }
    }

    var ipPackets: [[UInt8]] {
        compactMap {
            if case let .ipPacket(bytes, from: _) = $0 { bytes } else { nil }
        }
    }

    var messageTypes: [UInt8] {
        datagrams.map { $0.first ?? 0 }
    }
}

extension Array where Element == UInt8 {
    func uint32(at offset: Int) -> UInt32 {
        self[offset..<offset + 4].reversed().reduce(0) { $0 << 8 | UInt32($1) }
    }
}

struct SplitMix64: RandomNumberGenerator {
    private var state: UInt64

    init(seed: UInt64) { state = seed }

    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }

    mutating func bytes(_ count: Int) -> [UInt8] {
        (0..<count).map { _ in UInt8.random(in: .min ... .max, using: &self) }
    }
}
