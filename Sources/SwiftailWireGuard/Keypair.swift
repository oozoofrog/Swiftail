import CryptoKit
import SwiftailCrypto

struct ReplayFilter {
    private static let blockBitLog: UInt64 = 6
    private static let blockBits: UInt64 = 1 << blockBitLog
    private static let ringBlocks: UInt64 = 1 << 7
    static let windowSize: UInt64 = (ringBlocks - 1) * blockBits

    private var last: UInt64 = 0
    private var ring = [UInt64](repeating: 0, count: Int(ringBlocks))

    mutating func accept(_ counter: UInt64, limit: UInt64 = Constants.rejectAfterMessages) -> Bool {
        guard counter < limit else { return false }
        let block = counter >> Self.blockBitLog
        if counter > last {
            let current = last >> Self.blockBitLog
            let advance = min(block - current, Self.ringBlocks)
            for offset in stride(from: 1, through: advance, by: 1) {
                ring[Self.ringIndex(current &+ offset)] = 0
            }
            last = counter
        } else if last - counter > Self.windowSize {
            return false
        }
        let index = Self.ringIndex(block)
        let bit: UInt64 = 1 << (counter & (Self.blockBits - 1))
        guard ring[index] & bit == 0 else { return false }
        ring[index] |= bit
        return true
    }

    private static func ringIndex(_ block: UInt64) -> Int {
        Int(block & (ringBlocks - 1))
    }
}

struct Keypair {
    let sendKey: SymmetricKey
    let receiveKey: SymmetricKey
    let localIndex: UInt32
    let remoteIndex: UInt32
    let isInitiator: Bool
    let created: ContinuousClock.Instant
    var sendNonce: UInt64 = 0
    var replayFilter = ReplayFilter()

    init(keys: SessionKeys, localIndex: UInt32, remoteIndex: UInt32, isInitiator: Bool, created: ContinuousClock.Instant) {
        sendKey = keys.send
        receiveKey = keys.receive
        self.localIndex = localIndex
        self.remoteIndex = remoteIndex
        self.isInitiator = isInitiator
        self.created = created
    }

    func canSend(at now: ContinuousClock.Instant) -> Bool {
        sendNonce < Constants.rejectAfterMessages && now - created < Constants.rejectAfterTime
    }

    func canReceive(at now: ContinuousClock.Instant) -> Bool {
        now - created <= Constants.rejectAfterTime
    }

    mutating func seal(_ packet: [UInt8]) -> [UInt8] {
        let counter = sendNonce
        sendNonce += 1
        let padding = Self.paddingSize(for: packet.count, mtu: Constants.defaultMTU)
        let plaintext = padding == 0 ? packet : packet + [UInt8](repeating: 0, count: padding)
        var datagram = TransportData.header(
            receiver: remoteIndex,
            counter: counter,
            capacity: TransportData.headerSize + plaintext.count + CounterAEAD.tagSize
        )
        CounterAEAD.seal(plaintext, key: sendKey, counter: counter, littleEndian: true, appendingTo: &datagram)
        return datagram
    }

    func open(_ message: TransportData) -> [UInt8]? {
        CounterAEAD.open(message.encryptedPacket, key: receiveKey, counter: message.counter, littleEndian: true)
    }

    static func paddingSize(for packetSize: Int, mtu: Int) -> Int {
        let multiple = Constants.paddingMultiple
        let lastUnit = packetSize > mtu ? packetSize % mtu : packetSize
        let padded = min((lastUnit + multiple - 1) / multiple * multiple, mtu)
        return padded - lastUnit
    }
}

struct Keypairs {
    enum Slot {
        case previous, current, next
    }

    private(set) var previous: Keypair?
    var current: Keypair?
    private(set) var next: Keypair?

    mutating func install(_ keypair: Keypair) {
        if keypair.isInitiator {
            previous = next ?? current
            next = nil
            current = keypair
        } else {
            next = keypair
            previous = nil
        }
    }

    mutating func confirm(_ slot: Slot) -> Bool {
        guard slot == .next, let next else { return false }
        previous = current
        current = next
        self.next = nil
        return true
    }

    mutating func open(_ message: TransportData, in slot: Slot, at now: ContinuousClock.Instant) throws(WireGuardError) -> [UInt8] {
        switch slot {
        case .previous: try Self.open(message, in: &previous, at: now)
        case .current: try Self.open(message, in: &current, at: now)
        case .next: try Self.open(message, in: &next, at: now)
        }
    }

    private static func open(_ message: TransportData, in keypair: inout Keypair?, at now: ContinuousClock.Instant) throws(WireGuardError) -> [UInt8] {
        guard let canReceive = keypair?.canReceive(at: now) else { throw .unknownPeer }
        guard canReceive else { throw .noSession }
        guard let plaintext = keypair?.open(message) else { throw .authenticationFailed }
        guard keypair?.replayFilter.accept(message.counter) == true else { throw .replayed }
        return plaintext
    }

    func slot(forLocalIndex index: UInt32) -> Slot? {
        if previous?.localIndex == index { return .previous }
        if current?.localIndex == index { return .current }
        if next?.localIndex == index { return .next }
        return nil
    }

    var localIndices: [UInt32] { [previous, current, next].compactMap { $0?.localIndex } }
}
