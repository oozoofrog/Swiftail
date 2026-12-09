import SwiftailBase

struct Peer {
    let publicKey: PublicKey
    var allowedIPs: [IPPrefix]
    let staticStaticSecret: [UInt8]?
    var cookieGenerator: CookieGenerator

    var pendingHandshake: PendingHandshake?
    var keypairs = Keypairs()
    var staged: [[UInt8]] = []
    var priorityMessage: [UInt8]?
    var timers = PeerTimers()

    var lastAcceptedTimestamp: TAI64N?
    var lastInitiationConsumed: ContinuousClock.Instant?
    var lastSentHandshake: ContinuousClock.Instant?

    var localIndices: Set<UInt32> { Set(indexSlots.all) }

    struct IndexSlots: Equatable {
        var previous: UInt32?
        var current: UInt32?
        var next: UInt32?
        var pending: UInt32?

        var all: [UInt32] { [previous, current, next, pending].compactMap { $0 } }
    }

    var tabledIndexSlots = IndexSlots()

    mutating func syncTabledIndexSlots() -> (before: IndexSlots, after: IndexSlots) {
        let before = tabledIndexSlots
        let after = indexSlots
        tabledIndexSlots = after
        return (before, after)
    }

    var indexSlots: IndexSlots {
        IndexSlots(
            previous: keypairs.previous?.localIndex,
            current: keypairs.current?.localIndex,
            next: keypairs.next?.localIndex,
            pending: pendingHandshake?.localIndex
        )
    }

    func allows(source: IPAddress) -> Bool {
        allowedIPs.contains { $0.contains(source) }
    }

    mutating func stage(_ packet: [UInt8]) {
        staged.append(packet)
        if staged.count > Constants.maxStagedPackets {
            staged.removeFirst(staged.count - Constants.maxStagedPackets)
        }
    }

    mutating func zeroKeyMaterial() {
        keypairs = Keypairs()
        pendingHandshake = nil
        staged = []
    }
}

extension Peer: CustomReflectable {
    var customMirror: Mirror {
        Mirror(self, children: ["publicKey": publicKey, "allowedIPs": allowedIPs], displayStyle: .struct)
    }
}
