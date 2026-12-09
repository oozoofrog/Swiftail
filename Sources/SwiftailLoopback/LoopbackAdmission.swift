import Network
import SwiftailBase
import SwiftailCrypto
import Synchronization

final class LoopbackAdmissionTable: Sendable {
    struct Key: Hashable, Sendable {
        var sourcePort: UInt16
        var listenerPort: UInt16
    }

    struct Snapshot: Sendable {
        var expected: Set<Key>
        var admitted: Set<Key>
    }

    static let tokenLength = 32
    static let expectedLimit = 256
    static let admittedLimit = 256

    private struct Expected {
        var token: [UInt8]
        var key: Key
        var origin: LoopbackBridge.Origin
    }

    private struct Admitted {
        var origin: LoopbackBridge.Origin
        var hasBridgeEnded = false
    }

    private struct State {
        var expected: [Expected] = []
        var admitted: [Key: Admitted] = [:]
        var admittedOrder: [Key] = []
    }

    private let state = Mutex(State())

    static func makeToken() -> [UInt8] { [UInt8].random(count: tokenLength) }

    func expect(_ token: [UInt8], for key: Key, origin: LoopbackBridge.Origin) -> Bool {
        state.withLock { state in
            guard state.expected.count < Self.expectedLimit,
                  state.admitted[key] == nil,
                  !state.expected.contains(where: { $0.key == key })
            else { return false }
            state.expected.append(Expected(token: token, key: key, origin: origin))
            return true
        }
    }

    func withdraw(_ key: Key) {
        state.withLock { state in
            state.expected.removeAll { $0.key == key }
            state.admitted[key]?.hasBridgeEnded = true
        }
    }

    func admit(_ token: [UInt8], for key: Key) -> Bool {
        state.withLock { state in
            var match: Int?
            for (index, expected) in state.expected.enumerated() where constantTimeEqual(expected.token, token) {
                match = index
            }
            guard let match else { return false }
            let expected = state.expected.remove(at: match)
            guard expected.key == key, state.admitted[key] == nil else { return false }
            if state.admittedOrder.count >= Self.admittedLimit {
                let ended = state.admittedOrder.firstIndex { state.admitted[$0]?.hasBridgeEnded == true }
                state.admitted[state.admittedOrder.remove(at: ended ?? 0)] = nil
            }
            state.admitted[key] = Admitted(origin: expected.origin)
            state.admittedOrder.append(key)
            return true
        }
    }

    func take(_ key: Key) -> LoopbackBridge.Origin? {
        state.withLock { state in
            guard let admitted = state.admitted.removeValue(forKey: key) else { return nil }
            state.admittedOrder.removeAll { $0 == key }
            return admitted.origin
        }
    }

    var snapshot: Snapshot {
        state.withLock { Snapshot(expected: Set($0.expected.map(\.key)), admitted: Set($0.admitted.keys)) }
    }
}

final class LoopbackAdmissionFramer: NWProtocolFramerImplementation {
    static let label = "SwiftailLoopbackAdmission"
    static let definition = NWProtocolFramer.Definition(implementation: LoopbackAdmissionFramer.self)
    static let tableOption = "table"
    static let tokenTimeout: UInt64 = 5_000

    private let table: LoopbackAdmissionTable?
    private var admitted = false

    init(framer: NWProtocolFramer.Instance) {
        table = framer.options[Self.tableOption] as? LoopbackAdmissionTable
    }

    func start(framer: NWProtocolFramer.Instance) -> NWProtocolFramer.StartResult {
        framer.scheduleWakeup(wakeupTime: .milliseconds(Self.tokenTimeout))
        return .willMarkReady
    }

    func handleInput(framer: NWProtocolFramer.Instance) -> Int {
        guard !admitted else { return 0 }
        let length = LoopbackAdmissionTable.tokenLength
        var token: [UInt8]?
        _ = framer.parseInput(minimumIncompleteLength: length, maximumLength: length) { buffer, _ in
            guard let buffer, buffer.count >= length else { return 0 }
            token = Array(buffer.prefix(length))
            return length
        }
        guard let token else { return length }
        guard let table, let key = Self.key(of: framer), table.admit(token, for: key) else {
            framer.markFailed(error: .posix(.EACCES))
            return 0
        }
        admitted = true
        Self.deliverBuffered(framer)
        framer.passThroughOutput()
        framer.passThroughInput()
        framer.markReady()
        return 0
    }

    func handleOutput(framer: NWProtocolFramer.Instance, message: NWProtocolFramer.Message, messageLength: Int, isComplete: Bool) {
        framer.markFailed(error: .posix(.EACCES))
    }

    func wakeup(framer: NWProtocolFramer.Instance) {
        if !admitted { framer.markFailed(error: .posix(.ETIMEDOUT)) }
    }

    func stop(framer: NWProtocolFramer.Instance) -> Bool { true }

    func cleanup(framer: NWProtocolFramer.Instance) {}

    private static func key(of framer: NWProtocolFramer.Instance) -> LoopbackAdmissionTable.Key? {
        guard case .hostPort(.ipv4(let remoteHost), let remotePort)? = framer.remote, remoteHost == .loopback,
              case .hostPort(.ipv4(let localHost), let localPort)? = framer.local, localHost == .loopback
        else { return nil }
        return LoopbackAdmissionTable.Key(sourcePort: remotePort.rawValue, listenerPort: localPort.rawValue)
    }

    private static func deliverBuffered(_ framer: NWProtocolFramer.Instance) {
        while true {
            var available = 0
            _ = framer.parseInput(minimumIncompleteLength: 0, maximumLength: 65_536) { buffer, _ in
                available = buffer?.count ?? 0
                return 0
            }
            guard available > 0,
                  framer.deliverInputNoCopy(length: available, message: NWProtocolFramer.Message(instance: framer), isComplete: false)
            else { return }
        }
    }
}
