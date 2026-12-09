import SwiftailCrypto

package struct Authority: Sendable {
    package private(set) var head: AUMHash
    package private(set) var state: AuthorityState
    package let bootstrap: AUMHash
    package private(set) var aums: [AUM]

    private(set) var hashes: [AUMHash]
    private(set) var positions: [AUMHash: Int]
    private var children: [AUMHash: [Int]] = [:]
    private var byteCounts: [Int]
    private let rootState: AuthorityState

    static let maximumAUMCount = 4_096
    static let maximumByteCount = 16 * 1_024 * 1_024
    static let maximumBatchCount = 4_096
    static let maximumScanIterations = 2_000

    package init(bootstrappingWith checkpoint: AUM) throws(TKAError) {
        guard checkpoint.messageKind == AUM.Kind.checkpoint, let checkpointState = checkpoint.state else {
            throw .notACheckpoint
        }
        try checkpointState.verify(checkpoint, isBootstrap: true)
        let bytes = checkpoint.serialized()
        guard bytes.count <= Self.maximumByteCount else { throw .limitExceeded }
        let hash = AUMHash(hashing: bytes)
        var rootState = checkpointState
        rootState.lastAUMHash = hash

        self.rootState = rootState
        head = hash
        state = rootState
        bootstrap = hash
        aums = [checkpoint]
        hashes = [hash]
        positions = [hash: 0]
        byteCounts = [bytes.count]
    }

    package init(opening stored: [AUM], bootstrap: AUMHash) throws(TKAError) {
        guard stored.count <= Self.maximumAUMCount else { throw .limitExceeded }
        var hashes: [AUMHash] = []
        var byteCounts: [Int] = []
        var positions: [AUMHash: Int] = [:]
        var storedChildren: [AUMHash: [Int]] = [:]
        for (position, aum) in stored.enumerated() {
            let bytes = aum.serialized()
            let hash = AUMHash(hashing: bytes)
            guard positions.updateValue(position, forKey: hash) == nil else { throw .corruptStore }
            hashes.append(hash)
            byteCounts.append(bytes.count)
            if hash != bootstrap, let parent = aum.parentHash {
                storedChildren[parent, default: []].append(position)
            }
        }
        guard byteCounts.reduce(0, +) <= Self.maximumByteCount else { throw .limitExceeded }
        guard let rootPosition = positions[bootstrap] else { throw .corruptStore }

        var authority = try Authority(bootstrappingWith: stored[rootPosition])
        var pending = (storedChildren[bootstrap] ?? []).map { (position: $0, parentState: authority.rootState) }
        while let child = pending.popLast() {
            let aum = stored[child.position]
            let hash = hashes[child.position]
            try child.parentState.verifyParentAndSignatures(of: aum, isBootstrap: false)
            let state = try child.parentState.applying(aum, hash: hash)
            authority.append(aum, hash: hash, byteCount: byteCounts[child.position])
            pending += (storedChildren[hash] ?? []).map { (position: $0, parentState: state) }
        }
        guard authority.aums.count == stored.count else { throw .corruptStore }
        try authority.recomputeHead()
        self = authority
    }

    package mutating func inform(_ updates: [AUM]) throws(TKAError) {
        guard !updates.isEmpty else { throw .emptyUpdate }
        guard updates.count <= Self.maximumBatchCount else { throw .limitExceeded }
        var pendingChildren: [AUMHash: Int] = [:]
        for update in updates {
            if let parent = update.parentHash { pendingChildren[parent, default: 0] += 1 }
        }

        var next = self
        var stateAt: [AUMHash: AuthorityState] = [head: state]
        for update in updates {
            let bytes = update.serialized()
            let hash = AUMHash(hashing: bytes)
            let parent = update.parentHash
            defer {
                if let parent, let remaining = pendingChildren[parent] {
                    pendingChildren[parent] = remaining > 1 ? remaining - 1 : nil
                    if remaining == 1 { stateAt[parent] = nil }
                }
            }
            if next.positions[hash] != nil { continue }

            guard let parentBytes = update.prevAUMHash, !parentBytes.isEmpty else { throw .missingParent }
            guard let parent else { throw .rejectedUpdate }
            let parentState: AuthorityState
            if let known = stateAt[parent] {
                parentState = known
            } else {
                guard next.positions[parent] != nil else { throw .missingParent }
                parentState = try next.state(at: parent, iterationLimit: Self.maximumScanIterations)
                stateAt[parent] = parentState
            }

            try parentState.verify(update, isBootstrap: false)
            let updatedState = try parentState.applying(update, hash: hash)
            if pendingChildren[hash] != nil { stateAt[hash] = updatedState }
            next.append(update, hash: hash, byteCount: bytes.count)
        }
        guard next.aums.count > aums.count else { return }
        try next.recomputeHead()
        try next.discardInactiveAUMs()
        self = next
    }

    private mutating func append(_ aum: AUM, hash: AUMHash, byteCount count: Int) {
        let position = aums.count
        aums.append(aum)
        hashes.append(hash)
        positions[hash] = position
        byteCounts.append(count)
        if let parent = aum.parentHash {
            children[parent, default: []].append(position)
        }
    }

    private mutating func discardInactiveAUMs() throws(TKAError) {
        var active: Set<Int> = []
        var activeByteCount = 0
        var cursor = positions[head]
        while let position = cursor {
            active.insert(position)
            activeByteCount += byteCounts[position]
            cursor = hashes[position] == bootstrap ? nil : aums[position].parentHash.flatMap { positions[$0] }
        }
        guard active.count <= Self.maximumAUMCount, activeByteCount <= Self.maximumByteCount else { throw .limitExceeded }

        var count = aums.count
        var byteCount = byteCounts.reduce(0, +)
        var discarded: Set<Int> = []
        for position in aums.indices.reversed() {
            guard count > Self.maximumAUMCount || byteCount > Self.maximumByteCount else { break }
            guard !active.contains(position) else { continue }
            discarded.insert(position)
            count -= 1
            byteCount -= byteCounts[position]
        }
        guard !discarded.isEmpty else { return }

        var kept = self
        kept.aums = [aums[0]]
        kept.hashes = [hashes[0]]
        kept.byteCounts = [byteCounts[0]]
        kept.positions = [hashes[0]: 0]
        kept.children = [:]
        for position in aums.indices.dropFirst() where !discarded.contains(position) {
            kept.append(aums[position], hash: hashes[position], byteCount: byteCounts[position])
        }
        self = kept
    }

    private mutating func recomputeHead() throws(TKAError) {
        (head, state) = try fastForward(from: bootstrap, state: rootState, iterationLimit: nil) { _ in false }
    }

    func fastForward(
        from start: AUMHash,
        state startState: AuthorityState,
        iterationLimit: Int?,
        until done: (AUMHash) -> Bool
    ) throws(TKAError) -> (head: AUMHash, state: AuthorityState) {
        var cursor = start
        var state = startState
        var iterations = 0
        while true {
            if let iterationLimit, iterations == iterationLimit { throw .iterationLimit }
            iterations += 1
            if done(cursor) { return (cursor, state) }
            guard let chosen = preferredChild(of: cursor, state: state) else { return (cursor, state) }
            state = try state.applying(aums[chosen], hash: hashes[chosen])
            cursor = hashes[chosen]
        }
    }

    private func preferredChild(of parent: AUMHash, state: AuthorityState) -> Int? {
        (children[parent] ?? []).min { left, right in
            let lw = state.weight(of: aums[left]), rw = state.weight(of: aums[right])
            if lw != rw { return lw > rw }
            let lr = aums[left].messageKind == AUM.Kind.removeKey, rr = aums[right].messageKind == AUM.Kind.removeKey
            if lr != rr { return lr }
            return hashes[left].bytes.lexicographicallyPrecedes(hashes[right].bytes)
        }
    }

    func state(at target: AUMHash, iterationLimit: Int) throws(TKAError) -> AuthorityState {
        var path: [Int] = []
        var cursor = target
        while true {
            guard path.count < iterationLimit else { throw .iterationLimit }
            guard let position = positions[cursor] else { throw .missingParent }
            let aum = aums[position]
            if aum.messageKind == AUM.Kind.checkpoint, var state = aum.state {
                state.lastAUMHash = cursor
                for position in path.reversed() {
                    state = try state.applying(aums[position], hash: hashes[position])
                }
                return state
            }
            guard let parent = aum.parentHash else { throw .missingParent }
            path.append(position)
            cursor = parent
        }
    }
    static let disablementSalt = Array("tailscale network-lock disablement salt".utf8)

    package func isValidDisablement(secret: [UInt8]) -> Bool {
        guard let derived = try? Argon2i.derive(
            password: secret, salt: Self.disablementSalt, iterations: 4, memoryKiB: 16 * 1_024, parallelism: 4,
            outputByteCount: AuthorityState.disablementValueByteCount
        ) else { return false }
        return state.disablementValues.contains { constantTimeEqual(derived, $0) }
    }
}

extension AUM {
    var parentHash: AUMHash? { prevAUMHash.flatMap(AUMHash.init) }
}
