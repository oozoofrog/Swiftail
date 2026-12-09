package struct SyncOffer: Sendable, Equatable {
    package var head: AUMHash
    package var ancestors: [AUMHash]

    package init(head: AUMHash, ancestors: [AUMHash]) {
        self.head = head
        self.ancestors = ancestors
    }
}

extension Authority {
    static let maximumSyncIterations = 2_000
    static let maximumSyncHeadIntersectionIterations = 1_000
    static let maximumSyncAncestorCount = maximumSyncHeadIntersectionIterations + 1

    package func syncOffer() -> SyncOffer {
        var ancestors: [AUMHash] = []
        var cursor = head
        for _ in 0..<Self.maximumSyncHeadIntersectionIterations {
            guard cursor != bootstrap, let position = positions[cursor] else { break }
            let aum = aums[position]
            if aum.messageKind == AUM.Kind.checkpoint { ancestors.append(cursor) }
            guard let parent = aum.parentHash else { break }
            cursor = parent
        }
        ancestors.append(bootstrap)
        return SyncOffer(head: head, ancestors: ancestors)
    }

    package func missingAUMs(for remote: SyncOffer) throws(TKAError) -> [AUM] {
        guard remote.head != head else { return [] }
        var seen: Set<AUMHash> = []
        var ancestors: [AUMHash] = []
        for ancestor in remote.ancestors {
            guard ancestors.count < Self.maximumSyncAncestorCount else { break }
            if seen.insert(ancestor).inserted { ancestors.append(ancestor) }
        }
        let intersection = try intersection(with: SyncOffer(head: remote.head, ancestors: ancestors))
        let start = try state(at: intersection, iterationLimit: Self.maximumSyncIterations)
        var missing: [AUM] = []
        _ = try fastForward(from: intersection, state: start, iterationLimit: Self.maximumSyncIterations) { hash in
            if hash != intersection, let position = positions[hash] { missing.append(aums[position]) }
            return false
        }
        return missing
    }

    private func intersection(with remote: SyncOffer) throws(TKAError) -> AUMHash {
        if positions[remote.head] != nil {
            var cursor = head
            for _ in 0..<Self.maximumSyncHeadIntersectionIterations {
                guard let position = positions[cursor] else { break }
                if cursor == remote.head { return cursor }
                guard let parent = aums[position].parentHash else { break }
                cursor = parent
            }
        }
        for ancestor in remote.ancestors where positions[ancestor] != nil {
            let start = try state(at: ancestor, iterationLimit: Self.maximumSyncIterations)
            let end = try fastForward(from: ancestor, state: start, iterationLimit: Self.maximumSyncIterations) {
                $0 == head
            }
            if end.head == head { return ancestor }
        }
        throw .noIntersection
    }
}
