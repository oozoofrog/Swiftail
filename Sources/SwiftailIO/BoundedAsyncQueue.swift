import Synchronization

package final class BoundedAsyncQueue<Element: Sendable>: Sendable {
    private struct State {
        var slots: [Element?] = []
        var head = 0
        var count = 0
        var nonCoalescedCount = 0
        var totalBytes = 0
        var waiters: [(id: UInt64, continuation: CheckedContinuation<Element?, Never>)] = []
        var nextWaiterID: UInt64 = 0
        var isFinished = false
    }

    private let countLimit: Int
    private let byteLimit: Int?
    private let byteCount: @Sendable (Element) -> Int
    private let isCoalesced: (@Sendable (Element) -> Bool)?
    private let evictZeroByteItemsOnByteLimit: Bool
    private let allowsMultipleWaiters: Bool
    private let state = Mutex(State())

    package init(
        countLimit: Int,
        byteLimit: Int? = nil,
        byteCount: @escaping @Sendable (Element) -> Int = { _ in 0 },
        isCoalesced: (@Sendable (Element) -> Bool)? = nil,
        evictZeroByteItemsOnByteLimit: Bool = true,
        allowsMultipleWaiters: Bool = false
    ) {
        self.countLimit = countLimit
        self.byteLimit = byteLimit
        self.byteCount = byteCount
        self.isCoalesced = isCoalesced
        self.evictZeroByteItemsOnByteLimit = evictZeroByteItemsOnByteLimit
        self.allowsMultipleWaiters = allowsMultipleWaiters
    }

    package var backlog: (count: Int, bytes: Int) {
        state.withLock { ($0.count, $0.totalBytes) }
    }

    package func push(_ element: Element) {
        let waiter: CheckedContinuation<Element?, Never>? = state.withLock { state in
            guard !state.isFinished else { return nil }
            if !state.waiters.isEmpty { return state.waiters.removeFirst().continuation }
            append(element, into: &state)
            return nil
        }
        waiter?.resume(returning: element)
    }

    package func push(contentsOf elements: [Element]) {
        let handed: [(waiter: CheckedContinuation<Element?, Never>, element: Element)] = state.withLock { state in
            guard !state.isFinished else { return [] }
            var handed: [(waiter: CheckedContinuation<Element?, Never>, element: Element)] = []
            for element in elements {
                if state.waiters.isEmpty {
                    append(element, into: &state)
                } else {
                    handed.append((state.waiters.removeFirst().continuation, element))
                }
            }
            return handed
        }
        for (waiter, element) in handed { waiter.resume(returning: element) }
    }

    package func append(contentsOf elements: [Element]) -> Bool {
        state.withLock { state in
            guard !state.isFinished, !elements.isEmpty else { return false }
            let wasEmpty = state.count == 0
            for element in elements { append(element, into: &state) }
            return wasEmpty
        }
    }

    package func take(upTo limit: Int) -> [Element] {
        state.withLock { state in
            var taken: [Element] = []
            taken.reserveCapacity(max(0, min(limit, state.count)))
            while taken.count < limit, let element = popFirst(from: &state) { taken.append(element) }
            return taken
        }
    }

    package func takeAll() -> [Element] {
        state.withLock { state in
            let taken = state.slots[state.head...].compactMap { $0 }
            clear(&state)
            return taken
        }
    }

    package func finish(discardingBuffered: Bool = false) {
        let waiters = state.withLock { state in
            state.isFinished = true
            if discardingBuffered { clear(&state) }
            defer { state.waiters = [] }
            return state.waiters
        }
        for waiter in waiters { waiter.continuation.resume(returning: nil) }
    }

    package func next() async -> Element? {
        let id = state.withLock { state in
            defer { state.nextWaiterID &+= 1 }
            return state.nextWaiterID
        }
        return await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<Element?, Never>) in
                let ready: Element?? = state.withLock { state in
                    if let element = popFirst(from: &state) { return .some(element) }
                    if state.isFinished || Task.isCancelled || (!allowsMultipleWaiters && !state.waiters.isEmpty) {
                        return .some(nil)
                    }
                    state.waiters.append((id, continuation))
                    return .none
                }
                if let ready { continuation.resume(returning: ready) }
            }
        } onCancel: {
            let waiter = state.withLock { state in
                state.waiters.firstIndex { $0.id == id }.map { state.waiters.remove(at: $0) }
            }
            waiter?.continuation.resume(returning: nil)
        }
    }

    package func makeStream() -> AsyncStream<Element> {
        AsyncStream { await self.next() }
    }

    private func append(_ element: Element, into state: inout State) {
        let elementBytes = byteCount(element)
        if isCoalesced?(element) == true {
            for index in state.head..<state.slots.count {
                if let item = state.slots[index], isCoalesced?(item) == true { remove(at: index, item: item, from: &state) }
            }
        } else {
            while state.nonCoalescedCount >= countLimit,
                  removeFirst(in: &state, where: { isCoalesced?($0) != true }) {}
            if let byteLimit {
                while state.totalBytes + elementBytes > byteLimit,
                      removeFirst(in: &state, where: {
                          isCoalesced?($0) != true && (evictZeroByteItemsOnByteLimit || byteCount($0) > 0)
                      }) {}
            }
        }
        state.slots.append(element)
        state.count += 1
        if isCoalesced?(element) != true { state.nonCoalescedCount += 1 }
        state.totalBytes += elementBytes
    }

    private func popFirst(from state: inout State) -> Element? {
        while state.head < state.slots.count {
            if let element = state.slots[state.head].take() {
                state.head += 1
                state.count -= 1
                if isCoalesced?(element) != true { state.nonCoalescedCount -= 1 }
                state.totalBytes -= byteCount(element)
                compact(&state)
                return element
            }
            state.head += 1
        }
        clear(&state)
        return nil
    }

    @discardableResult
    private func removeFirst(in state: inout State, where predicate: (Element) -> Bool) -> Bool {
        for index in state.head..<state.slots.count {
            guard let item = state.slots[index], predicate(item) else { continue }
            remove(at: index, item: item, from: &state)
            return true
        }
        return false
    }

    private func remove(at index: Int, item: Element, from state: inout State) {
        state.slots[index] = nil
        state.count -= 1
        if isCoalesced?(item) != true { state.nonCoalescedCount -= 1 }
        state.totalBytes -= byteCount(item)
        compact(&state)
    }

    private func compact(_ state: inout State) {
        while state.head < state.slots.count, state.slots[state.head] == nil { state.head += 1 }
        if state.head == state.slots.count {
            clear(&state)
        } else if state.head >= max(64, countLimit), state.head * 2 >= state.slots.count {
            state.slots.removeFirst(state.head)
            state.head = 0
        }
    }

    private func clear(_ state: inout State) {
        state.slots.removeAll(keepingCapacity: true)
        state.head = 0
        state.count = 0
        state.nonCoalescedCount = 0
        state.totalBytes = 0
    }
}
