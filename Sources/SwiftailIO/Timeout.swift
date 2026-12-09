import Dispatch
import SwiftailBase

package struct TimeoutError: Error, Sendable, Equatable {
    package let duration: Duration
}

package func withTimeout<Result: Sendable>(
    _ duration: Duration,
    _ operation: @escaping @Sendable () async throws -> Result
) async throws -> Result {
    try await withThrowingTaskGroup(of: Result.self) { group in
        group.addTask { try await operation() }
        group.addTask {
            try await sleepCancellably(for: duration)
            throw TimeoutError(duration: duration)
        }
        defer { group.cancelAll() }
        guard let result = try await group.next() else { throw CancellationError() }
        return result
    }
}

private func sleepCancellably(for duration: Duration) async throws {
    let (fired, firing) = AsyncStream.makeStream(of: Void.self)
    let timer = DispatchSource.makeTimerSource()
    timer.setEventHandler { firing.finish() }
    timer.schedule(deadline: .now() + .nanoseconds(Int(clamping: duration.clampedNanoseconds)))
    timer.activate()
    defer { timer.cancel() }
    for await _ in fired {}
    try Task.checkCancellation()
}
