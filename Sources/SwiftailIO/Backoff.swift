package enum Backoff {
    package static func delay(failures: Int, maximum: Duration, jitter: Double) -> Duration {
        let n = min(max(failures, 0), 1_000)
        let base = min(Duration.milliseconds(n * n * 10), maximum)
        return base * (0.5 + jitter)
    }
}
