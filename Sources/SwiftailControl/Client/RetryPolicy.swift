import Foundation

enum RetryPolicy {
    static let maximumBackoff = Duration.seconds(30)
    static let maximumRetryAfter = Duration.seconds(5 * 60)

    static func retryAfter(_ header: String?, now: Date, jitter: Double) -> Duration {
        let fallback = Duration.seconds(5) + Duration.seconds(5) * jitter
        let value = header?.trimmingCharacters(in: .whitespaces) ?? ""
        let parsed: Duration?
        if let seconds = Int(value) {
            parsed = .seconds(seconds)
        } else if let date = httpDate(value) {
            let interval = date.timeIntervalSince(now)
            parsed = interval > 0 && interval <= 3_600 ? .milliseconds(Int64((interval * 1_000).rounded(.down))) : nil
        } else {
            parsed = nil
        }
        guard let parsed, parsed > .zero, parsed <= .seconds(3_600) else { return fallback }
        return min(parsed, maximumRetryAfter)
    }

    private static func httpDate(_ text: String) -> Date? {
        for format in ["EEE, dd MMM yyyy HH:mm:ss 'GMT'", "EEEE, dd-MMM-yy HH:mm:ss 'GMT'", "EEE MMM d HH:mm:ss yyyy"] {
            let formatter = DateFormatter()
            formatter.locale = Locale(identifier: "en_US_POSIX")
            formatter.timeZone = TimeZone(identifier: "GMT")
            formatter.dateFormat = format
            if let date = formatter.date(from: text) { return date }
        }
        return nil
    }
}
