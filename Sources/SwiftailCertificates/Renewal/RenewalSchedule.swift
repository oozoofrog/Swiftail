import Foundation

struct CertificateLifetime: Sendable, Equatable {
    let domain: CertificateDomain
    let notBefore: Date
    let notAfter: Date

    var renewalDate: Date {
        notBefore.addingTimeInterval(notAfter.timeIntervalSince(notBefore) * 2 / 3)
    }
}

enum RenewalFailure: Sendable, Equatable {
    case needsUserAction
    case nodeNotRunning
    case unreachable
    case rejected
    case rateLimited
    case invalidCertificate
}

enum RenewalDecision: Sendable, Equatable {
    case issueNow
    case wait(until: Date)
    case waitForChange
}

struct RenewalSchedule: Sendable, Equatable {
    private(set) var lastFailure: RenewalFailure?
    private(set) var consecutiveFailures = 0
    private(set) var backoffUntil: Date?
    private(set) var isAwaitingChange = false
    private(set) var serverRetryAfter: Date?

    static let maximumServerDelay: TimeInterval = 7 * 24 * 3600

    init() {}

    var retryUntil: Date? { [backoffUntil, serverRetryAfter].compactMap(\.self).max() }

    func decision(for domain: CertificateDomain, holding certificate: CertificateLifetime?, at now: Date) -> RenewalDecision {
        if isAwaitingChange {
            return .waitForChange
        }
        var earliest = retryUntil
        if let certificate, certificate.domain == domain, now < certificate.renewalDate {
            earliest = max(earliest ?? certificate.renewalDate, certificate.renewalDate)
        }
        if let earliest, earliest > now {
            return .wait(until: earliest)
        }
        return .issueNow
    }

    mutating func recordFailure(_ failure: RenewalFailure, retryAfter: Date?, at now: Date) {
        consecutiveFailures = failure == lastFailure ? consecutiveFailures + 1 : 1
        lastFailure = failure
        if let retryAfter, retryAfter > now {
            let bounded = min(retryAfter, now.addingTimeInterval(Self.maximumServerDelay))
            serverRetryAfter = max(bounded, serverRetryAfter ?? bounded)
        }
        if let delay = Self.delay(after: failure, consecutiveFailures: consecutiveFailures) {
            isAwaitingChange = false
            backoffUntil = now.addingTimeInterval(delay)
        } else {
            isAwaitingChange = true
            backoffUntil = nil
        }
    }

    mutating func recordSuccess() {
        lastFailure = nil
        consecutiveFailures = 0
        backoffUntil = nil
        isAwaitingChange = false
    }

    mutating func conditionsChanged() {
        isAwaitingChange = false
    }

    @discardableResult
    mutating func retryNow(at now: Date) -> Bool {
        if let serverRetryAfter, serverRetryAfter > now {
            return false
        }
        isAwaitingChange = false
        backoffUntil = nil
        return true
    }

    static func delay(after failure: RenewalFailure, consecutiveFailures: Int) -> TimeInterval? {
        switch failure {
        case .needsUserAction, .nodeNotRunning:
            nil
        case .unreachable:
            doubling(from: 30, upTo: 10 * 60, times: consecutiveFailures - 1)
        case .rejected:
            doubling(from: 15 * 60, upTo: 6 * 3600, times: consecutiveFailures - 1)
        case .rateLimited:
            15 * 60
        case .invalidCertificate:
            6 * 3600
        }
    }

    private static func doubling(from base: TimeInterval, upTo limit: TimeInterval, times: Int) -> TimeInterval {
        var value = base
        var remaining = times
        while remaining > 0, value < limit {
            value *= 2
            remaining -= 1
        }
        return min(value, limit)
    }
}
