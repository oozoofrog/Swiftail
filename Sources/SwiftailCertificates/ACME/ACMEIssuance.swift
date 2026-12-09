import Foundation

func issueCertificate(
    with flow: ACMEOrderFlow,
    transport: some ACMETransport,
    now: @Sendable () -> Date = { Date() },
    sleep: @Sendable (_ until: Date) async throws(CancellationError) -> Void = sleepUntil,
    publishTXT: @Sendable (_ name: String, _ value: String) async -> CertificateFailure?
) async throws(CancellationError) -> ACMEIssuanceResult {
    var flow = flow
    var step = flow.start(at: now())
    while true {
        try checkCancellation()
        switch step {
        case .finished(let result):
            return result
        case .send(let request):
            let response: ACMEHTTPResponse
            do {
                response = try await transport.send(request)
            } catch {
                try checkCancellation()
                step = flow.transportFailed(error, at: now())
                continue
            }
            try checkCancellation()
            step = flow.receive(response, at: now())
        case .wait(let until):
            try await sleep(until)
            step = flow.resume(at: now())
        case .publishTXT(let name, let value):
            let failure = await publishTXT(name, value)
            try checkCancellation()
            if let failure {
                step = flow.txtPublishingFailed(failure, at: now())
            } else {
                step = flow.txtPublished(at: now())
            }
        }
    }
}

@Sendable
func sleepUntil(_ date: Date) async throws(CancellationError) {
    let interval = date.timeIntervalSinceNow
    guard interval > 0 else { return }
    do {
        try await Task.sleep(for: .seconds(interval))
    } catch {
        throw CancellationError()
    }
}

private func checkCancellation() throws(CancellationError) {
    if Task.isCancelled {
        throw CancellationError()
    }
}
