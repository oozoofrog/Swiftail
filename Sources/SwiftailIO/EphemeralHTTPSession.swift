import Foundation
import Security

package final class EphemeralHTTPSession: Sendable {
    package enum Failure: Error, Sendable, Equatable {
        case responseTooLarge
        case timedOut
        case cancelled
        case network
    }

    private let session: URLSession
    private let maximumBodyByteCount: Int

    package init(requestTimeout: TimeInterval, maximumBodyByteCount: Int, trustAnchors: [[UInt8]]? = nil) {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.httpCookieAcceptPolicy = .never
        configuration.urlCache = nil
        configuration.urlCredentialStorage = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        configuration.waitsForConnectivity = false
        configuration.timeoutIntervalForRequest = requestTimeout
        configuration.timeoutIntervalForResource = requestTimeout
        session = URLSession(configuration: configuration, delegate: Delegate(trustAnchors: trustAnchors), delegateQueue: nil)
        self.maximumBodyByteCount = maximumBodyByteCount
    }

    deinit {
        session.finishTasksAndInvalidate()
    }

    package func send(_ request: URLRequest) async throws(Failure) -> (response: HTTPURLResponse, body: [UInt8]) {
        guard !Task.isCancelled else { throw .cancelled }
        do {
            let (bytes, response) = try await session.bytes(for: request)
            guard let http = response as? HTTPURLResponse else { throw Failure.network }
            var body: [UInt8] = []
            for try await byte in bytes {
                guard body.count < maximumBodyByteCount else {
                    bytes.task.cancel()
                    throw Failure.responseTooLarge
                }
                body.append(byte)
            }
            return (http, body)
        } catch let error as Failure {
            throw error
        } catch let error as URLError where error.code == .timedOut {
            throw .timedOut
        } catch {
            throw Task.isCancelled ? .cancelled : .network
        }
    }

    private final class Delegate: NSObject, URLSessionTaskDelegate, Sendable {
        private let trustAnchors: [[UInt8]]?

        init(trustAnchors: [[UInt8]]?) {
            self.trustAnchors = trustAnchors
        }

        func urlSession(
            _ session: URLSession,
            task: URLSessionTask,
            willPerformHTTPRedirection response: HTTPURLResponse,
            newRequest request: URLRequest
        ) async -> URLRequest? {
            nil
        }

        func urlSession(
            _ session: URLSession,
            task: URLSessionTask,
            didReceive challenge: URLAuthenticationChallenge
        ) async -> (URLSession.AuthChallengeDisposition, URLCredential?) {
            guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
                  let trust = challenge.protectionSpace.serverTrust
            else {
                return (.cancelAuthenticationChallenge, nil)
            }
            guard let trustAnchors else {
                return (.performDefaultHandling, nil)
            }
            return ServerCertificate.evaluatePinned(trust, anchors: trustAnchors)
                ? (.useCredential, URLCredential(trust: trust))
                : (.cancelAuthenticationChallenge, nil)
        }
    }
}
