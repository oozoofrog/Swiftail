import Foundation
import SwiftailIO

protocol ACMETransport: Sendable {
    func send(_ request: ACMEHTTPRequest) async throws(ACMETransportError) -> ACMEHTTPResponse
}

struct ACMEHTTPRequest: Sendable, Equatable {
    enum Method: Sendable, Equatable { case get, head, post }
    var method: Method
    var url: String
    var body: [UInt8]
    var accept: String? = nil
}

struct ACMEHTTPResponse: Sendable, Equatable {
    struct Header: Sendable, Equatable {
        var name: String
        var value: String
    }

    var status: Int
    var headers: [Header]
    var body: [UInt8]

    func firstHeader(named name: String) -> String? {
        headers.first { $0.name.lowercased() == name.lowercased() }?.value
    }
}

enum ACMETransportError: Error, Sendable, Equatable {
    case network
    case timedOut
    case responseTooLarge
    case invalidURL
}

final class URLSessionACMETransport: ACMETransport {
    static let userAgent = "Swiftail/0.1.3"
    static let requestTimeout: TimeInterval = 30

    private let session: EphemeralHTTPSession
    private let allowsLoopbackHTTP: Bool

    convenience init() {
        self.init(trustAnchors: nil)
    }

    init(
        trustAnchors: [[UInt8]]?,
        allowsLoopbackHTTP: Bool = false,
        requestTimeout: TimeInterval = URLSessionACMETransport.requestTimeout,
        maximumBodyByteCount: Int = ACMEInputRules.maximumCertificateChainByteCount
    ) {
        session = EphemeralHTTPSession(
            requestTimeout: requestTimeout,
            maximumBodyByteCount: maximumBodyByteCount,
            trustAnchors: trustAnchors
        )
        self.allowsLoopbackHTTP = allowsLoopbackHTTP
    }

    func send(_ request: ACMEHTTPRequest) async throws(ACMETransportError) -> ACMEHTTPResponse {
        guard let url = URL(string: request.url), isAllowed(url) else { throw .invalidURL }
        var urlRequest = URLRequest(url: url)
        urlRequest.httpMethod = switch request.method {
        case .get: "GET"
        case .head: "HEAD"
        case .post: "POST"
        }
        urlRequest.setValue(Self.userAgent, forHTTPHeaderField: "User-Agent")
        if request.method == .post {
            urlRequest.setValue("application/jose+json", forHTTPHeaderField: "Content-Type")
            urlRequest.httpBody = Data(request.body)
        }
        if let accept = request.accept {
            urlRequest.setValue(accept, forHTTPHeaderField: "Accept")
        }

        do {
            let (http, body) = try await session.send(urlRequest)
            return ACMEHTTPResponse(status: http.statusCode, headers: Self.headers(of: http), body: body)
        } catch {
            switch error {
            case .responseTooLarge: throw .responseTooLarge
            case .timedOut: throw .timedOut
            case .cancelled, .network: throw .network
            }
        }
    }

    private func isAllowed(_ url: URL) -> Bool {
        switch url.scheme?.lowercased() {
        case "https": url.host?.isEmpty == false
        case "http": allowsLoopbackHTTP && ["127.0.0.1", "::1", "localhost"].contains(url.host?.lowercased() ?? "")
        default: false
        }
    }

    private static func headers(of response: HTTPURLResponse) -> [ACMEHTTPResponse.Header] {
        response.allHeaderFields
            .compactMap { name, value -> ACMEHTTPResponse.Header? in
                guard let name = name as? String, let value = value as? String else { return nil }
                return ACMEHTTPResponse.Header(name: name, value: value)
            }
            .sorted { $0.name.lowercased() < $1.name.lowercased() }
    }
}
