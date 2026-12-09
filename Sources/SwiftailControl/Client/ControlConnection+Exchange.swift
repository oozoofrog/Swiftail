import Foundation
import SwiftailBase
import SwiftailHTTP2

extension ControlConnection {
    struct Response: Sendable {
        var status: Int
        var headers: [HeaderField]
        var body: [UInt8]
    }

    nonisolated func jsonRequest(_ method: String, path: String, nodeKey: NodePublicKey?) -> HTTP2ClientConnection.Request {
        var headers = [HeaderField("content-type", "application/json")]
        if let nodeKey, !nodeKey.isZero {
            headers.append(HeaderField("ts-lb", nodeKey.description))
        }
        return HTTP2ClientConnection.Request(method: method, path: path, authority: authority, headers: headers)
    }

    nonisolated func response(
        to request: HTTP2ClientConnection.Request,
        body: [UInt8]?,
        limit: Int
    ) async throws(ControlError) -> Response {
        var reader = try await responseStream(to: request, body: body)
        let collected = try await reader.readBody(limit: limit, label: "Response")
        return Response(status: reader.status, headers: reader.headers, body: collected)
    }

    nonisolated func jsonExchange<Decoded: Decodable>(
        to request: HTTP2ClientConnection.Request,
        body: some Encodable,
        limit: Int,
        label: String,
        as type: Decoded.Type = Decoded.self
    ) async throws(ControlError) -> Decoded {
        let encoded: [UInt8]
        do {
            encoded = Array(try JSONEncoder().encode(body))
        } catch {
            throw .connection("Could not encode the \(label) request as JSON")
        }
        var reader = try await responseStream(to: request, body: encoded)
        guard reader.status == 200 else { throw .http(status: reader.status) }
        let received = try await reader.readBody(limit: limit, label: "\(label) response")
        do {
            return try JSONDecoder().decode(Decoded.self, from: Data(received))
        } catch {
            throw .connection("\(label) response did not contain the expected JSON")
        }
    }

    nonisolated func responseStream(
        to request: HTTP2ClientConnection.Request,
        body: [UInt8]?
    ) async throws(ControlError) -> ResponseReader {
        var iterator = try await send(request, body: body).makeAsyncIterator()
        guard case let .head(status, headers) = try await ResponseReader.next(&iterator) else {
            throw .connection("Stream ended without a response head")
        }
        return ResponseReader(status: status, headers: headers, iterator: iterator)
    }
}

struct ResponseReader {
    let status: Int
    let headers: [HeaderField]
    fileprivate var iterator: ControlConnection.ResponseParts.AsyncIterator

    func header(_ name: String) -> String? {
        headers.first { $0.name == name }?.value
    }

    mutating func nextChunk() async throws(ControlError) -> [UInt8]? {
        switch try await Self.next(&iterator) {
        case .data(let bytes): bytes
        case .head: throw .connection("Received the response head twice")
        case nil: nil
        }
    }

    mutating func readBody(limit: Int, label: String = "Response") async throws(ControlError) -> [UInt8] {
        var collected: [UInt8] = []
        while let chunk = try await nextChunk() {
            guard collected.count + chunk.count <= limit else {
                throw .connection("\(label) body exceeds the limit of \(limit) bytes")
            }
            collected += chunk
        }
        return collected
    }

    fileprivate static func next(
        _ iterator: inout ControlConnection.ResponseParts.AsyncIterator
    ) async throws(ControlError) -> ControlConnection.ResponsePart? {
        let part: ControlConnection.ResponsePart?
        do {
            part = try await iterator.next()
        } catch {
            throw error as? ControlError ?? .connection("Could not read the response")
        }
        if part == nil, Task.isCancelled { throw .connection("Canceled") }
        return part
    }
}
