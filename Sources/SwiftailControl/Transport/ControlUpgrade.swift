import Foundation
import SwiftailIO

public enum UpgradeRequest {
    public static func bytes(host: String, initiation: [UInt8]) -> [UInt8] {
        precondition(
            !host.isEmpty && host.utf8.allSatisfy { $0 > 0x20 && $0 != 0x7F },
            "The Host value must be nonempty and contain no ASCII whitespace or control characters"
        )
        let lines = [
            "POST /ts2021 HTTP/1.1",
            "Host: \(host)",
            "Upgrade: \(UpgradeResponseParser.protocolName)",
            "Connection: upgrade",
            "X-Tailscale-Handshake: \(Data(initiation).base64EncodedString())",
            "Content-Length: 0",
        ]
        return Array((lines.joined(separator: "\r\n") + "\r\n\r\n").utf8)
    }
}

public struct UpgradeResponseParser: Sendable {
    static let protocolName = "tailscale-control-protocol"

    private(set) var head = HTTPResponseHead.Parser()

    public init() {}

    public mutating func receive(_ bytes: [UInt8]) throws(ControlTransportError) -> [UInt8]? {
        let response: HTTPResponseHead?
        do {
            response = try head.receive(bytes)
        } catch {
            switch error {
            case .malformedHeader(let status) where status != 101: throw .upgradeRejected(status: status)
            case .malformedStatusLine, .malformedHeader: throw .malformed
            case .tooLarge: throw .messageTooLarge
            case .closed: throw .closed
            }
        }
        guard let response else { return nil }
        guard response.status == 101 else { throw .upgradeRejected(status: response.status) }
        guard let upgrade = response.firstValue(ofHeader: "upgrade"), upgrade.elementsEqual(Self.protocolName.utf8) else {
            throw .malformed
        }
        return response.remainder
    }
}
