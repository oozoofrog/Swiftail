import Foundation

struct ControlEndpoint: Sendable, Equatable {
    var serverURL: URL
    var host: String
    var port: UInt16
    var usesTLS: Bool
    var hostHeader: String
    var authority: String

    init(serverURL: URL) throws(ControlError) {
        guard let scheme = serverURL.scheme?.lowercased(), scheme == "http" || scheme == "https" else {
            throw .invalidConfiguration("Server URL must use http:// or https://")
        }
        guard let host = serverURL.host(percentEncoded: false), !host.isEmpty,
              host.utf8.allSatisfy({ $0 > 0x20 && $0 != 0x7F && $0 != UInt8(ascii: "/") && $0 != UInt8(ascii: "@") })
        else { throw .invalidConfiguration("Server URL lacks a valid host") }
        guard serverURL.user == nil, serverURL.password == nil else {
            throw .invalidConfiguration("Server URL cannot contain user information")
        }
        let explicitPort = serverURL.port
        if let explicitPort, !(1...65_535).contains(explicitPort) {
            throw .invalidConfiguration("Server URL port is out of range")
        }
        let bracketed = host.contains(":") ? "[\(host)]" : host

        self.serverURL = serverURL
        self.host = host
        usesTLS = scheme == "https"
        port = UInt16(explicitPort ?? (usesTLS ? 443 : 80))
        hostHeader = explicitPort.map { "\(bracketed):\($0)" } ?? bracketed
        authority = bracketed
    }

    func url(path: String) -> URL? {
        var base = serverURL.absoluteString
        while base.hasSuffix("/") { base.removeLast() }
        return URL(string: base + path)
    }
}
