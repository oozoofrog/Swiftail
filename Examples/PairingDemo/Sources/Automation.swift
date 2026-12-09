import Foundation

enum Role: String, Sendable, CaseIterable, Identifiable {
    case host
    case joiner

    var id: Self { self }

    var label: String {
        switch self {
        case .host: "Host"
        case .joiner: "Joiner"
        }
    }

    static var platformDefault: Role {
        #if os(macOS)
        .host
        #else
        .joiner
        #endif
    }
}

struct Automation: Sendable {
    let controlURL: URL
    var role: Role?
    var authKey: String?
    var opensOffer = false
    var approvesAutomatically = false
    var writesOfferLink = false
    var logsConfirmationCode = false

    init?(arguments: [String]) {
        guard arguments.contains("--automation"),
            let controlURL = arguments.lazy.compactMap({ Self.value(of: "--control-url=", in: $0) }).first.flatMap(URL.init(string:)),
            controlURL.scheme == "http", let host = controlURL.host(percentEncoded: false),
            ["127.0.0.1", "::1", "localhost"].contains(host)
        else { return nil }
        self.controlURL = controlURL
        for argument in arguments {
            switch argument {
            case "--open-offer": opensOffer = true
            case "--auto-approve": approvesAutomatically = true
            case "--write-offer-link": writesOfferLink = true
            case "--log-confirmation-code": logsConfirmationCode = true
            default:
                if let value = Self.value(of: "--role=", in: argument) { role = Role(rawValue: value) }
                if let value = Self.value(of: "--auth-key=", in: argument) { authKey = value }
            }
        }
    }

    private static func value(of prefix: String, in argument: String) -> String? {
        argument.hasPrefix(prefix) ? String(argument.dropFirst(prefix.count)) : nil
    }
}
