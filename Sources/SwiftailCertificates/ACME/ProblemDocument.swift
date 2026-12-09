import Foundation

struct ProblemDocument: Sendable, Equatable, Decodable {
    let type: String

    static let maximumTypeByteCount = 256

    enum Kind: String, Sendable {
        case badNonce, accountDoesNotExist, rateLimited, orderNotReady
    }

    var kind: Kind? {
        let prefix = "urn:ietf:params:acme:error:"
        guard type.hasPrefix(prefix) else { return nil }
        return Kind(rawValue: String(type.dropFirst(prefix.count)))
    }

    init(type: String) {
        self.type = Self.truncated(type)
    }

    init(responseBody body: [UInt8]) {
        guard body.count <= ACMEInputRules.maximumJSONByteCount,
              let document = try? JSONDecoder().decode(ProblemDocument.self, from: Data(body))
        else {
            self.init(type: "")
            return
        }
        self = document
    }

    init(from decoder: any Decoder) throws {
        let container = try? decoder.container(keyedBy: CodingKeys.self)
        let type = (try? container?.decodeIfPresent(String.self, forKey: .type)) ?? nil
        self.init(type: type ?? "")
    }

    private enum CodingKeys: String, CodingKey {
        case type
    }

    private static func truncated(_ text: String) -> String {
        guard text.utf8.count > maximumTypeByteCount else { return text }
        var result = String.UnicodeScalarView()
        var byteCount = 0
        for scalar in text.unicodeScalars {
            let size = scalar.utf8.count
            guard byteCount + size <= maximumTypeByteCount else { break }
            result.append(scalar)
            byteCount += size
        }
        return String(result)
    }
}
