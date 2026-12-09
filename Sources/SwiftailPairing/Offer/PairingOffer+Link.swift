import Foundation
import SwiftailBase

extension PairingOffer {
    static let maximumFragmentLength = 2048

    private enum Key: String {
        case version = "v", host = "h", port = "p", secret = "s", expiry = "e", authKey = "k"
    }

    public init(link: String) throws(PairingOfferError) {
        let bytes = Array(link.utf8)
        guard let hash = bytes.firstIndex(of: UInt8(ascii: "#")) else { throw .notAnOffer }
        let fragment = bytes[(hash + 1)...]
        guard fragment.count <= Self.maximumFragmentLength, !fragment.contains(UInt8(ascii: "%")) else {
            throw .notAnOffer
        }

        var fields: [Key: ArraySlice<UInt8>] = [:]
        for pair in fragment.split(separator: UInt8(ascii: "&"), omittingEmptySubsequences: false) {
            guard let equals = pair.firstIndex(of: UInt8(ascii: "=")),
                  let key = Key(rawValue: String(decoding: pair[..<equals], as: UTF8.self)),
                  fields.updateValue(pair[(equals + 1)...], forKey: key) == nil
            else { throw .notAnOffer }
        }
        guard let version = fields[.version], version.elementsEqual("1".utf8) else { throw .notAnOffer }
        guard let host = fields[.host].flatMap(OfferField.host) else { throw .invalidHost }
        guard let port = fields[.port].flatMap(OfferField.port) else { throw .invalidPort }
        guard let secret = fields[.secret].flatMap(OfferField.secret) else { throw .invalidSecret }
        guard let expires = fields[.expiry].flatMap(OfferField.expiry) else { throw .invalidExpiry }
        let authKey: String?
        if let key = fields[.authKey] { authKey = try OfferField.authKey(key) } else { authKey = nil }

        self.init(host: host, port: port, expires: expires, authKey: authKey, secret: secret)
    }

    public func url(base: URL) -> URL {
        let text = base.absoluteString
        let stem = text.firstIndex(of: "#").map { String(text[..<$0]) } ?? text
        guard let url = URL(string: stem + "#" + fragment) else {
            preconditionFailure("The URL is valid because only URL-safe characters were appended")
        }
        return url
    }

    var fragment: String {
        var text = "v=1&h=\(host)&p=\(port)&s=\(OfferField.secretText(secret))"
            + "&e=\(Int64(expires.timeIntervalSince1970))"
        if let authKey { text += "&k=\(authKey)" }
        return text
    }
}

enum OfferField {
    static let maximumAuthKeyLength = 256

    static func host(_ bytes: some BidirectionalCollection<UInt8>) -> String? {
        let labels = bytes.split(separator: UInt8(ascii: "."), omittingEmptySubsequences: false)
        guard (1...253).contains(bytes.count), labels.count >= 2, labels.last?.first?.isLowercaseLetter == true
        else { return nil }
        for label in labels {
            guard (1...63).contains(label.count), label.first != UInt8(ascii: "-"), label.last != UInt8(ascii: "-"),
                  label.allSatisfy({ $0.isLowercaseLetter || $0.isDigit || $0 == UInt8(ascii: "-") })
            else { return nil }
        }
        return String(decoding: bytes, as: UTF8.self)
    }

    static func port(_ bytes: some Collection<UInt8>) -> UInt16? {
        guard let value = decimal(bytes, maximumDigits: 5) else { return nil }
        return UInt16(exactly: value)
    }

    static func expiry(_ bytes: some Collection<UInt8>) -> Date? {
        decimal(bytes, maximumDigits: 11).map { Date(timeIntervalSince1970: TimeInterval($0)) }
    }

    static func secret(_ bytes: some Collection<UInt8>) -> [UInt8]? {
        guard bytes.count == 43,
              let secret = Base64URL.decode(String(decoding: bytes, as: UTF8.self)),
              secret.count == PairingOffer.secretLength
        else { return nil }
        return secret
    }

    static func secretText(_ secret: [UInt8]) -> String {
        Base64URL.encode(secret)
    }

    static func authKey(_ bytes: some Collection<UInt8>) throws(PairingOfferError) -> String {
        let text = String(decoding: bytes, as: UTF8.self)
        guard !text.contains("--TL") else { throw .wrappedAuthKey }
        guard bytes.starts(with: "tskey-auth-".utf8), bytes.count <= maximumAuthKeyLength,
              bytes.allSatisfy({ $0.isLetter || $0.isDigit || $0 == UInt8(ascii: "-") })
        else { throw .invalidAuthKey }
        return text
    }

    private static func decimal(_ bytes: some Collection<UInt8>, maximumDigits: Int) -> Int64? {
        guard (1...maximumDigits).contains(bytes.count), bytes.first != UInt8(ascii: "0"),
              bytes.allSatisfy(\.isDigit)
        else { return nil }
        return bytes.reduce(Int64(0)) { $0 * 10 + Int64($1 - UInt8(ascii: "0")) }
    }
}

private extension UInt8 {
    var isDigit: Bool { (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(self) }
    var isLowercaseLetter: Bool { (UInt8(ascii: "a")...UInt8(ascii: "z")).contains(self) }
    var isLetter: Bool { isLowercaseLetter || (UInt8(ascii: "A")...UInt8(ascii: "Z")).contains(self) }
}
