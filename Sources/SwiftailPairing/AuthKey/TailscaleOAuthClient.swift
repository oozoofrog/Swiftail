public struct TailscaleOAuthClient: Sendable {
    public var id: String
    public var secret: String
    public var tags: [String]

    public init(id: String, secret: String, tags: [String]) {
        self.id = id
        self.secret = secret
        self.tags = tags
    }
}

extension TailscaleOAuthClient: CustomStringConvertible, CustomReflectable {
    public var description: String {
        "TailscaleOAuthClient(id: \(id), secret: <redacted>, tags: \(tags))"
    }

    public var customMirror: Mirror {
        Mirror(self, children: ["id": id, "secret": "<redacted>", "tags": tags])
    }
}

extension TailscaleOAuthClient {
    static let maximumCredentialByteCount = 512
    static let secretPrefix = "tskey-client-"

    func validate() throws(AuthKeyIssueError) {
        guard Self.isCredential(id), Self.isCredential(secret), secret.hasPrefix(Self.secretPrefix) else {
            throw .invalidClient
        }
        guard !tags.isEmpty, tags.allSatisfy(Self.isValidTag) else { throw .invalidTags }
    }

    static func isCredential(_ value: String) -> Bool {
        let bytes = value.utf8
        return !bytes.isEmpty && bytes.count <= maximumCredentialByteCount && bytes.allSatisfy(AuthKeyExchange.isUnreserved)
    }

    static func isValidTag(_ tag: String) -> Bool {
        guard tag.hasPrefix("tag:") else { return false }
        let name = tag.utf8.dropFirst(4)
        guard let first = name.first, isASCIILetter(first) else { return false }
        return name.allSatisfy { isASCIILetter($0) || (UInt8(ascii: "0")...UInt8(ascii: "9")).contains($0) || $0 == UInt8(ascii: "-") }
    }

    private static func isASCIILetter(_ byte: UInt8) -> Bool {
        (UInt8(ascii: "A")...UInt8(ascii: "Z")).contains(byte) || (UInt8(ascii: "a")...UInt8(ascii: "z")).contains(byte)
    }
}
