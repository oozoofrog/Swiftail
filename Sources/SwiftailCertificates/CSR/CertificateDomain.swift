struct CertificateDomain: Sendable, Hashable {
    let name: String

    static let maximumLength = 253 - challengeLabelPrefix.utf8.count

    init?(_ fqdn: String) {
        let name = fqdn.hasSuffix(".") ? String(fqdn.dropLast()) : fqdn
        let labels = name.utf8.split(separator: UInt8(ascii: "."), omittingEmptySubsequences: false)
        guard name.utf8.count <= Self.maximumLength, labels.count >= 2, labels.allSatisfy(Self.isValidLabel),
              let last = labels.last, !last.allSatisfy({ (UInt8(ascii: "0")...UInt8(ascii: "9")).contains($0) })
        else {
            return nil
        }
        self.name = name
    }

    var challengeRecordName: String {
        Self.challengeLabelPrefix + name
    }

    private static let challengeLabelPrefix = "_acme-challenge."

    private static func isValidLabel(_ label: Substring.UTF8View) -> Bool {
        guard (1...63).contains(label.count), let first = label.first, let last = label.last,
              isLowercaseAlphanumeric(first), isLowercaseAlphanumeric(last)
        else { return false }
        return label.allSatisfy { isLowercaseAlphanumeric($0) || $0 == UInt8(ascii: "-") }
    }

    private static func isLowercaseAlphanumeric(_ byte: UInt8) -> Bool {
        (UInt8(ascii: "a")...UInt8(ascii: "z")).contains(byte) || (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(byte)
    }
}
