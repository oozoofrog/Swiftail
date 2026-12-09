package struct TrustedKey: Sendable, Equatable {
    package var kind: UInt8
    package var votes: UInt64
    package var publicKey: [UInt8]?
    package var meta: [MetaEntry] = []

    static let ed25519Kind: UInt8 = 1
    static let maximumVotes: UInt64 = 4_096
    static let maximumMetaByteCount = 512

    var keyID: [UInt8]? { kind == Self.ed25519Kind ? publicKey ?? [] : nil }

    package func validate() throws(TKAError) {
        guard (1...Self.maximumVotes).contains(votes), meta.byteCount <= Self.maximumMetaByteCount, kind == Self.ed25519Kind
        else { throw .invalidAUM }
    }
}

extension TrustedKey {
    private enum Field: UInt64 {
        case kind = 1
        case votes = 2
        case publicKey = 3
        case meta = 12
    }

    init(field value: CBORValue) throws(TKAError) {
        let fields = try StructureFields<Field>(value)
        kind = UInt8(truncatingIfNeeded: try fields[.kind]?.unsignedField(maximum: UInt64(UInt8.max)) ?? 0)
        votes = try fields[.votes]?.unsignedField() ?? 0
        publicKey = try fields[.publicKey]?.byteField()
        meta = try fields[.meta]?.metaField() ?? []
    }

    func write(to writer: inout CBORWriter) {
        writer.map { map in
            map.unsigned(Field.kind, UInt64(kind))
            map.unsigned(Field.votes, votes)
            map.field(Field.publicKey) { $0.optionalByteString(publicKey) }
            if !meta.isEmpty { map.field(Field.meta) { $0.meta(meta) } }
        }
    }
}
