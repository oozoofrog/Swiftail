package struct AUMSignature: Sendable, Hashable {
    package var keyID: [UInt8]
    package var signature: [UInt8]
}

extension AUMSignature {
    private enum Field: UInt64 {
        case keyID = 1
        case signature = 2
    }

    init(element value: CBORValue) throws(TKAError) {
        let fields = try StructureFields<Field>(value)
        self.init(
            keyID: try fields[.keyID]?.byteField() ?? [],
            signature: try fields[.signature]?.byteField() ?? []
        )
    }

    func write(to writer: inout CBORWriter) {
        writer.map { map in
            map.byteString(Field.keyID, keyID)
            map.byteString(Field.signature, signature)
        }
    }
}

package struct AUM: Sendable, Equatable {
    package var messageKind: UInt8
    package var prevAUMHash: [UInt8]?
    package var key: TrustedKey? = nil
    package var keyID: [UInt8]? = nil
    package var state: AuthorityState? = nil
    package var votes: UInt64? = nil
    package var meta: [MetaEntry]? = nil
    package var signatures: [AUMSignature] = []

    static let maximumByteCount = 512 * 1_024

    enum Kind {
        static let invalid: UInt8 = 0
        static let addKey: UInt8 = 1
        static let removeKey: UInt8 = 2
        static let noOp: UInt8 = 3
        static let updateKey: UInt8 = 4
        static let checkpoint: UInt8 = 5
    }

    package func serialized() -> [UInt8] {
        var writer = CBORWriter()
        write(to: &writer, includingSignatures: true)
        return writer.bytes
    }

    package var hash: AUMHash { AUMHash(hashing: serialized()) }

    package var signatureHash: [UInt8] {
        var writer = CBORWriter()
        write(to: &writer, includingSignatures: false)
        return AUMHash(hashing: writer.bytes).bytes
    }

    package func validate() throws(TKAError) {
        try key?.validate()
        if let prevAUMHash, prevAUMHash.isEmpty { throw .invalidAUM }
        guard signatures.allSatisfy({ $0.keyID.count == 32 && $0.signature.count == 64 }) else { throw .invalidAUM }
        try state?.validateAsCheckpoint()

        let isValid =
            switch messageKind {
            case Kind.addKey:
                key != nil && keyID == nil && state == nil && votes == nil && meta == nil
            case Kind.removeKey:
                !(keyID ?? []).isEmpty && key == nil && state == nil && votes == nil && meta == nil
            case Kind.updateKey:
                !(keyID ?? []).isEmpty && (votes != nil || meta != nil) && key == nil && state == nil
            case Kind.checkpoint:
                state != nil && keyID == nil && key == nil && votes == nil && meta == nil
            default:
                true
            }
        guard isValid else { throw .invalidAUM }
    }
}

extension AUM {
    package init(decoding bytes: [UInt8]) throws(TKAError) {
        try self.init(item: decodeItem(bytes, maximumByteCount: Self.maximumByteCount))
    }

    private enum Field: UInt64 {
        case messageKind = 1
        case prevAUMHash = 2
        case key = 3
        case keyID = 4
        case state = 5
        case votes = 6
        case meta = 7
        case signatures = 23
    }

    private init(item: CBORValue) throws(TKAError) {
        let fields = try StructureFields<Field>(item)
        messageKind = UInt8(truncatingIfNeeded: try fields[.messageKind]?.unsignedField(maximum: UInt64(UInt8.max)) ?? 0)
        prevAUMHash = try fields[.prevAUMHash]?.byteField()
        if let value = fields[.key], value != .null { key = try TrustedKey(field: value) }
        keyID = try fields[.keyID]?.byteField()
        if let value = fields[.state], value != .null { state = try AuthorityState(checkpointField: value) }
        if let value = fields[.votes], value != .null { votes = try value.unsignedField() }
        meta = try fields[.meta]?.metaField()
        for element in try fields[.signatures]?.arrayField() ?? [] {
            signatures.append(try AUMSignature(element: element))
        }
    }

    private func write(to writer: inout CBORWriter, includingSignatures: Bool) {
        writer.map { map in
            map.unsigned(Field.messageKind, UInt64(messageKind))
            map.field(Field.prevAUMHash) { $0.optionalByteString(prevAUMHash) }
            if let key { map.field(Field.key) { key.write(to: &$0) } }
            if let keyID, !keyID.isEmpty { map.byteString(Field.keyID, keyID) }
            if let state { map.field(Field.state) { state.write(to: &$0) } }
            if let votes { map.unsigned(Field.votes, votes) }
            if let meta, !meta.isEmpty { map.field(Field.meta) { $0.meta(meta) } }
            if includingSignatures, !signatures.isEmpty {
                map.field(Field.signatures) { w in
                    w.arrayHeader(count: signatures.count)
                    for signature in signatures { signature.write(to: &w) }
                }
            }
        }
    }
}
