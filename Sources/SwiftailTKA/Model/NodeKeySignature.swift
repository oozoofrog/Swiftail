package struct NodeKeySignature: Sendable, Equatable {
    package var kind: UInt8
    package var publicKey: [UInt8]
    package var keyID: [UInt8]
    package var signature: [UInt8]
    package var wrappingPublicKey: [UInt8]
    private var nestedLink: Link?

    package var nested: NodeKeySignature? {
        get {
            guard case .signature(let signature) = nestedLink else { return nil }
            return signature
        }
        set { nestedLink = newValue.map(Link.signature) }
    }

    private indirect enum Link: Sendable, Equatable {
        case signature(NodeKeySignature)
    }

    static let maximumByteCount = 8 * 1_024

    enum Kind {
        static let invalid: UInt8 = 0
        static let direct: UInt8 = 1
        static let rotation: UInt8 = 2
        static let credential: UInt8 = 3
    }

    init(
        kind: UInt8, publicKey: [UInt8] = [], keyID: [UInt8] = [], signature: [UInt8] = [],
        nested: NodeKeySignature? = nil, wrappingPublicKey: [UInt8] = []
    ) {
        self.kind = kind
        self.publicKey = publicKey
        self.keyID = keyID
        self.signature = signature
        self.wrappingPublicKey = wrappingPublicKey
        self.nested = nested
    }

    package init(decoding bytes: [UInt8]) throws(TKAError) {
        try self.init(item: decodeItem(bytes, maximumByteCount: Self.maximumByteCount))
    }

    package func serialized() -> [UInt8] {
        var writer = CBORWriter()
        write(to: &writer)
        return writer.bytes
    }

    package var signatureHash: [UInt8] {
        var unsigned = self
        unsigned.signature = []
        return AUMHash(hashing: unsigned.serialized()).bytes
    }
}

extension NodeKeySignature {
    private enum Field: UInt64 {
        case kind = 1
        case publicKey = 2
        case keyID = 3
        case signature = 4
        case nested = 5
        case wrappingPublicKey = 6
    }

    private init(item: CBORValue) throws(TKAError) {
        let fields = try StructureFields<Field>(item)
        var nested: NodeKeySignature?
        if let value = fields[.nested], value != .null {
            nested = try NodeKeySignature(item: value)
        }
        self.init(
            kind: UInt8(truncatingIfNeeded: try fields[.kind]?.unsignedField(maximum: UInt64(UInt8.max)) ?? 0),
            publicKey: try fields[.publicKey]?.byteField() ?? [],
            keyID: try fields[.keyID]?.byteField() ?? [],
            signature: try fields[.signature]?.byteField() ?? [],
            nested: nested,
            wrappingPublicKey: try fields[.wrappingPublicKey]?.byteField() ?? []
        )
    }

    private func write(to writer: inout CBORWriter) {
        let nested = nested
        writer.map { map in
            map.unsigned(Field.kind, UInt64(kind))
            if !publicKey.isEmpty { map.byteString(Field.publicKey, publicKey) }
            if !keyID.isEmpty { map.byteString(Field.keyID, keyID) }
            if !signature.isEmpty { map.byteString(Field.signature, signature) }
            if let nested { map.field(Field.nested) { nested.write(to: &$0) } }
            if !wrappingPublicKey.isEmpty { map.byteString(Field.wrappingPublicKey, wrappingPublicKey) }
        }
    }
}
