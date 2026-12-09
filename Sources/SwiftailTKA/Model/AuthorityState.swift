package struct AuthorityState: Sendable, Equatable {
    package var lastAUMHash: AUMHash?
    package var disablementValues: [[UInt8]] = []
    package var keys: [TrustedKey] = []
    package var stateID1: UInt64 = 0
    package var stateID2: UInt64 = 0

    static let maximumDisablementValueCount = 32
    static let disablementValueByteCount = 32
    static let maximumKeyCount = 512

    func validateAsCheckpoint() throws(TKAError) {
        guard lastAUMHash == nil,
            (1...Self.maximumDisablementValueCount).contains(disablementValues.count),
            disablementValues.allSatisfy({ $0.count == Self.disablementValueByteCount }),
            Set(disablementValues).count == disablementValues.count,
            (1...Self.maximumKeyCount).contains(keys.count)
        else { throw .invalidAUM }
        var keyIDs: Set<[UInt8]> = []
        for key in keys {
            try key.validate()
            guard let keyID = key.keyID, keyIDs.insert(keyID).inserted else { throw .invalidAUM }
        }
    }
}

extension AuthorityState {
    private enum Field: UInt64 {
        case lastAUMHash = 1
        case disablementValues = 2
        case keys = 3
        case stateID1 = 4
        case stateID2 = 5
    }

    init(checkpointField value: CBORValue) throws(TKAError) {
        let fields = try StructureFields<Field>(value)
        guard (fields[.lastAUMHash] ?? .null) == .null else { throw .invalidStructure }
        var disablementValues: [[UInt8]] = []
        for element in try fields[.disablementValues]?.arrayField() ?? [] {
            disablementValues.append(try element.byteField() ?? [])
        }
        var keys: [TrustedKey] = []
        for element in try fields[.keys]?.arrayField() ?? [] {
            keys.append(try TrustedKey(field: element))
        }
        self.init(
            lastAUMHash: nil,
            disablementValues: disablementValues,
            keys: keys,
            stateID1: try fields[.stateID1]?.unsignedField() ?? 0,
            stateID2: try fields[.stateID2]?.unsignedField() ?? 0
        )
    }

    func write(to writer: inout CBORWriter) {
        writer.map { map in
            map.field(Field.lastAUMHash) { $0.optionalByteString(lastAUMHash?.bytes) }
            map.field(Field.disablementValues) { w in
                w.arrayHeader(count: disablementValues.count)
                for value in disablementValues { w.byteString(value) }
            }
            map.field(Field.keys) { w in
                w.arrayHeader(count: keys.count)
                for key in keys { key.write(to: &w) }
            }
            if stateID1 != 0 { map.unsigned(Field.stateID1, stateID1) }
            if stateID2 != 0 { map.unsigned(Field.stateID2, stateID2) }
        }
    }
}
