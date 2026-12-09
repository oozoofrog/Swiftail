package struct MetaEntry: Sendable, Equatable {
    package var key: [UInt8]
    package var value: [UInt8]

    package init(key: [UInt8], value: [UInt8]) {
        self.key = key
        self.value = value
    }
}

extension CBORValue {
    func metaField() throws(TKAError) -> [MetaEntry]? {
        guard case .map(let pairs) = self else {
            guard self == .null else { throw .invalidStructure }
            return nil
        }
        var entries: [MetaEntry] = []
        var keys: Set<[UInt8]> = []
        for pair in pairs {
            let entry = MetaEntry(key: try pair.key.textField(), value: try pair.value.textField())
            guard keys.insert(entry.key).inserted else { throw .invalidStructure }
            entries.append(entry)
        }
        return entries.canonicallyOrdered()
    }
}

extension [MetaEntry] {
    func canonicallyOrdered() -> [MetaEntry] {
        map { entry in
            var writer = CBORWriter()
            writer.textString(utf8: entry.key)
            return (encodedKey: writer.bytes, entry: entry)
        }
        .sorted { $0.encodedKey.lexicographicallyPrecedes($1.encodedKey) }
        .map(\.entry)
    }

    var byteCount: Int { reduce(0) { $0 + $1.key.count + $1.value.count } }
}

extension CBORWriter {
    mutating func meta(_ entries: [MetaEntry]) {
        mapHeader(count: entries.count)
        for entry in entries.canonicallyOrdered() {
            textString(utf8: entry.key)
            textString(utf8: entry.value)
        }
    }
}
