enum HPACKError: Error, Equatable {
    case truncated
    case integerOverflow
    case invalidIndex
    case invalidHuffman
    case invalidUTF8
    case invalidTableSizeUpdate
    case headerListTooLarge
}

extension ByteReader {
    mutating func hpackInteger(prefixBits: Int) throws(HPACKError) -> Int {
        guard let first = uint8() else { throw .truncated }
        let prefixMax = (1 << prefixBits) - 1
        var value = Int(first) & prefixMax
        guard value == prefixMax else { return value }
        var shift = 0
        while true {
            guard let byte = uint8() else { throw .truncated }
            guard shift <= 28 else { throw .integerOverflow }
            value += Int(byte & 0x7f) << shift
            guard byte & 0x80 != 0 else { return value }
            shift += 7
        }
    }

    mutating func hpackString() throws(HPACKError) -> String {
        guard let first = peek() else { throw .truncated }
        let isHuffman = first & 0x80 != 0
        let length = try hpackInteger(prefixBits: 7)
        guard let raw = take(length) else { throw .truncated }
        let bytes = isHuffman ? try HPACKHuffman.decode(raw) : Array(raw)
        guard let string = String(validating: bytes, as: UTF8.self) else { throw .invalidUTF8 }
        return string
    }
}

enum HPACKEncoding {
    static func appendInteger(_ value: Int, prefixBits: Int, flags: UInt8, to output: inout [UInt8]) {
        let prefixMax = (1 << prefixBits) - 1
        guard value >= prefixMax else {
            output.append(flags | UInt8(truncatingIfNeeded: value))
            return
        }
        output.append(flags | UInt8(truncatingIfNeeded: prefixMax))
        var rest = value - prefixMax
        while rest >= 0x80 {
            output.append(UInt8(truncatingIfNeeded: rest & 0x7f) | 0x80)
            rest >>= 7
        }
        output.append(UInt8(truncatingIfNeeded: rest))
    }

    static func appendString(_ string: String, to output: inout [UInt8]) {
        appendInteger(string.utf8.count, prefixBits: 7, flags: 0, to: &output)
        output.append(contentsOf: string.utf8)
    }
}

struct HPACKDynamicTable {
    private static let entryOverhead = 32

    private var entries: [HeaderField] = []
    private var size = 0
    private(set) var maximumSize: Int

    init(maximumSize: Int) {
        self.maximumSize = maximumSize
    }

    func field(at position: Int) -> HeaderField? {
        entries.indices.contains(position) ? entries[position] : nil
    }

    mutating func insert(_ field: HeaderField) {
        let entrySize = Self.size(of: field)
        evict(toFit: maximumSize - entrySize)
        guard entrySize <= maximumSize else { return }
        entries.insert(field, at: 0)
        size += entrySize
    }

    mutating func resize(to newMaximumSize: Int) {
        maximumSize = newMaximumSize
        evict(toFit: newMaximumSize)
    }

    private mutating func evict(toFit limit: Int) {
        while size > limit, let oldest = entries.popLast() {
            size -= Self.size(of: oldest)
        }
    }

    private static func size(of field: HeaderField) -> Int {
        field.name.utf8.count + field.value.utf8.count + entryOverhead
    }
}

struct HPACKDecoder {
    static let defaultTableSize = 4_096
    static let defaultHeaderListSize = 65_536

    private var table: HPACKDynamicTable
    private let tableSizeLimit: Int
    private let headerListSizeLimit: Int

    init(tableSizeLimit: Int = defaultTableSize, headerListSizeLimit: Int = defaultHeaderListSize) {
        table = HPACKDynamicTable(maximumSize: tableSizeLimit)
        self.tableSizeLimit = tableSizeLimit
        self.headerListSizeLimit = headerListSizeLimit
    }

    mutating func decode(_ block: [UInt8]) throws(HPACKError) -> [HeaderField] {
        var reader = ByteReader(block)
        var fields: [HeaderField] = []
        var listSize = 0
        while let first = reader.peek() {
            let field: HeaderField
            if first & 0x80 != 0 {
                field = try indexedField(try reader.hpackInteger(prefixBits: 7))
            } else if first & 0x40 != 0 {
                field = try literalField(from: &reader, prefixBits: 6)
                table.insert(field)
            } else if first & 0x20 != 0 {
                guard fields.isEmpty else { throw .invalidTableSizeUpdate }
                let newSize = try reader.hpackInteger(prefixBits: 5)
                guard newSize <= tableSizeLimit else { throw .invalidTableSizeUpdate }
                table.resize(to: newSize)
                continue
            } else {
                field = try literalField(from: &reader, prefixBits: 4)
            }
            listSize += field.name.utf8.count + field.value.utf8.count + 32
            guard listSize <= headerListSizeLimit else { throw .headerListTooLarge }
            fields.append(field)
        }
        return fields
    }

    private func indexedField(_ index: Int) throws(HPACKError) -> HeaderField {
        let staticCount = HPACKStaticTable.fields.count
        if (1...staticCount).contains(index) { return HPACKStaticTable.fields[index - 1] }
        guard index > staticCount, let field = table.field(at: index - staticCount - 1) else { throw .invalidIndex }
        return field
    }

    private func literalField(from reader: inout ByteReader, prefixBits: Int) throws(HPACKError) -> HeaderField {
        let nameIndex = try reader.hpackInteger(prefixBits: prefixBits)
        let name = nameIndex == 0 ? try reader.hpackString() : try indexedField(nameIndex).name
        return HeaderField(name, try reader.hpackString())
    }
}

enum HPACKEncoder {
    static func encode(_ fields: [HeaderField]) -> [UInt8] {
        var block: [UInt8] = []
        for field in fields {
            block.append(0x00)
            HPACKEncoding.appendString(field.name, to: &block)
            HPACKEncoding.appendString(field.value, to: &block)
        }
        return block
    }
}
