enum HPACKStaticTable {
    static let fields: [HeaderField] = [
        HeaderField(":authority", ""),
        HeaderField(":method", "GET"),
        HeaderField(":method", "POST"),
        HeaderField(":path", "/"),
        HeaderField(":path", "/index.html"),
        HeaderField(":scheme", "http"),
        HeaderField(":scheme", "https"),
        HeaderField(":status", "200"),
        HeaderField(":status", "204"),
        HeaderField(":status", "206"),
        HeaderField(":status", "304"),
        HeaderField(":status", "400"),
        HeaderField(":status", "404"),
        HeaderField(":status", "500"),
        HeaderField("accept-charset", ""),
        HeaderField("accept-encoding", "gzip, deflate"),
    ] + [
        "accept-language", "accept-ranges", "accept", "access-control-allow-origin", "age", "allow",
        "authorization", "cache-control", "content-disposition", "content-encoding", "content-language",
        "content-length", "content-location", "content-range", "content-type", "cookie", "date", "etag",
        "expect", "expires", "from", "host", "if-match", "if-modified-since", "if-none-match", "if-range",
        "if-unmodified-since", "last-modified", "link", "location", "max-forwards", "proxy-authenticate",
        "proxy-authorization", "range", "referer", "refresh", "retry-after", "server", "set-cookie",
        "strict-transport-security", "transfer-encoding", "user-agent", "vary", "via", "www-authenticate",
    ].map { HeaderField($0, "") }
}

enum HPACKHuffmanTable {
    static let endOfString = 256

    struct Code {
        let bits: UInt32
        let bitCount: UInt8

        init(_ bits: UInt32, _ bitCount: UInt8) {
            self.bits = bits
            self.bitCount = bitCount
        }
    }

    private static let bitLengths: [UInt8] = [
        13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
        28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
         6, 10, 10, 12, 13,  6,  8, 11, 10, 10,  8, 11,  8,  6,  6,  6,
         5,  5,  5,  6,  6,  6,  6,  6,  6,  6,  7,  8, 15,  6, 12, 10,
        13,  6,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,
         7,  7,  7,  7,  7,  7,  7,  7,  8,  7,  8, 13, 19, 13, 14,  6,
        15,  5,  6,  5,  6,  5,  6,  6,  6,  5,  7,  7,  6,  6,  6,  5,
         6,  7,  6,  5,  5,  6,  7,  7,  7,  7,  7, 15, 11, 14, 13, 28,
        20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
        24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
        22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
        21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
        26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
        19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
        20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
        26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
        30,
    ]

    static let codes: [Code] = {
        var result = [Code](repeating: Code(0, 0), count: bitLengths.count)
        let ordered = bitLengths.enumerated().sorted {
            $0.element != $1.element ? $0.element < $1.element : $0.offset < $1.offset
        }
        var code: UInt32 = 0
        var previousLength = 0
        for (symbol, length) in ordered {
            code <<= Int(length) - previousLength
            result[symbol] = Code(code, length)
            code += 1
            previousLength = Int(length)
        }
        return result
    }()
}

enum HPACKHuffman {
    private struct Node {
        var children: [Int?] = [nil, nil]
        var symbol: Int?
    }

    private static let tree: [Node] = {
        var nodes = [Node()]
        for (symbol, code) in HPACKHuffmanTable.codes.enumerated() {
            var current = 0
            for shift in stride(from: Int(code.bitCount) - 1, through: 0, by: -1) {
                let bit = Int(code.bits >> UInt32(shift) & 1)
                if let next = nodes[current].children[bit] {
                    current = next
                } else {
                    nodes.append(Node())
                    nodes[current].children[bit] = nodes.count - 1
                    current = nodes.count - 1
                }
            }
            nodes[current].symbol = symbol
        }
        return nodes
    }()

    static func decode(_ input: ArraySlice<UInt8>) throws(HPACKError) -> [UInt8] {
        var output: [UInt8] = []
        var current = 0
        var pendingBits = 0
        var pendingAreAllOnes = true
        for byte in input {
            for shift in stride(from: 7, through: 0, by: -1) {
                let bit = Int(byte >> UInt8(shift) & 1)
                guard let next = tree[current].children[bit] else { throw .invalidHuffman }
                pendingBits += 1
                pendingAreAllOnes = pendingAreAllOnes && bit == 1
                guard let symbol = tree[next].symbol else {
                    current = next
                    continue
                }
                guard symbol != HPACKHuffmanTable.endOfString else { throw .invalidHuffman }
                output.append(UInt8(truncatingIfNeeded: symbol))
                current = 0
                pendingBits = 0
                pendingAreAllOnes = true
            }
        }
        guard pendingBits <= 7, pendingAreAllOnes else { throw .invalidHuffman }
        return output
    }
}
