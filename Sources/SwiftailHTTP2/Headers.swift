enum HeaderValidation {
    private static let tokenBytes: [Bool] = {
        var table = [Bool](repeating: false, count: 256)
        for byte in "abcdefghijklmnopqrstuvwxyz0123456789!#$%&'*+-.^_`|~".utf8 {
            table[Int(byte)] = true
        }
        return table
    }()

    static func isValid(_ field: HeaderField) -> Bool {
        let nameBytes = field.name.utf8
        guard !nameBytes.isEmpty, nameBytes.allSatisfy({ tokenBytes[Int($0)] }),
              !field.value.utf8.contains(where: { $0 == 0x00 || $0 == 0x0a || $0 == 0x0d })
        else { return false }
        switch field.name {
        case "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade":
            return false
        case "te":
            return field.value == "trailers"
        default:
            return true
        }
    }
}

struct ResponseHead: Equatable {
    var status: Int
    var headers: [HeaderField]
    var contentLength: Int?

    init?(validating fields: [HeaderField]) {
        var status: Int?
        var contentLength: Int?
        var headers: [HeaderField] = []
        for field in fields {
            if field.name.utf8.first == UInt8(ascii: ":") {
                guard field.name == ":status", status == nil, headers.isEmpty,
                      field.value.utf8.count == 3, let code = Self.decimal(field.value)
                else { return nil }
                status = code
                continue
            }
            guard HeaderValidation.isValid(field) else { return nil }
            if field.name == "content-length" {
                guard contentLength == nil, let length = Self.decimal(field.value) else { return nil }
                contentLength = length
            }
            headers.append(field)
        }
        guard let status else { return nil }
        self.status = status
        self.headers = headers
        self.contentLength = contentLength
    }

    private static func decimal(_ value: String) -> Int? {
        guard !value.utf8.isEmpty, value.utf8.allSatisfy({ (UInt8(ascii: "0")...UInt8(ascii: "9")).contains($0) }) else {
            return nil
        }
        return Int(value)
    }
}
