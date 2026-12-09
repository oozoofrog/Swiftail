import CryptoKit
import Foundation

extension P256.Signing.PrivateKey {
    init(pemFile input: [UInt8], maximumByteCount: Int) throws(PEMError) {
        let blocks = try PEM.decode(input, maximumByteCount: maximumByteCount)
        guard blocks.count == 1, let block = blocks.first else { throw .wrongBlockCount }
        guard block.label == .privateKey || block.label == .ecPrivateKey else { throw .unexpectedLabel }
        do {
            try self.init(derRepresentation: block.der)
        } catch {
            throw .malformed
        }
    }
}

enum PEMLabel: String, Sendable, CaseIterable {
    case certificate = "CERTIFICATE"
    case privateKey = "PRIVATE KEY"
    case ecPrivateKey = "EC PRIVATE KEY"
}

struct PEMBlock: Sendable, Equatable {
    var label: PEMLabel
    var der: [UInt8]
}

enum PEMError: Error, Sendable, Equatable {
    case tooLarge
    case malformed
    case unexpectedLabel
    case wrongBlockCount
}

enum PEM {
    static let maximumChainLength = 5

    static func encode(_ block: PEMBlock) -> String {
        let body = Data(block.der).base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return "-----BEGIN \(block.label.rawValue)-----\n"
            + (body.isEmpty ? "" : body + "\n")
            + "-----END \(block.label.rawValue)-----\n"
    }

    static func decode(_ input: [UInt8], maximumByteCount: Int) throws(PEMError) -> [PEMBlock] {
        guard input.count <= maximumByteCount else { throw .tooLarge }
        var blocks: [PEMBlock] = []
        var open: (label: PEMLabel, base64: [UInt8])?
        for rawLine in input.split(omittingEmptySubsequences: false, whereSeparator: { $0 == cr || $0 == lf }) {
            let end = rawLine.lastIndex(where: { !isLinearWhitespace($0) }).map(rawLine.index(after:)) ?? rawLine.startIndex
            let line = rawLine[..<end]
            guard !line.isEmpty else {
                continue
            }
            if let current = open {
                if let label = try boundaryLabel(line, prefix: endPrefix) {
                    guard label == current.label else { throw .malformed }
                    blocks.append(PEMBlock(label: label, der: try decodeBody(current.base64)))
                    open = nil
                } else {
                    guard line.allSatisfy(isBase64Character) else { throw .malformed }
                    open?.base64.append(contentsOf: line)
                }
            } else {
                guard let label = try boundaryLabel(line, prefix: beginPrefix) else { throw .malformed }
                open = (label, [])
            }
        }
        guard open == nil else { throw .malformed }
        return blocks
    }

    static func certificateChain(from input: [UInt8], maximumByteCount: Int) throws(PEMError) -> [[UInt8]] {
        let blocks = try decode(input, maximumByteCount: maximumByteCount)
        guard blocks.allSatisfy({ $0.label == .certificate }) else { throw .unexpectedLabel }
        guard (1...maximumChainLength).contains(blocks.count) else { throw .wrongBlockCount }
        return blocks.map(\.der)
    }

    private static let cr = UInt8(ascii: "\r")
    private static let lf = UInt8(ascii: "\n")
    private static let beginPrefix = Array("-----BEGIN ".utf8)
    private static let endPrefix = Array("-----END ".utf8)
    private static let boundarySuffix = Array("-----".utf8)

    private static func boundaryLabel(_ line: some Collection<UInt8>, prefix: [UInt8]) throws(PEMError) -> PEMLabel? {
        guard line.starts(with: prefix) else { return nil }
        let rest = Array(line.dropFirst(prefix.count))
        guard rest.count > boundarySuffix.count, rest.suffix(boundarySuffix.count).elementsEqual(boundarySuffix) else {
            throw .malformed
        }
        let name = String(decoding: rest.dropLast(boundarySuffix.count), as: UTF8.self)
        guard let label = PEMLabel(rawValue: name) else { throw .unexpectedLabel }
        return label
    }

    private static func decodeBody(_ base64: [UInt8]) throws(PEMError) -> [UInt8] {
        let padding = base64.reversed().prefix(while: { $0 == UInt8(ascii: "=") }).count
        guard padding <= 2, !base64.dropLast(padding).contains(UInt8(ascii: "=")),
              let data = Data(base64Encoded: Data(base64)), !data.isEmpty
        else { throw .malformed }
        return Array(data)
    }

    private static func isLinearWhitespace(_ byte: UInt8) -> Bool {
        byte == UInt8(ascii: " ") || byte == UInt8(ascii: "\t")
    }

    private static func isBase64Character(_ byte: UInt8) -> Bool {
        switch byte {
        case UInt8(ascii: "A")...UInt8(ascii: "Z"), UInt8(ascii: "a")...UInt8(ascii: "z"),
             UInt8(ascii: "0")...UInt8(ascii: "9"), UInt8(ascii: "+"), UInt8(ascii: "/"), UInt8(ascii: "="):
            true
        default:
            false
        }
    }
}
