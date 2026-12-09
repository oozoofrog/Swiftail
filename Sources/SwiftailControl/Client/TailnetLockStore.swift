import Foundation
import SwiftailCrypto
import SwiftailTKA

struct TailnetLockStore: Sendable {
    static let fileName = "tailnet-lock.cbor"
    static let maximumFileSize = 17 * 1_024 * 1_024
    private static let formatVersion: UInt64 = 1
    private static let digestByteCount = 32

    private let directory: URL

    init(directory: URL) {
        self.directory = directory
    }

    var fileURL: URL { directory.appending(path: Self.fileName, directoryHint: .notDirectory) }

    func load() throws(ControlError) -> Authority? {
        guard let data = try ControlError.readFile(at: fileURL, limit: Self.maximumFileSize, label: "tailnet lock state file") else {
            return nil
        }
        guard data.count > Self.digestByteCount else {
            throw .storage("Tailnet lock state file has an invalid size")
        }
        let body = [UInt8](data.dropLast(Self.digestByteCount))
        guard BLAKE2s.hash(body) == [UInt8](data.suffix(Self.digestByteCount)) else {
            throw .storage("Tailnet lock state file is corrupted (hash)")
        }
        guard case .map(let pairs)? = try? CBOR.decode(body), pairs.map(\.key) == [.unsigned(1), .unsigned(2), .unsigned(3)],
              pairs[0].value == .unsigned(Self.formatVersion),
              case .bytes(let rootBytes) = pairs[1].value, let root = AUMHash(rootBytes),
              case .array(let items) = pairs[2].value
        else { throw .storage("Unknown tailnet lock state file format") }
        do {
            let aums = try items.map { item throws(TKAError) -> AUM in
                guard case .bytes(let bytes) = item else { throw .invalidStructure }
                return try AUM(decoding: bytes)
            }
            return try Authority(opening: aums, bootstrap: root)
        } catch {
            throw .storage("Could not verify the signing authority state in the tailnet lock state file (\(error))")
        }
    }

    func save(_ authority: Authority) throws(ControlError) {
        var writer = CBORWriter()
        writer.map {
            $0.field(1) { $0.unsigned(Self.formatVersion) }
            $0.field(2) { $0.byteString(authority.bootstrap.bytes) }
            $0.field(3) {
                $0.arrayHeader(count: authority.aums.count)
                for aum in authority.aums { $0.byteString(aum.serialized()) }
            }
        }
        try ControlError.writeFile(
            Data(writer.bytes + BLAKE2s.hash(writer.bytes)),
            to: fileURL,
            label: "the tailnet lock state file"
        )
    }

    func remove() throws(ControlError) {
        do {
            try FileManager.default.removeItem(at: fileURL)
        } catch CocoaError.fileNoSuchFile {
            return
        } catch {
            throw .storage("Could not delete the tailnet lock state file (code \((error as NSError).code))")
        }
    }
}

extension ControlClient {
    public static func removeTailnetLockState(inDirectory directory: URL) throws(ControlError) {
        try TailnetLockStore(directory: directory).remove()
    }
}
