import SwiftailBase
import SwiftailEngine

struct PeerDirectory: Sendable, Equatable {
    struct Entry: Sendable, Equatable {
        var key: NodePublicKey
        var name: String
    }

    private(set) var entries: [Entry] = []

    init() {}

    init(peers: [EnginePeer]) {
        entries = peers.map { Entry(key: $0.key, name: $0.name.removingSuffix(".")) }
    }

    func name(of key: NodePublicKey) -> String? {
        entries.first { $0.key == key }.map(\.name).flatMap { $0.isEmpty ? nil : $0 }
    }

    func key(named fqdn: String) -> NodePublicKey? {
        let wanted = Self.comparable(fqdn)
        guard !wanted.isEmpty else { return nil }
        return entries.first { Self.comparable($0.name) == wanted }?.key
    }

    func keepingNames(of other: PeerDirectory) -> PeerDirectory {
        let present = Set(entries.map(\.key))
        var merged = self
        merged.entries += other.entries.filter { !present.contains($0.key) }
        return merged
    }

    private static func comparable(_ name: String) -> [UInt8] {
        Array(name.removingSuffix(".").utf8.map(\.asciiLowercased))
    }
}
