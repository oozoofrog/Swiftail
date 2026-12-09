import Foundation
import Swiftail
import SwiftailIO

public struct PairedPeer: Sendable, Equatable {
    public let peer: PeerIdentity
    public let deviceName: String
    public let pairedAt: Date
}

struct PairedPeerList: Sendable, Equatable {
    static let limit = 256
    static let version = 1

    private(set) var peers: [PairedPeer] = []

    init() {}

    func peer(withStableID stableID: String) -> PairedPeer? {
        peers.first { $0.peer.stableID == stableID }
    }

    mutating func insert(_ peer: PairedPeer) -> Bool {
        if let index = peers.firstIndex(where: { $0.peer.stableID == peer.peer.stableID }) {
            peers[index] = peer
            return true
        }
        guard peers.count < Self.limit else { return false }
        peers.append(peer)
        return true
    }

    mutating func remove(stableID: String) -> Bool {
        guard let index = peers.firstIndex(where: { $0.peer.stableID == stableID }) else { return false }
        peers.remove(at: index)
        return true
    }

    private struct File: Codable {
        var version: Int
        var peers: [Record]
    }

    private struct Record: Codable {
        var stableID: String
        var name: String
        var computedName: String
        var loginName: String
        var deviceName: String
        var pairedAt: Date
    }

    init?(fileContents: Data) {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .secondsSince1970
        guard let file = try? decoder.decode(File.self, from: fileContents), file.version == Self.version,
              file.peers.count <= Self.limit, file.peers.allSatisfy({ !$0.stableID.isEmpty }),
              Set(file.peers.map(\.stableID)).count == file.peers.count
        else { return nil }
        peers = file.peers.map { record in
            PairedPeer(
                peer: PeerIdentity(
                    stableID: record.stableID, name: record.name, computedName: record.computedName,
                    loginName: record.loginName),
                deviceName: record.deviceName, pairedAt: record.pairedAt)
        }
    }

    var fileContents: Data? {
        let records = peers.map { peer in
            Record(
                stableID: peer.peer.stableID, name: peer.peer.name, computedName: peer.peer.computedName,
                loginName: peer.peer.loginName, deviceName: peer.deviceName, pairedAt: peer.pairedAt)
        }
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .secondsSince1970
        encoder.outputFormatting = .sortedKeys
        return try? encoder.encode(File(version: Self.version, peers: records))
    }
}

struct PairedPeerFile: Sendable {
    static let name = "paired-peers.json"
    static let maximumLength = 1 << 20

    let directory: URL

    static func isPrivateDirectory(mode: mode_t, owner: uid_t, currentUser: uid_t) -> Bool {
        PrivateFileIO.directoryProblem(mode: mode, owner: owner, currentUser: currentUser) == nil
    }

    var hasPrivateDirectory: Bool {
        var status = stat()
        return stat(directory.path(percentEncoded: false), &status) == 0
            && Self.isPrivateDirectory(mode: status.st_mode, owner: status.st_uid, currentUser: geteuid())
    }

    func load() throws(PairingError) -> PairedPeerList {
        guard let result = try? PrivateFileIO.read(at: directory.appending(path: Self.name), limit: Self.maximumLength) else {
            throw .storeUnreadable
        }
        switch result {
        case .missing:
            return PairedPeerList()
        case .tooLarge:
            throw .storeUnreadable
        case .contents(let bytes):
            guard let list = PairedPeerList(fileContents: Data(bytes)) else { throw .storeUnreadable }
            return list
        }
    }

    func save(_ list: PairedPeerList) throws(PairingError) {
        guard let contents = list.fileContents,
              (try? PrivateFileIO.write(
                  contents, to: directory.appending(path: Self.name), createDirectory: true, protectOnIOS: false)) != nil
        else { throw .storeWriteFailed }
    }
}