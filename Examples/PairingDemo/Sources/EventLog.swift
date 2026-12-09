import Foundation
import Observation

enum Storage {
    static let root = URL.applicationSupportDirectory
        .appending(path: Bundle.main.bundleIdentifier ?? "PairingDemo", directoryHint: .isDirectory)
    static let nodeState = root.appending(path: "node", directoryHint: .isDirectory)
    static let pairingStore = root.appending(path: "pairing", directoryHint: .isDirectory)
    static let pairedHost = root.appending(path: "paired-host.json")
    static let events = root.appending(path: "events.jsonl")
    static let offerLink = root.appending(path: "offer-link.txt")
}

@MainActor @Observable
final class EventLog {
    enum Source: String, Encodable {
        case app, node, host, joiner
    }

    struct Entry: Identifiable, Encodable {
        let id = UUID()
        let time: Date
        let role: Source
        let event: String
        let result: String

        private enum CodingKeys: String, CodingKey {
            case time, role, event, result
        }
    }

    private(set) var entries: [Entry] = []
    private let encoder: JSONEncoder = {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return encoder
    }()

    func record(_ role: Source, _ event: String, _ result: String) {
        let entry = Entry(time: Date(), role: role, event: event, result: result)
        entries.insert(entry, at: 0)
        guard var line = try? encoder.encode(entry) else { return }
        line.append(0x0A)
        try? FileManager.default.createDirectory(at: Storage.root, withIntermediateDirectories: true)
        if let handle = try? FileHandle(forWritingTo: Storage.events) {
            defer { try? handle.close() }
            _ = try? handle.seekToEnd()
            try? handle.write(contentsOf: line)
        } else {
            try? line.write(to: Storage.events)
        }
    }
}
