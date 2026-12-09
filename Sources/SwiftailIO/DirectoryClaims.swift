import Foundation
import Synchronization

package final class DirectoryClaims: Sendable {
    package enum ClaimError: Error, Sendable, Equatable {
        case createDirectoryFailed
        case alreadyClaimed
    }

    private let claimed = Mutex<Set<String>>([])

    package init() {}

    package func claim(_ directory: URL) -> String? {
        let key = Self.key(for: directory)
        return claimed.withLock { $0.insert(key).inserted } ? key : nil
    }

    package func claimCreating(_ directory: URL) throws(ClaimError) -> String {
        guard (try? FileManager.default.createDirectory(
            at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700]
        )) != nil else {
            throw .createDirectoryFailed
        }
        guard let key = claim(directory) else { throw .alreadyClaimed }
        return key
    }

    package func release(_ key: String) {
        _ = claimed.withLock { $0.remove(key) }
    }

    package static func key(for directory: URL) -> String {
        let path = directory.standardizedFileURL.resolvingSymlinksInPath().path(percentEncoded: false)
        return path.count > 1 && path.hasSuffix("/") ? String(path.dropLast()) : path
    }
}
