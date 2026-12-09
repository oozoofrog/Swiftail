import Foundation
import SwiftailControl
import SwiftailIO

final class StateDirectoryClaims: Sendable {
    static let shared = StateDirectoryClaims()

    private let inner = DirectoryClaims()

    func claim(_ directory: URL) -> String? { inner.claim(directory) }

    func claimCreating(_ directory: URL) throws(NodeError) -> String {
        do {
            return try inner.claimCreating(directory)
        } catch {
            switch error {
            case .createDirectoryFailed: throw .control(.storage("Could not create the state directory"))
            case .alreadyClaimed: throw .stateDirectoryInUse
            }
        }
    }

    func release(_ key: String) { inner.release(key) }
    static func key(for directory: URL) -> String { DirectoryClaims.key(for: directory) }
}

extension TailnetNode {
    public static func hasSavedIdentity(in stateDirectory: URL) throws(NodeError) -> Bool {
        guard stateDirectory.isFileURL else { throw .invalidConfiguration("State directory must be a file URL") }
        do throws(ControlError) {
            return try NodeIdentityStore(directory: stateDirectory).load()?.nodeKey != nil
        } catch {
            throw NodeError(error)
        }
    }

    public func logOut() async throws(NodeError) {
        let claim = try StateDirectoryClaims.shared.claimCreating(configuration.stateDirectory)
        defer { StateDirectoryClaims.shared.release(claim) }

        let control = await makeControlClient(ephemeral: false)
        do throws(ControlError) {
            try await control.logOut()
        } catch {
            Self.log.error("Logout failed")
            throw NodeError(error)
        }
        Self.log.info("Logout completed")
    }

    func makeControlClient(ephemeral: Bool) async -> ControlClient {
        let control = ControlClient(
            configuration: .init(
                serverURL: configuration.controlURL,
                hostname: configuration.hostname,
                authKey: configuration.authKey,
                ephemeral: ephemeral
            ),
            identityStore: identityStore
        )
        if let defaultInterface { await control.setNetworkInterface(defaultInterface) }
        return control
    }
}
