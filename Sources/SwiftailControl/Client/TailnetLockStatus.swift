public struct TailnetLockStatus: Sendable, Equatable {
    public enum Mode: Sendable, Equatable {
        case disabled
        case enforcing
        case unverified
    }

    public enum Issue: Sendable, Equatable {
        case acquiringState
        case unreadableStoredState
        case storedStateDiverged
    }

    public struct SigningRequest: Sendable, Equatable {
        public var nodeKey: String
        public var lockKey: String

        public init(nodeKey: String, lockKey: String) {
            self.nodeKey = nodeKey
            self.lockKey = lockKey
        }
    }

    public var mode: Mode
    public var head: String?
    public var filteredPeerCount: Int
    public var signingRequest: SigningRequest?

    public var issue: Issue?

    public var isLockedOut: Bool { signingRequest != nil }

    public init(
        mode: Mode = .disabled, head: String? = nil, filteredPeerCount: Int = 0, signingRequest: SigningRequest? = nil,
        issue: Issue? = nil
    ) {
        self.mode = mode
        self.head = head
        self.filteredPeerCount = filteredPeerCount
        self.signingRequest = signingRequest
        self.issue = issue
    }
}
