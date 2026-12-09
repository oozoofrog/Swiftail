package enum SocketError: Error, Sendable, Equatable {
    case connectFailed(String)
    case readFailed(String)
    case bindFailed(String)
    case sendFailed(String)
    case invalidDevice(String)

    package var message: String {
        switch self {
        case .connectFailed(let message), .readFailed(let message), .bindFailed(let message),
             .sendFailed(let message), .invalidDevice(let message):
            message
        }
    }
}
