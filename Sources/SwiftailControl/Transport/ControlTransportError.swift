public enum ControlTransportError: Error, Sendable, Equatable {
    case malformed
    case upgradeRejected(status: Int)
    case handshakeFailed
    case authenticationFailed
    case messageTooLarge
    case closed
}
