import SwiftailControl
import SwiftailIO

public enum NodeError: Error, Sendable {
    case control(ControlError)
    case invalidConfiguration(String)
    case udpUnavailable(String)
    case stateDirectoryInUse
    case tunnelDeviceClosed(String)

    init(_ error: ControlError) {
        if case let .invalidConfiguration(message) = error {
            self = .invalidConfiguration(message)
        } else {
            self = .control(error)
        }
    }

    init(openingTunnel error: SocketError) {
        if case .invalidDevice = error {
            self = .invalidConfiguration("Not a utun descriptor")
        } else {
            self = .tunnelDeviceClosed(error.message)
        }
    }

    var kind: String {
        switch self {
        case let .control(error): "control(\(error.kind))"
        case .invalidConfiguration: "invalidConfiguration"
        case let .udpUnavailable(message): "udpUnavailable(\(message))"
        case .stateDirectoryInUse: "stateDirectoryInUse"
        case let .tunnelDeviceClosed(message): "tunnelDeviceClosed(\(message))"
        }
    }
}

public enum ConnectionError: Error, Sendable, Equatable {
    case invalidConfiguration(String)
    case notRunning
    case unknownHost
    case addressInUse
    case limitReached
    case refused
    case timedOut
    case reset
    case peerRemoved
    case closed
    case cancelled
    case concurrentUse
}

extension ControlError {
    var kind: String {
        switch self {
        case .invalidConfiguration: "invalidConfiguration"
        case .storage: "storage"
        case .connection: "connection"
        case let .http(status): "http(\(status))"
        case .authKeyRejected: "authKeyRejected"
        case .registrationRejected: "registrationRejected"
        case .nodeKeyExpired: "nodeKeyExpired"
        }
    }
}
