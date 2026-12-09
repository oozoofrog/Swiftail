import Foundation
import SwiftailBase
import SwiftailControl
import SwiftailEngine
import SwiftailMagicsock

public enum NodeState: Sendable, Equatable {
    case starting
    case needsLogin(URL)
    case needsMachineAuth
    case running

    var logName: String {
        switch self {
        case .starting: "starting"
        case .needsLogin: "needsLogin"
        case .needsMachineAuth: "needsMachineAuth"
        case .running: "running"
        }
    }
}

public enum NodeEvent: Sendable, Equatable {
    case stateChanged(NodeState)
    case peerPathChanged(fqdn: String, path: PeerPath?)
    case tailnetLockChanged(TailnetLockStatus)
    case statusChanged
}

public struct NodeStatus: Sendable, Equatable {
    public var state: NodeState
    public var addresses: [IPAddress]
    public var fqdn: String?
    public var stableID: String?
    public var certDomains: [String]
    public var peerCount: Int
    public var networkSettings: TunnelNetworkSettings?
    public var tailnetLock: TailnetLockStatus

    public init(
        state: NodeState,
        addresses: [IPAddress] = [],
        fqdn: String? = nil,
        stableID: String? = nil,
        certDomains: [String] = [],
        peerCount: Int = 0,
        networkSettings: TunnelNetworkSettings? = nil,
        tailnetLock: TailnetLockStatus = TailnetLockStatus()
    ) {
        self.state = state
        self.addresses = addresses
        self.fqdn = fqdn
        self.stableID = stableID
        self.certDomains = certDomains
        self.peerCount = peerCount
        self.networkSettings = networkSettings
        self.tailnetLock = tailnetLock
    }

    init(state: NodeState, netmap: Netmap?, networkSettings: TunnelNetworkSettings?) {
        self.state = state
        addresses = netmap?.selfNode.addresses.filter(\.isSingleAddress).map(\.address) ?? []
        fqdn = netmap?.trimmedSelfName
        stableID = netmap.flatMap { $0.selfNode.stableID.isEmpty ? nil : $0.selfNode.stableID }
        certDomains = netmap?.dnsConfig?.certDomains ?? []
        peerCount = netmap?.peers.count ?? 0
        self.networkSettings = networkSettings
        tailnetLock = netmap?.tailnetLock ?? TailnetLockStatus()
    }
}

struct NodeStateMachine: Sendable, Equatable {
    private(set) var state: NodeState = .starting
    private var loginURL: URL?
    private var hasNetmap = false
    private var machineAuthorized = false
    private var hasConnected = false

    mutating func loginRequired(_ url: URL) -> NodeState? {
        loginURL = url
        return reevaluate()
    }

    mutating func registered() -> NodeState? {
        loginURL = nil
        return reevaluate()
    }

    mutating func receivedNetmap(machineAuthorized: Bool) -> NodeState? {
        hasNetmap = true
        self.machineAuthorized = machineAuthorized
        return reevaluate()
    }

    mutating func connected() -> NodeState? {
        hasConnected = true
        return reevaluate()
    }

    private mutating func reevaluate() -> NodeState? {
        let next: NodeState =
            if let loginURL { .needsLogin(loginURL) }
            else if !hasNetmap { .starting }
            else if !machineAuthorized { .needsMachineAuth }
            else if state == .running || hasConnected { .running }
            else { .starting }
        guard next != state else { return nil }
        state = next
        return next
    }
}
