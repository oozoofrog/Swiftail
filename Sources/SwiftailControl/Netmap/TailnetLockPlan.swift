import SwiftailTKA

package struct ServerLockState: Sendable, Equatable {
    package var isEnabled = false
    package var head: AUMHash?

    package init(isEnabled: Bool = false, head: AUMHash? = nil) {
        self.isEnabled = isEnabled
        self.head = head
    }

    init(_ info: TKAInfo?) {
        guard let info else { return }
        isEnabled = !info.disabled
        guard !info.head.isEmpty else { return }
        head = AUMHash(text: info.head)
    }
}

enum TailnetLockPlan: Equatable {
    case nothing
    case bootstrap
    case synchronize
    case verifyDisablement

    init(localHead: AUMHash?, hasCapability: Bool, server: ServerLockState) {
        switch (localHead, server.isEnabled) {
        case (nil, true): self = hasCapability ? .bootstrap : .nothing
        case (nil, false): self = .nothing
        case (let head?, true): self = head == server.head ? .nothing : .synchronize
        case (_?, false): self = .verifyDisablement
        }
    }
}

extension Node {
    static let tailnetLockCapability = "https://tailscale.com/cap/tailnet-lock"

    var hasTailnetLockCapability: Bool {
        capMap[Self.tailnetLockCapability] != nil || capabilities.contains(Self.tailnetLockCapability)
    }
}
