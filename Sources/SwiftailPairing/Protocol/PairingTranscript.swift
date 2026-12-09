import CryptoKit
import Foundation
import SwiftailBase

struct PairingEndpoints: Sendable, Equatable {
    var joiner: IPEndpoint
    var host: IPEndpoint

    func isOnTailnet(localAddresses: [IPAddress]) -> Bool {
        localAddresses.contains(where: isLocal) && Self.isTailnetAddress(host.address)
    }

    func isLocal(_ address: IPAddress) -> Bool {
        joiner.address.mappedIPv6Bytes == address.mappedIPv6Bytes
    }

    static func isTailnetAddress(_ address: IPAddress) -> Bool {
        address.unmapped.isTailscaleAddress
    }
}

struct PairingProofTranscript: Sendable, Equatable {
    static let length = 198

    let bytes: [UInt8]
    private let hostCommitment: [UInt8]

    init(
        joinerNonce: [UInt8], hostCommitment: [UInt8], offerHost: String, offerPort: UInt16, deviceName: [UInt8],
        endpoints: PairingEndpoints
    ) {
        self.hostCommitment = hostCommitment
        bytes = PairingTranscript.commitment(toJoinerNonce: joinerNonce) + hostCommitment + joinerNonce
            + SHA256.hash(data: Data(offerHost.utf8)) + offerPort.bigEndianBytes
            + SHA256.hash(data: Data(deviceName))
            + endpoints.joiner.address.mappedIPv6Bytes + endpoints.joiner.port.bigEndianBytes
            + endpoints.host.address.mappedIPv6Bytes + endpoints.host.port.bigEndianBytes
    }

    func proof(secret: [UInt8]) -> [UInt8] {
        authenticate("swiftail-pairing-3 joiner", bytes, secret: secret)
    }

    func opened(with hostNonce: [UInt8]) -> PairingTranscript? {
        guard PairingTranscript.commitment(toHostNonce: hostNonce) == hostCommitment else { return nil }
        return PairingTranscript(bytes: bytes + hostNonce)
    }
}

struct PairingTranscript: Sendable, Equatable {
    static let length = PairingProofTranscript.length + PairingMessage.nonceLength

    let bytes: [UInt8]

    static func commitment(toJoinerNonce nonce: [UInt8]) -> [UInt8] {
        Array(SHA256.hash(data: Data(Array("swiftail-pairing-3 commit joiner".utf8) + nonce)))
    }

    static func commitment(toHostNonce nonce: [UInt8]) -> [UInt8] {
        Array(SHA256.hash(data: Data(Array("swiftail-pairing-3 commit host".utf8) + nonce)))
    }

    fileprivate init(bytes: [UInt8]) {
        self.bytes = bytes
    }

    func accepted(secret: [UInt8]) -> [UInt8] {
        authenticate("swiftail-pairing-3 host", bytes, secret: secret)
    }

    func decisionCode(for body: [UInt8], secret: [UInt8]) -> [UInt8] {
        authenticate("swiftail-pairing-3 decision", bytes + body, secret: secret)
    }

    func confirmationCode(secret: [UInt8]) -> String {
        let code = authenticate("swiftail-pairing-3 sas", bytes, secret: secret)
        let number = code.bigEndianUInt32(at: 0) % 1_000_000
        let digits = String(number)
        return String(repeating: "0", count: 6 - digits.count) + digits
    }
}

private func authenticate(_ label: String, _ message: [UInt8], secret: [UInt8]) -> [UInt8] {
    Array(HMAC<SHA256>.authenticationCode(for: Array(label.utf8) + message, using: SymmetricKey(data: secret)))
}
