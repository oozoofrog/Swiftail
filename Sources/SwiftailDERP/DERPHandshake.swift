import CryptoKit
import Foundation
import SwiftailCrypto

enum DERPHandshake {
    static let serverKeyMagic: [UInt8] = [0x44, 0x45, 0x52, 0x50, 0xF0, 0x9F, 0x94, 0x91]
    static let maximumServerKeyBody = 1024
    static let nonceSize = 24
    private static let clientInfoJSON = Array(#"{"version":2,"CanAckPings":true}"#.utf8)

    static func upgradeRequest(host: String) throws(DERPError) -> [UInt8] {
        let bytes = Array(host.utf8)
        guard !bytes.isEmpty, !bytes.contains(where: { $0 <= 0x20 || $0 == 0x7F }) else { throw .malformed }
        return Array("GET /derp HTTP/1.1\r\nHost: \(host)\r\nConnection: Upgrade\r\nUpgrade: DERP\r\n\r\n".utf8)
    }

    static func serverPublicKey(from frame: DERPFrame) throws(DERPError) -> [UInt8] {
        guard frame.kind == .serverKey, frame.body.count >= 40, frame.body.starts(with: serverKeyMagic) else {
            throw .handshakeFailed
        }
        return Array(frame.body[8..<40])
    }

    static func clientInfo(
        privateKey: Curve25519.KeyAgreement.PrivateKey, serverKey: [UInt8], nonce: [UInt8]
    ) throws(DERPError) -> (body: [UInt8], sharedKey: [UInt8]) {
        do {
            let sharedKey = try NaClBox.sharedKey(privateKey: Array(privateKey.rawRepresentation), peerPublicKey: serverKey)
            let sealed = try NaClSecretBox.seal(clientInfoJSON, nonce: nonce, key: sharedKey)
            return (Array(privateKey.publicKey.rawRepresentation) + nonce + sealed, sharedKey)
        } catch {
            throw .handshakeFailed
        }
    }

    static func openServerInfo(_ body: [UInt8], sharedKey: [UInt8]) throws(DERPError) {
        guard body.count >= nonceSize else { throw .handshakeFailed }
        let plaintext: [UInt8]
        do {
            plaintext = try NaClSecretBox.open(body[nonceSize...], nonce: Array(body[..<nonceSize]), key: sharedKey)
        } catch {
            throw .handshakeFailed
        }
        struct ServerInfo: Decodable { var version: Int? }
        guard (try? JSONDecoder().decode(ServerInfo.self, from: Data(plaintext))) != nil else { throw .malformed }
    }
}
