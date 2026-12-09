import CryptoKit
import Foundation
import Testing

import SwiftailBase
@testable import SwiftailControl
@testable import SwiftailTKA

enum LockTesting {
    static let disablementSecret = [UInt8](repeating: 0xa5, count: 32)
    static let disablementValue = [UInt8](hex: "c3fea8a0d70ede2555990ca60d70a8a03cbe627d2c9f3cb0e2ba7093d0884e2f") ?? []

    struct Signer: Sendable {
        let key = Curve25519.Signing.PrivateKey()

        var keyID: [UInt8] { Array(key.publicKey.rawRepresentation) }
        var trusted: TrustedKey { TrustedKey(kind: 1, votes: 1, publicKey: keyID) }

        func signed(_ aum: AUM) throws -> AUM {
            var signed = aum
            signed.signatures.append(AUMSignature(keyID: keyID, signature: Array(try key.signature(for: aum.signatureHash))))
            return signed
        }

        func signature(for nodeKey: NodePublicKey, rotationKey: Curve25519.Signing.PublicKey? = nil) throws -> [UInt8] {
            var signature = NodeKeySignature(
                kind: NodeKeySignature.Kind.direct, publicKey: nodeKey.binaryForm, keyID: keyID,
                wrappingPublicKey: rotationKey.map { Array($0.rawRepresentation) } ?? []
            )
            try signature.sign(with: key)
            return signature.serialized()
        }
    }

    static func checkpoint(trusting signers: [Signer], signedBy signer: Signer) throws -> AUM {
        let state = AuthorityState(disablementValues: [disablementValue], keys: signers.map(\.trusted), stateID1: 1, stateID2: 2)
        return try signer.signed(AUM(messageKind: AUM.Kind.checkpoint, prevAUMHash: nil, state: state))
    }

    static func addKey(_ added: Signer, after parent: AUMHash, signedBy signer: Signer) throws -> AUM {
        try signer.signed(AUM(messageKind: AUM.Kind.addKey, prevAUMHash: parent.bytes, key: added.trusted))
    }

    static func removeKey(_ removed: Signer, after parent: AUMHash, signedBy signer: Signer) throws -> AUM {
        try signer.signed(AUM(messageKind: AUM.Kind.removeKey, prevAUMHash: parent.bytes, keyID: removed.keyID))
    }

    static func rotation(
        to nodeKey: NodePublicKey, nesting previous: [UInt8], by rotationKey: Curve25519.Signing.PrivateKey
    ) throws -> [UInt8] {
        var signature = NodeKeySignature(
            kind: NodeKeySignature.Kind.rotation, publicKey: nodeKey.binaryForm,
            nested: try NodeKeySignature(decoding: previous)
        )
        try signature.sign(with: rotationKey)
        return signature.serialized()
    }

    static func newNodeKey() -> NodePublicKey { NodePublicKey(Curve25519.KeyAgreement.PrivateKey().publicKey) }

    static let capability = #""CapMap":{"https://tailscale.com/cap/tailnet-lock":null}"#

    static func peerJSON(_ id: Int64, key: NodePublicKey, signature: [UInt8] = [], apiOnly: Bool = false) -> String {
        let extra = apiOnly ? #","UnsignedPeerAPIOnly":true"# : ""
        return SwiftailControlTests.peerJSON(id, #","Key":"\#(key)"\#(signatureField(signature))\#(extra)"#)
    }

    static func selfJSON(key: NodePublicKey, signature: [UInt8] = [], hasCapability: Bool = true, _ extra: String = "") -> String {
        let fields = #"{"ID":1,"Name":"rd-mac-1a2b3c4d.tail0001.ts.net.","User":100,"Addresses":["100.64.0.1/32"],"MachineAuthorized":true"#
        return fields + #","Key":"\#(key)"\#(signatureField(signature))\#(hasCapability ? "," + capability : "")\#(extra)}"#
    }

    static func mapJSON(selfNode: String? = nil, peers: [String]? = nil, lock: String? = nil, _ extra: String = "") -> String {
        var fields: [String] = []
        if let selfNode { fields.append(#""Node":\#(selfNode)"#) }
        if let peers { fields.append(#""Peers":[\#(peers.joined(separator: ","))]"#) }
        if let lock { fields.append(lock) }
        if !extra.isEmpty { fields.append(extra) }
        return "{" + fields.joined(separator: ",") + "}"
    }

    static func tkaInfo(head: AUMHash) -> String { #""TKAInfo":{"Head":"\#(head.text)"}"# }
    static let tkaDisabled = #""TKAInfo":{"Disabled":true}"#

    private static func signatureField(_ signature: [UInt8]) -> String {
        signature.isEmpty ? "" : #","KeySignature":"\#(Data(signature).base64EncodedString())""#
    }
}

struct GoPeerSetFile: Decodable {
    struct Authority: Decodable {
        let name: String
        let aums: [String]
    }

    struct PeerSet: Decodable, CustomTestStringConvertible {
        struct Peer: Decodable {
            let nodeKey: String
            let signature: String?
            let unsignedPeerAPIOnly: Bool
        }

        let name: String
        let authority: String
        let peers: [Peer]
        let kept: [String]

        var testDescription: String { name }
    }

    let authorities: [Authority]
    let peerSets: [PeerSet]

    static func load() throws -> GoPeerSetFile {
        let url = try #require(Bundle.module.url(forResource: "tka-peer-sets", withExtension: "json", subdirectory: "Fixtures"))
        return try JSONDecoder().decode(GoPeerSetFile.self, from: Data(contentsOf: url))
    }

    func authority(named name: String) throws -> SwiftailTKA.Authority {
        let aums = try #require(authorities.first { $0.name == name }, "\(name)").aums.map {
            try AUM(decoding: try #require([UInt8](hex: $0)))
        }
        var authority = try SwiftailTKA.Authority(bootstrappingWith: try #require(aums.first))
        if aums.count > 1 { try authority.inform(Array(aums.dropFirst())) }
        return authority
    }
}
