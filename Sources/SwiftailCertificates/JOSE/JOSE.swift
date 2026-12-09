import CryptoKit
import Foundation
import SwiftailBase

typealias Base64URL = SwiftailBase.Base64URL

struct JWK: Sendable, Equatable {
    let x: [UInt8]
    let y: [UInt8]

    init(_ publicKey: P256.Signing.PublicKey) {
        let point = publicKey.x963Representation.dropFirst()
        x = Array(point.prefix(32))
        y = Array(point.dropFirst(32))
    }

    var canonicalJSON: String {
        #"{"crv":"P-256","kty":"EC","x":""# + Base64URL.encode(x) + #"","y":""# + Base64URL.encode(y) + #""}"#
    }

    var thumbprint: String {
        Base64URL.encode(SHA256.hash(data: Array(canonicalJSON.utf8)))
    }
}

struct SigningFailure: Error, Sendable, Equatable {}

struct JWS: Sendable, Equatable {
    enum KeyReference: Sendable, Equatable {
        case publicKey
        case accountURL(String)
    }

    let protected: String
    let payload: String
    let signature: String

    init(
        payload: [UInt8],
        url: String,
        nonce: String,
        keyReference: KeyReference,
        signedWith key: P256.Signing.PrivateKey
    ) throws(SigningFailure) {
        protected = Base64URL.encode(Self.protectedHeader(url: url, nonce: nonce, keyReference: keyReference, publicKey: key.publicKey).utf8)
        self.payload = Base64URL.encode(payload)
        do {
            let signingInput = Array((protected + "." + self.payload).utf8)
            signature = Base64URL.encode(try key.signature(for: signingInput).rawRepresentation)
        } catch {
            throw SigningFailure()
        }
    }

    var flattenedJSON: [UInt8] {
        Array(#"{"protected":"\#(protected)","payload":"\#(payload)","signature":"\#(signature)"}"#.utf8)
    }

    private static func protectedHeader(url: String, nonce: String, keyReference: KeyReference, publicKey: P256.Signing.PublicKey) -> String {
        let key = switch keyReference {
        case .publicKey: #""jwk":"# + JWK(publicKey).canonicalJSON
        case .accountURL(let accountURL): #""kid":"# + JSONString.quoted(accountURL)
        }
        return #"{"alg":"ES256","# + key + #","nonce":"# + JSONString.quoted(nonce) + #","url":"# + JSONString.quoted(url) + "}"
    }
}

struct KeyAuthorization: Sendable, Equatable {
    let value: String

    init(token: String, accountKey: JWK) {
        value = token + "." + accountKey.thumbprint
    }

    var dns01TXTValue: String {
        Base64URL.encode(SHA256.hash(data: Array(value.utf8)))
    }
}