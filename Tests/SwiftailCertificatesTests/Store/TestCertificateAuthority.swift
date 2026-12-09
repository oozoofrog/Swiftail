import CryptoKit
import Foundation

@testable import SwiftailCertificates

struct TestCertificateAuthority {
    let key: P256.Signing.PrivateKey
    let commonName: String
    let certificate: [UInt8]

    static func root(_ commonName: String, from notBefore: Date, to notAfter: Date) -> Self {
        let key = P256.Signing.PrivateKey()
        let der = X509.certificate(
            subject: commonName, subjectKey: key.publicKey, issuer: commonName, issuerKey: key,
            notBefore: notBefore, notAfter: notAfter, extensions: X509.caExtensions(key.publicKey, issuerKey: key.publicKey)
        )
        return Self(key: key, commonName: commonName, certificate: der)
    }

    func intermediate(_ commonName: String, from notBefore: Date, to notAfter: Date) -> Self {
        let child = P256.Signing.PrivateKey()
        let der = X509.certificate(
            subject: commonName, subjectKey: child.publicKey, issuer: self.commonName, issuerKey: key,
            notBefore: notBefore, notAfter: notAfter, extensions: X509.caExtensions(child.publicKey, issuerKey: key.publicKey)
        )
        return Self(key: child, commonName: commonName, certificate: der)
    }

    func leaf(_ dnsName: String, publicKey: P256.Signing.PublicKey, from notBefore: Date, to notAfter: Date) -> [UInt8] {
        X509.certificate(
            subject: dnsName, subjectKey: publicKey, issuer: commonName, issuerKey: key,
            notBefore: notBefore, notAfter: notAfter,
            extensions: X509.leafExtensions(dnsName, publicKey: publicKey, issuerKey: key.publicKey)
        )
    }
}

func pemChain(_ certificates: [[UInt8]]) -> [UInt8] {
    Array(certificates.map { PEM.encode(PEMBlock(label: .certificate, der: $0)) }.joined().utf8)
}

private enum X509 {
    static func certificate(
        subject: String, subjectKey: P256.Signing.PublicKey, issuer: String, issuerKey: P256.Signing.PrivateKey,
        notBefore: Date, notAfter: Date, extensions: [[UInt8]]
    ) -> [UInt8] {
        let tbs = sequence(
            explicit(0, integer([2])),
            integer(Array(SHA256.hash(data: Array((subject + issuer).utf8) + subjectKey.rawRepresentation).prefix(16))),
            ecdsaWithSHA256,
            name(issuer),
            sequence(time(notBefore), time(notAfter)),
            name(subject),
            Array(subjectKey.derRepresentation),
            explicit(3, sequence(extensions))
        )
        let signature = (try? issuerKey.signature(for: tbs))?.derRepresentation ?? Data()
        return sequence(tbs, ecdsaWithSHA256, bitString(Array(signature)))
    }

    static func caExtensions(_ subjectKey: P256.Signing.PublicKey, issuerKey: P256.Signing.PublicKey) -> [[UInt8]] {
        [
            ext(oid(2, 5, 29, 19), critical: true, sequence(tlv(0x01, [0xFF]))),
            ext(oid(2, 5, 29, 15), critical: true, tlv(0x03, [0x01, 0x06])),
            ext(oid(2, 5, 29, 14), critical: false, tlv(0x04, keyIdentifier(subjectKey))),
            authorityKeyIdentifier(issuerKey),
        ]
    }

    static func leafExtensions(
        _ dnsName: String, publicKey: P256.Signing.PublicKey, issuerKey: P256.Signing.PublicKey
    ) -> [[UInt8]] {
        [
            ext(oid(2, 5, 29, 15), critical: true, tlv(0x03, [0x07, 0x80])),
            ext(oid(2, 5, 29, 37), critical: false, sequence(oid(1, 3, 6, 1, 5, 5, 7, 3, 1))),
            ext(oid(2, 5, 29, 17), critical: false, sequence(tlv(0x82, Array(dnsName.utf8)))),
            ext(oid(2, 5, 29, 14), critical: false, tlv(0x04, keyIdentifier(publicKey))),
            authorityKeyIdentifier(issuerKey),
        ]
    }

    static let ecdsaWithSHA256 = sequence(oid(1, 2, 840, 10045, 4, 3, 2))

    static func name(_ commonName: String) -> [UInt8] {
        sequence(tlv(0x31, sequence(oid(2, 5, 4, 3), tlv(0x0C, Array(commonName.utf8)))))
    }

    static func time(_ date: Date) -> [UInt8] {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC") ?? .gmt
        let parts = calendar.dateComponents([.year, .month, .day, .hour, .minute, .second], from: date)
        let year = parts.year ?? 0
        let rest = [parts.month, parts.day, parts.hour, parts.minute, parts.second]
            .map { String(format: "%02d", $0 ?? 0) }.joined()
        return year < 2050
            ? tlv(0x17, Array((String(format: "%02d", year % 100) + rest + "Z").utf8))
            : tlv(0x18, Array((String(format: "%04d", year) + rest + "Z").utf8))
    }

    static func keyIdentifier(_ key: P256.Signing.PublicKey) -> [UInt8] {
        Array(Insecure.SHA1.hash(data: key.x963Representation))
    }

    static func authorityKeyIdentifier(_ issuerKey: P256.Signing.PublicKey) -> [UInt8] {
        ext(oid(2, 5, 29, 35), critical: false, sequence(tlv(0x80, keyIdentifier(issuerKey))))
    }

    static func ext(_ identifier: [UInt8], critical: Bool, _ value: [UInt8]) -> [UInt8] {
        critical
            ? sequence(identifier, tlv(0x01, [0xFF]), tlv(0x04, value))
            : sequence(identifier, tlv(0x04, value))
    }

    static func sequence(_ elements: [UInt8]...) -> [UInt8] { sequence(elements) }
    static func sequence(_ elements: [[UInt8]]) -> [UInt8] { tlv(0x30, elements.flatMap { $0 }) }
    static func explicit(_ number: UInt8, _ value: [UInt8]) -> [UInt8] { tlv(0xA0 | number, value) }
    static func bitString(_ bytes: [UInt8]) -> [UInt8] { tlv(0x03, [0x00] + bytes) }

    static func integer(_ magnitude: [UInt8]) -> [UInt8] {
        let trimmed = Array(magnitude.drop(while: { $0 == 0 }))
        guard let first = trimmed.first else { return tlv(0x02, [0x00]) }
        return tlv(0x02, first & 0x80 == 0 ? trimmed : [0x00] + trimmed)
    }

    static func oid(_ first: UInt64, _ second: UInt64, _ rest: UInt64...) -> [UInt8] {
        tlv(0x06, ([first * 40 + second] + rest).flatMap(base128))
    }

    static func base128(_ value: UInt64) -> [UInt8] {
        var bytes = [UInt8(value & 0x7F)]
        var rest = value >> 7
        while rest > 0 {
            bytes.insert(UInt8(rest & 0x7F) | 0x80, at: 0)
            rest >>= 7
        }
        return bytes
    }

    static func tlv(_ tag: UInt8, _ content: [UInt8]) -> [UInt8] {
        var length: [UInt8] = []
        if content.count < 0x80 {
            length = [UInt8(content.count)]
        } else {
            var rest = content.count
            while rest > 0 {
                length.insert(UInt8(truncatingIfNeeded: rest), at: 0)
                rest >>= 8
            }
            length.insert(0x80 | UInt8(length.count), at: 0)
        }
        return [tag] + length + content
    }
}
