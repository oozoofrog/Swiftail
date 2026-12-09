import CryptoKit

struct CertificateSigningRequest: Sendable, Equatable {
    let certificationRequestInfo: [UInt8]
    let der: [UInt8]

    init(domain: CertificateDomain, signedWith key: P256.Signing.PrivateKey) throws(SigningFailure) {
        let info = Self.certificationRequestInfo(domain: domain, publicKey: key.publicKey)
        certificationRequestInfo = info.encoded
        let signature: [UInt8]
        do {
            signature = Array(try key.signature(for: certificationRequestInfo).derRepresentation)
        } catch {
            throw SigningFailure()
        }
        der = DERValue.sequence([
            info,
            .sequence([.objectIdentifier(.ecdsaWithSHA256)]),
            .bitString(signature),
        ]).encoded
    }

    static func certificationRequestInfo(domain: CertificateDomain, publicKey: P256.Signing.PublicKey) -> DERValue {
        let commonName = PrintableString(domain)
        let dnsName = IA5String(domain)
        let subjectAltName = DERValue.sequence([
            .objectIdentifier(.subjectAltName),
            .octetString(DERValue.sequence([.implicitlyTagged(number: 2, .ia5String(dnsName))]).encoded),
        ])
        return .sequence([
            .integer(magnitude: []),
            .sequence([.setOf([.sequence([.objectIdentifier(.commonName), .printableString(commonName)])])]),
            subjectPublicKeyInfo(publicKey),
            .implicitlyTagged(number: 0, .setOf([
                .sequence([.objectIdentifier(.extensionRequest), .setOf([.sequence([subjectAltName])])]),
            ])),
        ])
    }

    private static func subjectPublicKeyInfo(_ publicKey: P256.Signing.PublicKey) -> DERValue {
        .sequence([
            .sequence([.objectIdentifier(.ecPublicKey), .objectIdentifier(.secp256r1)]),
            .bitString(Array(publicKey.x963Representation)),
        ])
    }
}

extension PrintableString {
    init(_ domain: CertificateDomain) {
        value = domain.name
    }
}

extension IA5String {
    init(_ domain: CertificateDomain) {
        value = domain.name
    }
}
