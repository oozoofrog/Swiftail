import CryptoKit
import Foundation
import SwiftailIO

struct CertificateStore: Sendable {
    typealias StoredFile = PrivateFileIO.ReadResult

    static let directoryName = "certs"
    static let accountKeyFileName = "acme-account.key.pem"
    static let maximumFileByteCount = 64 * 1024

    let stateDirectory: URL

    init(stateDirectory: URL) {
        self.stateDirectory = stateDirectory
    }

    func accountKey() throws(CertificateError) -> P256.Signing.PrivateKey? {
        guard let directory = try openDirectory(creating: false) else { return nil }
        defer { close(directory) }
        return try Self.decodeAccountKey(Self.read(Self.accountKeyFileName, in: directory))
    }

    func saveAccountKey(_ key: P256.Signing.PrivateKey) throws(CertificateError) {
        guard let directory = try openDirectory(creating: true) else { throw .storage("The state directory is missing") }
        defer { close(directory) }
        try Self.write(Array(key.pemRepresentation.utf8), as: Self.accountKeyFileName, in: directory, replacing: false)
    }

    func certificate(
        for domain: CertificateDomain, at now: Date, anchors: CertificateTrustAnchors
    ) throws(CertificateError) -> VerifiedCertificate? {
        guard let directory = try openDirectory(creating: false) else { return nil }
        defer { close(directory) }
        let chain = try Self.read(Self.certificateFileName(domain), in: directory)
        let key = try Self.read(Self.keyFileName(domain), in: directory)
        return Self.decodeCertificate(key: key, chain: chain, domain: domain, at: now, anchors: anchors)
    }

    func save(_ certificate: VerifiedCertificate) throws(CertificateError) {
        guard let directory = try openDirectory(creating: true) else { throw .storage("The state directory is missing") }
        defer { close(directory) }
        let files = Self.encode(certificate)
        let domain = certificate.lifetime.domain
        try Self.write(files.key, as: Self.keyFileName(domain), in: directory, replacing: true)
        try Self.write(files.chain, as: Self.certificateFileName(domain), in: directory, replacing: true)
    }

    static func certificateFileName(_ domain: CertificateDomain) -> String { domain.name + ".crt" }

    static func keyFileName(_ domain: CertificateDomain) -> String { domain.name + ".key" }

    static func decodeAccountKey(_ file: StoredFile) throws(CertificateError) -> P256.Signing.PrivateKey? {
        switch file {
        case .missing:
            return nil
        case .tooLarge:
            throw .accountKeyUnreadable
        case .contents(let bytes):
            do {
                return try P256.Signing.PrivateKey(pemFile: bytes, maximumByteCount: maximumFileByteCount)
            } catch {
                throw .accountKeyUnreadable
            }
        }
    }

    static func decodeCertificate(
        key: StoredFile, chain: StoredFile, domain: CertificateDomain, at now: Date, anchors: CertificateTrustAnchors
    ) -> VerifiedCertificate? {
        guard case .contents(let keyBytes) = key, case .contents(let chainBytes) = chain,
              let privateKey = try? P256.Signing.PrivateKey(pemFile: keyBytes, maximumByteCount: maximumFileByteCount)
        else { return nil }
        return try? VerifiedCertificate(
            pemChain: chainBytes, maximumByteCount: maximumFileByteCount,
            privateKey: privateKey, domain: domain, at: now, anchors: anchors
        )
    }

    static func encode(_ certificate: VerifiedCertificate) -> (key: [UInt8], chain: [UInt8]) {
        let chain = certificate.receivedChain.map { PEM.encode(PEMBlock(label: .certificate, der: $0)) }.joined()
        return (Array(certificate.privateKey.pemRepresentation.utf8), Array(chain.utf8))
    }

    static func directoryProblem(mode: mode_t, owner: uid_t, currentUser: uid_t) -> String? {
        switch PrivateFileIO.directoryProblem(mode: mode, owner: owner, currentUser: currentUser) {
        case nil: nil
        case .notADirectory: "The certificate path is not a directory"
        case .wrongOwner: "The certificate directory belongs to another user"
        case .writableByOthers: "The certificate directory is writable by the group or others"
        }
    }

    private func openDirectory(creating: Bool) throws(CertificateError) -> Int32? {
        let state = open(stateDirectory.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard state >= 0 else {
            let code = errno
            if code == ENOENT { return nil }
            throw .storage("Could not open the state directory (errno \(code))")
        }
        defer { close(state) }
        if creating, mkdirat(state, Self.directoryName, 0o700) != 0, errno != EEXIST {
            throw .storage("Could not create the certificate directory (errno \(errno))")
        }
        let directory = openat(state, Self.directoryName, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard directory >= 0 else {
            let code = errno
            if code == ENOENT, !creating { return nil }
            throw .storage("Could not open the certificate directory (errno \(code))")
        }
        var status = stat()
        guard fstat(directory, &status) == 0 else {
            let code = errno
            close(directory)
            throw .storage("Could not inspect the certificate directory (errno \(code))")
        }
        if let problem = Self.directoryProblem(mode: status.st_mode, owner: status.st_uid, currentUser: geteuid()) {
            close(directory)
            throw .storage(problem)
        }
        return directory
    }

    private static func read(_ name: String, in directory: Int32) throws(CertificateError) -> StoredFile {
        do {
            return try PrivateFileIO.read(name, in: directory, limit: maximumFileByteCount)
        } catch {
            switch error {
            case .posix("open", let code): throw .storage("Could not open the certificate file (errno \(code))")
            case .posix("inspect", let code): throw .storage("Could not inspect the certificate file (errno \(code))")
            case .posix(_, let code): throw .storage("Certificate file error (errno \(code))")
            case .notRegularFile: throw .storage("The certificate file is not a regular file")
            case .foundation(_, let code): throw .storage("Could not read the certificate file (code \(code))")
            }
        }
    }

    private static func write(_ bytes: [UInt8], as name: String, in directory: Int32, replacing: Bool) throws(CertificateError) {
        do {
            try PrivateFileIO.write(Data(bytes), as: name, in: directory, replacing: replacing)
        } catch {
            switch error {
            case .posix("create", let code): throw .storage("Could not create the temporary file (errno \(code))")
            case .posix("chmod", let code): throw .storage("Could not set the temporary file permissions (errno \(code))")
            case .posix("rename", let code): throw .storage("Could not rename the file (errno \(code))")
            case .posix(_, let code): throw .storage("Could not write the file (errno \(code))")
            case .foundation(_, let code): throw .storage("Could not write the file (code \(code))")
            case .notRegularFile: throw .storage("The certificate file is not a regular file")
            }
        }
    }
}