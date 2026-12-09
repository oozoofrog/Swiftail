import Darwin
import Foundation

package enum PrivateFileIO {
    package enum DirectoryProblem: Sendable, Equatable {
        case notADirectory, wrongOwner, writableByOthers
    }

    package enum ReadResult: Sendable, Equatable {
        case missing, tooLarge, contents([UInt8])
    }

    package enum FileError: Error, Sendable, Equatable {
        case posix(operation: String, code: Int32)
        case foundation(operation: String, code: Int)
        case notRegularFile
    }

    package static func directoryProblem(mode: mode_t, owner: uid_t, currentUser: uid_t) -> DirectoryProblem? {
        if mode & S_IFMT != S_IFDIR { return .notADirectory }
        if owner != currentUser { return .wrongOwner }
        return mode & (S_IWGRP | S_IWOTH) != 0 ? .writableByOthers : nil
    }

    package static func read(at url: URL, limit: Int) throws(FileError) -> ReadResult {
        try read(url.path(percentEncoded: false), in: AT_FDCWD, limit: limit)
    }

    package static func read(_ name: String, in directory: Int32, limit: Int) throws(FileError) -> ReadResult {
        let descriptor = openat(directory, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard descriptor >= 0 else {
            if errno == ENOENT { return .missing }
            throw .posix(operation: "open", code: errno)
        }
        let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        var status = stat()
        guard fstat(descriptor, &status) == 0 else { throw .posix(operation: "inspect", code: errno) }
        guard status.st_mode & S_IFMT == S_IFREG else { throw .notRegularFile }
        guard status.st_size <= limit else { return .tooLarge }
        do {
            let data = try handle.read(upToCount: limit + 1) ?? Data()
            return data.count <= limit ? .contents(Array(data)) : .tooLarge
        } catch {
            throw .foundation(operation: "read", code: (error as NSError).code)
        }
    }

    package static func write(_ data: Data, to url: URL, createDirectory: Bool = true, protectOnIOS: Bool = false) throws(FileError) {
        let directory = url.deletingLastPathComponent()
        if createDirectory {
            do {
                try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            } catch {
                throw .foundation(operation: "prepare", code: (error as NSError).code)
            }
        }
        let temporary = directory.appending(path: ".\(url.lastPathComponent).\(UUID().uuidString).tmp").path(percentEncoded: false)
        try write(data, temporary: temporary, target: url.path(percentEncoded: false), in: AT_FDCWD, replacing: true, protect: protectOnIOS)
    }

    package static func write(_ data: Data, as name: String, in directory: Int32, replacing: Bool) throws(FileError) {
        try write(data, temporary: ".\(name).\(UUID().uuidString).tmp", target: name, in: directory, replacing: replacing, protect: false)
    }

    private static func write(_ data: Data, temporary: String, target: String, in directory: Int32, replacing: Bool, protect: Bool) throws(FileError) {
        let descriptor = openat(directory, temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard descriptor >= 0 else { throw .posix(operation: "create", code: errno) }
        let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        guard fchmod(descriptor, 0o600) == 0 else {
            let code = errno
            try? handle.close()
            unlinkat(directory, temporary, 0)
            throw .posix(operation: "chmod", code: code)
        }
        do {
            #if os(iOS)
            if protect {
                try FileManager.default.setAttributes([.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication], ofItemAtPath: temporary)
                var values = URLResourceValues()
                values.isExcludedFromBackup = true
                var file = URL(filePath: temporary)
                try file.setResourceValues(values)
            }
            #endif
            try handle.write(contentsOf: data)
            try handle.synchronize()
            try handle.close()
        } catch {
            try? handle.close()
            unlinkat(directory, temporary, 0)
            throw .foundation(operation: "write", code: (error as NSError).code)
        }
        let renamed = directory == AT_FDCWD ? rename(temporary, target) == 0 : renameatx_np(directory, temporary, directory, target, replacing ? 0 : UInt32(RENAME_EXCL)) == 0
        guard renamed else {
            let code = errno
            unlinkat(directory, temporary, 0)
            throw .posix(operation: "rename", code: code)
        }
    }
}
