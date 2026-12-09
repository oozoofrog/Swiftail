import Foundation
import Network
import SwiftailIO

public enum ControlError: Error, Sendable {
    case invalidConfiguration(String)
    case storage(String)
    case connection(String)
    case http(status: Int)
    case authKeyRejected(String)
    case registrationRejected(String)
    case nodeKeyExpired
}

extension ControlError {
    var isRetryable: Bool {
        switch self {
        case .connection, .http: true
        case .invalidConfiguration, .storage, .authKeyRejected, .registrationRejected, .nodeKeyExpired: false
        }
    }

    init(_ error: SocketError) {
        self = .connection(error.message)
    }

    static func readFile(at url: URL, limit: Int, label: String) throws(ControlError) -> Data? {
        do {
            switch try PrivateFileIO.read(at: url, limit: limit) {
            case .missing: return nil
            case .tooLarge: throw ControlError.storage("\(label) exceeds the size limit")
            case .contents(let bytes): return Data(bytes)
            }
        } catch let error as ControlError {
            throw error
        } catch PrivateFileIO.FileError.notRegularFile {
            throw .storage("\(label) is not a regular file")
        } catch PrivateFileIO.FileError.posix(let operation, let code) {
            throw .storage("Could not \(operation) \(label) (errno \(code))")
        } catch PrivateFileIO.FileError.foundation(let operation, let code) {
            throw .storage("Could not \(operation) \(label) (code \(code))")
        } catch {
            throw .storage("Could not read \(label)")
        }
    }

    static func writeFile(_ data: Data, to url: URL, label: String) throws(ControlError) {
        do {
            try PrivateFileIO.write(data, to: url, createDirectory: true, protectOnIOS: true)
        } catch PrivateFileIO.FileError.posix(let operation, let code) {
            throw .storage("Could not \(operation) \(label) (errno \(code))")
        } catch PrivateFileIO.FileError.foundation(let operation, let code) {
            throw .storage("Could not \(operation) \(label) (code \(code))")
        } catch {
            throw .storage("Could not write \(label)")
        }
    }
}

extension NetworkSocket {
    static func connect(to endpoint: ControlEndpoint, interface: NWInterface?) async throws(ControlError) -> NetworkSocket {
        let tls: TLS = endpoint.usesTLS ? .system(serverName: endpoint.host) : .none
        do {
            return try await connect(
                host: endpoint.host, port: endpoint.port, tls: tls,
                interface: bindableInterface(interface, forHost: endpoint.host)
            )
        } catch {
            throw ControlError(error)
        }
    }

    func receiveBytes() async throws(ControlError) -> [UInt8]? {
        do {
            return try await receive()
        } catch {
            throw ControlError(error)
        }
    }
}

func withControlTimeout<Result: Sendable>(
    _ duration: Duration,
    _ operation: @escaping @Sendable () async throws -> Result
) async throws -> Result {
    do {
        return try await withTimeout(duration, operation)
    } catch is TimeoutError {
        throw ControlError.connection("Did not finish within \(duration)")
    }
}

func withControlTimeout<Result: Sendable>(
    _ duration: Duration,
    name: String,
    _ operation: @escaping @Sendable () async throws -> Result
) async throws(ControlError) -> Result {
    do {
        return try await withTimeout(duration, operation)
    } catch let error as ControlError {
        throw error
    } catch is TimeoutError {
        throw .connection("\(name) did not finish within \(duration)")
    } catch {
        throw .connection(Task.isCancelled ? "\(name) was canceled" : "\(name) request failed")
    }
}
