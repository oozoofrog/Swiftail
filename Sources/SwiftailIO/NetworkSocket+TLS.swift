import Foundation
import Network
import Security

extension NetworkSocket {
    package enum TLS: Sendable, Equatable {
        case none
        case system(serverName: String)
        case named(serverName: String, certificateName: String)
        case pinned(serverName: String, sha256Hex: String)
        case insecureForTests(serverName: String)

        var options: NWProtocolTLS.Options? {
            switch self {
            case .none:
                return nil
            case .system(let serverName):
                return Self.options(serverName: serverName, verify: nil)
            case .named(let serverName, let certificateName):
                return Self.options(serverName: serverName) {
                    (try? ServerCertificate.checkNamed($0, name: certificateName, at: Date())) != nil
                }
            case .pinned(let serverName, let sha256Hex):
                return Self.options(serverName: serverName) {
                    (try? ServerCertificate.checkPinned($0, sha256Hex: sha256Hex, serverName: serverName, at: Date())) != nil
                }
            case .insecureForTests(let serverName):
                return Self.options(serverName: serverName) { _ in true }
            }
        }

        private static func options(
            serverName: String, verify: (@Sendable ([[UInt8]]) -> Bool)?
        ) -> NWProtocolTLS.Options {
            let options = NWProtocolTLS.Options()
            sec_protocol_options_set_tls_server_name(
                options.securityProtocolOptions, ServerCertificate.sniHostName(serverName) ?? serverName
            )
            if let verify {
                sec_protocol_options_set_tls_resumption_enabled(options.securityProtocolOptions, false)
                sec_protocol_options_set_tls_tickets_enabled(options.securityProtocolOptions, false)
                sec_protocol_options_set_verify_block(
                    options.securityProtocolOptions,
                    { metadata, _, complete in
                        var certificates: [[UInt8]] = []
                        let accessed = sec_protocol_metadata_access_peer_certificate_chain(metadata) { certificate in
                            certificates.append([UInt8](SecCertificateCopyData(sec_certificate_copy_ref(certificate).takeRetainedValue()) as Data))
                        }
                        complete(accessed && verify(certificates))
                    },
                    DispatchQueue(label: "Swiftail.NetworkSocket.verify")
                )
            }
            return options
        }
    }
}
