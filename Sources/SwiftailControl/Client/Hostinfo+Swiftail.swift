import CryptoKit
import Foundation
import SwiftailBase

extension Hostinfo {
    static func swiftail(hostname: String, machineKey: MachinePublicKey, netInfo: NetInfo?) -> Hostinfo {
        let logID = SHA256.hash(data: Array("swiftail-backend-log-id:\(machineKey)".utf8))
        let version = ProcessInfo.processInfo.operatingSystemVersion
        return Hostinfo(
            ipnVersion: "0.0.0-swiftail",
            backendLogID: [UInt8](logID).hex,
            os: operatingSystemName,
            osVersion: "\(version.majorVersion).\(version.minorVersion).\(version.patchVersion)",
            hostname: hostname,
            app: "swiftail",
            userspace: true,
            netInfo: netInfo
        )
    }

    private static var operatingSystemName: String {
        #if os(iOS)
        "iOS"
        #elseif os(macOS)
        "macOS"
        #else
        "unknown"
        #endif
    }
}
