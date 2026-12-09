import Foundation
import SwiftailBase
import SwiftailControl

struct MagicDNSResolver: Sendable {
    let netmap: Netmap?
    let zones: [DNSMessage.Name]
    let hosts: [HostRecord]

    init(netmap: Netmap?, localZones: [String]) {
        self.netmap = netmap
        zones = localZones.compactMap { DNSMessage.Name($0)?.lowercased() }
            .sorted { $0.presentation.lexicographicallyPrecedes($1.presentation) }
        hosts = Self.hostRecords(from: netmap?.dnsConfig?.extraRecords ?? [])
    }

    func response(to message: [UInt8], at now: Date) -> [UInt8] {
        let limit = DNSMessage.udpPayloadLimit(ofQuery: message)
        let query: DNSMessage.Query
        do {
            query = try DNSMessage.Query(parsing: message)
        } catch {
            let header = DNSMessage.Header(parsing: message) ?? DNSMessage.Header(id: 0, flags: [])
            return DNSMessage.Response(header: header.localResponse(.formatError))
                .encoded(udpPayloadLimit: limit)
        }

        let question = query.question
        let outcome: LocalOutcome?
        if !question.name.isPrintable {
            outcome = LocalOutcome(code: .formatError)
        } else if question.type == .ptr {
            outcome = pointerOutcome(for: question.name.lowercased())
        } else {
            outcome = addressOutcome(for: question.name.lowercased(), type: question.type)
        }
        guard let outcome else { return unansweredResponse(to: query) }

        let includesQuestion = outcome.code == .noError || question.type.rawValue != 0
        return DNSMessage.Response(
            header: query.header.localResponse(outcome.code),
            question: includesQuestion ? question : nil,
            answer: outcome.answer,
            authority: outcome.negativeZone.map { .init(zone: $0, serial: Self.serial(at: now)) }
        ).encoded(udpPayloadLimit: limit)
    }
}

extension MagicDNSResolver {
    struct LocalOutcome: Sendable {
        var code: DNSMessage.ResponseCode
        var answer: DNSMessage.Response.Answer?
        var negativeZone: DNSMessage.Name?
    }

    static let symbolicName = DNSMessage.Name("magicdns.localhost-tailscale-daemon.")

    func addressOutcome(for name: DNSMessage.Name, type: DNSMessage.RecordType) -> LocalOutcome? {
        if name.labels.count >= 2, name.labels.last == Array("onion".utf8) {
            return LocalOutcome(code: .nameError, negativeZone: zone(containing: name))
        }
        if name == Self.symbolicName {
            if type == .a, let address = ServiceIP.ipv4 { return LocalOutcome(code: .noError, answer: .address(address)) }
            if type == .aaaa, let address = ServiceIP.ipv6 { return LocalOutcome(code: .noError, answer: .address(address)) }
        }
        guard let addresses = addresses(for: name) else {
            guard let zone = zone(containing: name) else { return nil }
            return LocalOutcome(code: .nameError, negativeZone: zone)
        }

        let answer: IPAddress?
        switch type {
        case .a: answer = addresses.first(where: \.isIPv4)
        case .aaaa: answer = addresses.first { !$0.isIPv4 }
        case .any: answer = addresses.first
        case .ns, .soa, .axfr, .hinfo: return LocalOutcome(code: .notImplemented)
        default: return LocalOutcome(code: .noError)
        }
        guard let answer else {
            return LocalOutcome(code: .noError, negativeZone: zone(containing: name))
        }
        return LocalOutcome(code: .noError, answer: .address(answer))
    }

    func pointerOutcome(for name: DNSMessage.Name) -> LocalOutcome? {
        guard !name.isBonjourBrowsingName, let address = Self.address(fromReverseName: name) else { return nil }
        if let ipv4 = Self.ipv4(from4to6: address), let target = self.name(for: ipv4) {
            return LocalOutcome(code: .noError, answer: .pointer(target))
        }
        if let target = self.name(for: address) {
            return LocalOutcome(code: .noError, answer: .pointer(target))
        }
        guard let zone = zone(containing: name) else { return nil }
        return LocalOutcome(code: .nameError, negativeZone: zone)
    }

    func unansweredResponse(to query: DNSMessage.Query) -> [UInt8] {
        var header = query.header
        header.flags.subtract(.reserved)
        header.flags.insert(.response)
        if query.question.name.lowercased().isBonjourBrowsingName {
            if header.flags.contains(.recursionDesired) {
                header.flags.insert(.recursionAvailable)
            } else {
                header.flags.remove(.recursionAvailable)
            }
            header.setResponseCode(.nameError)
        } else {
            header.flags.insert(.authoritative)
            header.setResponseCode(.serverFailure)
        }
        return DNSMessage.Response(header: header, question: query.question).encoded()
    }

    func zone(containing name: DNSMessage.Name) -> DNSMessage.Name? {
        zones.first { name.isWithin($0) }
    }

    static func serial(at now: Date) -> UInt32 {
        UInt32(truncatingIfNeeded: Int64(exactly: now.timeIntervalSince1970.rounded(.down)) ?? 0)
    }
}

extension DNSMessage.Header {
    func localResponse(_ code: DNSMessage.ResponseCode) -> DNSMessage.Header {
        var header = self
        header.flags.subtract(.reserved)
        header.flags.formUnion([.response, .authoritative])
        if header.flags.contains(.recursionDesired) {
            header.flags.insert(.recursionAvailable)
        }
        header.setResponseCode(code)
        return header
    }
}

extension DNSMessage.Name {
    var presentation: [UInt8] {
        labels.isEmpty ? [UInt8(ascii: ".")] : labels.flatMap { $0 + [UInt8(ascii: ".")] }
    }

    var isBonjourBrowsingName: Bool {
        labels.count >= 3
            && ["b", "db", "r", "dr", "lb"].contains { labels[0].elementsEqual($0.utf8) }
            && labels[1].elementsEqual("_dns-sd".utf8)
            && labels[2].elementsEqual("_udp".utf8)
    }
}
