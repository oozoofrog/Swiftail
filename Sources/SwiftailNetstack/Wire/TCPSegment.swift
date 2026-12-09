import SwiftailBase

package struct TCPSegment: Sendable, Equatable {
    package struct Flags: OptionSet, Sendable {
        package let rawValue: UInt8

        package init(rawValue: UInt8) {
            self.rawValue = rawValue
        }

        package static let fin = Flags(rawValue: 0x01)
        package static let syn = Flags(rawValue: 0x02)
        package static let rst = Flags(rawValue: 0x04)
        package static let psh = Flags(rawValue: 0x08)
        package static let ack = Flags(rawValue: 0x10)
    }

    package enum ParseError: Error, Sendable, Equatable {
        case notTCP
        case malformed
        case badChecksum
    }

    package struct SACKBlock: Sendable, Equatable {
        package var leftEdge: SequenceNumber
        package var rightEdge: SequenceNumber
    }

    package static let maximumSACKBlockCount = 4

    package var source: IPEndpoint
    package var destination: IPEndpoint
    package var sequenceNumber: SequenceNumber
    package var acknowledgmentNumber: SequenceNumber
    package var flags: Flags
    package var window: UInt16
    package var maximumSegmentSize: UInt16?
    package var windowScale: UInt8?
    package var sackPermitted: Bool
    package var sackBlocks: [SACKBlock]
    package var payload: [UInt8]

    package init(
        source: IPEndpoint,
        destination: IPEndpoint,
        sequenceNumber: SequenceNumber,
        acknowledgmentNumber: SequenceNumber = SequenceNumber(0),
        flags: Flags,
        window: UInt16 = 0,
        maximumSegmentSize: UInt16? = nil,
        windowScale: UInt8? = nil,
        sackPermitted: Bool = false,
        sackBlocks: [SACKBlock] = [],
        payload: [UInt8] = []
    ) {
        self.source = source
        self.destination = destination
        self.sequenceNumber = sequenceNumber
        self.acknowledgmentNumber = acknowledgmentNumber
        self.flags = flags
        self.window = window
        self.maximumSegmentSize = maximumSegmentSize
        self.windowScale = windowScale
        self.sackPermitted = sackPermitted
        self.sackBlocks = sackBlocks
        self.payload = payload
    }

    package var sequenceLength: UInt32 {
        UInt32(clamping: payload.count) + (flags.contains(.syn) ? 1 : 0) + (flags.contains(.fin) ? 1 : 0)
    }

    func isRetransmittedFin(before receiveNext: SequenceNumber) -> Bool {
        flags.contains(.fin) && !flags.contains(.rst) && !flags.contains(.syn)
            && sequenceNumber.advanced(by: UInt32(clamping: payload.count)) == receiveNext.advanced(by: .max)
    }

    static func reset(answering segment: TCPSegment) -> TCPSegment? {
        guard !segment.flags.contains(.rst) else { return nil }
        let hasAck = segment.flags.contains(.ack)
        return TCPSegment(
            source: segment.destination,
            destination: segment.source,
            sequenceNumber: hasAck ? segment.acknowledgmentNumber : SequenceNumber(0),
            acknowledgmentNumber: hasAck ? SequenceNumber(0) : segment.sequenceNumber.advanced(by: segment.sequenceLength),
            flags: hasAck ? [.rst] : [.rst, .ack]
        )
    }
}
