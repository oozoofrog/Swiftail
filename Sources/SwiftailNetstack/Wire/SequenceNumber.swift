package struct SequenceNumber: Sendable, Hashable {
    package var rawValue: UInt32

    package init(_ rawValue: UInt32) {
        self.rawValue = rawValue
    }

    package func advanced(by count: UInt32) -> SequenceNumber {
        SequenceNumber(rawValue &+ count)
    }

    package func distance(from other: SequenceNumber) -> Int32 {
        Int32(bitPattern: rawValue &- other.rawValue)
    }

    package func precedes(_ other: SequenceNumber) -> Bool {
        distance(from: other) < 0
    }

    package func precedesOrEquals(_ other: SequenceNumber) -> Bool {
        distance(from: other) <= 0
    }
}
