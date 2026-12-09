import Foundation
import SwiftailControl

enum RetryAfter {
    static let maximumDelay: TimeInterval = 7 * 24 * 60 * 60

    static func date(from value: String, receivedAt received: Date) -> Date? {
        let text = value.trimmingCharacters(in: .whitespaces)
        let latest = received.addingTimeInterval(maximumDelay)
        if let seconds = delaySeconds(text) {
            return min(received.addingTimeInterval(seconds), latest)
        }
        guard let date = imfFixdate(text) ?? rfc850Date(text, receivedAt: received) ?? asctimeDate(text) else { return nil }
        return min(date, latest)
    }

    private static func delaySeconds(_ text: String) -> TimeInterval? {
        let digits = Array(text.utf8)
        guard !digits.isEmpty, digits.allSatisfy(isDigit) else { return nil }
        var seconds: TimeInterval = 0
        for digit in digits {
            seconds = min(seconds * 10 + TimeInterval(digit - UInt8(ascii: "0")), maximumDelay + 1)
        }
        return seconds
    }

    private static let dayNames = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
    private static let longDayNames = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]
    private static let monthNames = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

    private static func imfFixdate(_ text: String) -> Date? {
        let parts = text.split(separator: " ", omittingEmptySubsequences: false)
        guard parts.count == 6, parts[0].count == 4, parts[0].hasSuffix(","), dayNames.contains(String(parts[0].dropLast())),
              parts[5] == "GMT", let day = number(parts[1], digits: 2), let month = month(parts[2]),
              let year = number(parts[3], digits: 4)
        else { return nil }
        return date(year: year, month: month, day: day, time: parts[4])
    }

    private static func rfc850Date(_ text: String, receivedAt received: Date) -> Date? {
        let parts = text.split(separator: " ", omittingEmptySubsequences: false)
        guard parts.count == 4, parts[0].hasSuffix(","), longDayNames.contains(String(parts[0].dropLast())), parts[3] == "GMT"
        else { return nil }
        let date2 = parts[1].split(separator: "-", omittingEmptySubsequences: false)
        guard date2.count == 3, let day = number(date2[0], digits: 2), let month = month(date2[1]),
              let shortYear = number(date2[2], digits: 2)
        else { return nil }
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = .gmt
        let currentYear = calendar.component(.year, from: received)
        var year = currentYear - currentYear % 100 + shortYear
        if year > currentYear + 50 {
            year -= 100
        } else if year + 100 <= currentYear + 50 {
            year += 100
        }
        return date(year: year, month: month, day: day, time: parts[2])
    }

    private static func asctimeDate(_ text: String) -> Date? {
        let parts = text.split(separator: " ", omittingEmptySubsequences: false)
        let fields: [Substring]
        if parts.count == 6, parts[2].isEmpty, parts[3].count == 1 {
            fields = [parts[0], parts[1], parts[3], parts[4], parts[5]]
        } else if parts.count == 5, parts[2].count == 2 {
            fields = parts
        } else {
            return nil
        }
        guard dayNames.contains(String(fields[0])), let month = month(fields[1]),
              let day = number(fields[2], digits: fields[2].count), let year = number(fields[4], digits: 4)
        else { return nil }
        return date(year: year, month: month, day: day, time: fields[3])
    }

    private static func date(year: Int, month: Int, day: Int, time: Substring) -> Date? {
        let clock = time.split(separator: ":", omittingEmptySubsequences: false)
        guard clock.count == 3, let hour = number(clock[0], digits: 2), let minute = number(clock[1], digits: 2),
              let second = number(clock[2], digits: 2), hour < 24, minute < 60, second <= 60,
              (1...GoTime.daysIn(month: month, year: year)).contains(day)
        else { return nil }
        let seconds = (GoTime.daysSince1970(year: year, month: month, day: day) * 86_400) + hour * 3600 + minute * 60 + second
        return Date(timeIntervalSince1970: TimeInterval(seconds))
    }

    private static func month(_ text: Substring) -> Int? {
        monthNames.firstIndex(of: String(text)).map { $0 + 1 }
    }

    private static func number(_ text: Substring, digits: Int) -> Int? {
        let bytes = Array(text.utf8)
        guard bytes.count == digits, (1...4).contains(digits), bytes.allSatisfy(isDigit) else { return nil }
        return bytes.reduce(0) { $0 * 10 + Int($1 - UInt8(ascii: "0")) }
    }

    private static func isDigit(_ byte: UInt8) -> Bool {
        (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(byte)
    }
}
