import Darwin
import Dispatch
import SwiftailBase
import Synchronization

package final class UTUNDevice: Sendable {
    package static let supportedMTU = 1280...1420

    private static let headerLength = 4
    private static let maximumPacketLength = 65_535
    private static let bufferedPacketCount = 256
    private static let bufferedByteLimit = 1 << 20

    private static let systemAddressFamily = sa_family_t(32)
    private static let controlProtocol: Int32 = 2
    private static let interfaceNameOption: Int32 = 2

    private struct Open {
        let descriptor: Int32
        let source: any DispatchSourceRead
        let received: BoundedAsyncQueue<[UInt8]>
    }

    private final class Reader: Sendable {
        let buffer = Mutex([UInt8](repeating: 0, count: UTUNDevice.headerLength + UTUNDevice.maximumPacketLength))
        let failure = Mutex<SocketError?>(nil)
    }

    private let state: Mutex<Open?>

    package let mtu: Int

    private let reader: Reader

    package let packets: AsyncStream<[UInt8]>

    package var readFailure: SocketError? {
        reader.failure.withLock { $0 }
    }

    package convenience init(duplicating descriptor: Int32, mtu: Int) throws(SocketError) {
        try self.init(duplicating: descriptor, mtu: mtu) { (copy) throws(SocketError) in try Self.requireUTUN(copy) }
    }

    init(
        duplicating descriptor: Int32,
        mtu: Int,
        onReadEvent: (@Sendable () -> Void)? = nil,
        verifying verify: (Int32) throws(SocketError) -> Void
    ) throws(SocketError) {
        guard Self.supportedMTU.contains(mtu) else { throw .invalidDevice("mtu") }
        guard descriptor >= 0 else { throw .invalidDevice("fileDescriptor") }
        let copy = try Self.duplicate(descriptor)
        do throws(SocketError) {
            try verify(copy)
            if let failure = DatagramSocket.configureNonBlockingAndNoSIGPIPE(copy) {
                throw .readFailed(errnoName(failure))
            }
        } catch {
            Darwin.close(copy)
            throw error
        }

        let received = BoundedAsyncQueue<[UInt8]>(
            countLimit: Self.bufferedPacketCount,
            byteLimit: Self.bufferedByteLimit,
            byteCount: \.count
        )
        packets = received.makeStream()
        self.mtu = mtu
        let reader = Reader()
        self.reader = reader
        let queue = DispatchQueue(label: "Swiftail.UTUNDevice")
        let source = DispatchSource.makeReadSource(fileDescriptor: copy, queue: queue)
        state = Mutex(Open(descriptor: copy, source: source, received: received))
        source.setEventHandler { [weak self] in
            onReadEvent?()
            let failure = reader.buffer.withLock { Self.drain(copy, using: &$0, mtu: mtu, into: received) }
            if let failure { self?.close(readFailure: failure) }
        }
        source.setCancelHandler {
            Darwin.close(copy)
        }
        source.activate()
    }

    deinit {
        close()
    }

    package func takeQueuedPackets() -> [[UInt8]] {
        state.withLock { $0?.received }?.takeAll() ?? []
    }

    package func write(_ ipPacket: [UInt8]) throws(SocketError) {
        guard let family = Self.addressFamily(of: ipPacket) else { throw .sendFailed(errnoName(EAFNOSUPPORT)) }
        let failure: Int32? = state.withLock { state in
            guard let state else { return EBADF }
            return Self.writeOne(ipPacket, family: family, descriptor: state.descriptor)
        }
        if let failure { throw .sendFailed(errnoName(failure)) }
    }

    package func writeBatch(_ ipPackets: [[UInt8]]) {
        guard !ipPackets.isEmpty else { return }
        state.withLock { state in
            guard let state else { return }
            for packet in ipPackets {
                guard let family = Self.addressFamily(of: packet) else { continue }
                _ = Self.writeOne(packet, family: family, descriptor: state.descriptor)
            }
        }
    }

    package func close() {
        close(readFailure: nil)
    }

    private func close(readFailure: SocketError?) {
        let opened = state.withLock { state -> Open? in
            guard let opened = state else { return nil }
            if let readFailure { reader.failure.withLock { $0 = readFailure } }
            state = nil
            return opened
        }
        opened?.received.finish()
        opened?.source.cancel()
    }

    var duplicateDescriptor: Int32? {
        state.withLock { $0?.descriptor }
    }

    static func frame(_ ipPacket: [UInt8]) -> [UInt8]? {
        guard let family = addressFamily(of: ipPacket) else { return nil }
        return [0, 0, 0, family] + ipPacket
    }

    private static func addressFamily(of ipPacket: [UInt8]) -> UInt8? {
        guard let first = ipPacket.first else { return nil }
        switch first >> 4 {
        case 4: return UInt8(AF_INET)
        case 6: return UInt8(AF_INET6)
        default: return nil
        }
    }

    static func ipPacket(inFrame frame: ArraySlice<UInt8>) -> [UInt8]? {
        guard frame.count > headerLength else { return nil }
        return Array(frame.dropFirst(headerLength))
    }

    private static func duplicate(_ descriptor: Int32) throws(SocketError) -> Int32 {
        let copy = fcntl(descriptor, F_DUPFD_CLOEXEC, 0)
        guard copy >= 0 else {
            if errno == EBADF { throw .invalidDevice("fileDescriptor") }
            throw .readFailed(errnoName(errno))
        }
        return copy
    }

    package static func interfaceName(ofUTUN descriptor: Int32) throws(SocketError) -> String {
        guard descriptor >= 0 else { throw .invalidDevice("fileDescriptor") }
        return try requireUTUN(descriptor)
    }

    @discardableResult
    private static func requireUTUN(_ descriptor: Int32) throws(SocketError) -> String {
        var address = sockaddr_storage()
        var addressLength = socklen_t(MemoryLayout<sockaddr_storage>.size)
        let named = withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getpeername(descriptor, $0, &addressLength) }
        }
        guard named == 0, address.ss_family == systemAddressFamily else { throw .invalidDevice("notUTUN") }

        var name = [UInt8](repeating: 0, count: Int(IFNAMSIZ))
        var nameLength = socklen_t(name.count)
        let queried = name.withUnsafeMutableBytes {
            getsockopt(descriptor, controlProtocol, interfaceNameOption, $0.baseAddress, &nameLength)
        }
        let text = name.prefix(Int(nameLength)).prefix { $0 != 0 }
        guard queried == 0, text.starts(with: "utun".utf8) else { throw .invalidDevice("notUTUN") }
        return String(decoding: text, as: UTF8.self)
    }

    private static func drain(
        _ descriptor: Int32,
        using buffer: inout [UInt8],
        mtu: Int,
        into output: BoundedAsyncQueue<[UInt8]>
    ) -> SocketError? {
        while true {
            switch readOne(descriptor, into: &buffer) {
            case .frame(let count):
                if let packet = ipPacket(inFrame: buffer[..<count]), packet.count <= mtu {
                    output.push(packet)
                }
            case .failed(EINTR):
                continue
            case .failed(EAGAIN):
                return nil
            case .failed(let code):
                return .readFailed(code == 0 ? "EOF" : errnoName(code))
            }
        }
    }

    private enum Read {
        case frame(count: Int)
        case failed(Int32)
    }

    private static func readOne(_ descriptor: Int32, into buffer: inout [UInt8]) -> Read {
        let count = buffer.withUnsafeMutableBytes { Darwin.read(descriptor, $0.baseAddress, $0.count) }
        if count < 0 { return .failed(errno) }
        return count == 0 ? .failed(0) : .frame(count: count)
    }

    private static func writeOne(_ ipPacket: [UInt8], family: UInt8, descriptor: Int32) -> Int32? {
        var header: (UInt8, UInt8, UInt8, UInt8) = (0, 0, 0, family)
        let expected = headerLength + ipPacket.count
        let written = withUnsafeBytes(of: &header) { headerRaw in
            ipPacket.withUnsafeBytes { payloadRaw in
                var vectors = (
                    iovec(iov_base: UnsafeMutableRawPointer(mutating: headerRaw.baseAddress), iov_len: headerLength),
                    iovec(iov_base: UnsafeMutableRawPointer(mutating: payloadRaw.baseAddress), iov_len: ipPacket.count)
                )
                return withUnsafePointer(to: &vectors) {
                    $0.withMemoryRebound(to: iovec.self, capacity: 2) {
                        Darwin.writev(descriptor, $0, 2)
                    }
                }
            }
        }
        if written < 0 { return errno }
        return written == expected ? nil : EMSGSIZE
    }
}
