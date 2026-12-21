import Dispatch
import Darwin
import SwiftailBase
import Synchronization

package final class DatagramSocket: Sendable {
    private static let maximumDatagramSize = 65_535
    private static let queuedDatagramLimit = 256
    private static let preferredSocketBufferSizes: [Int32] = [4 << 20, 2 << 20, 1 << 20, 512 << 10, 256 << 10]
    private static let transientSendRetryLimit = 4
    private static let transientSendRetryDelayMicroseconds: useconds_t = 1_000
    static let queuedByteLimit = 1 << 20

    package typealias Datagram = (bytes: [UInt8], source: IPEndpoint)
    package typealias OutgoingDatagram = (bytes: [UInt8], destination: IPEndpoint)

    private struct Open {
        let descriptor: Int32
        let source: any DispatchSourceRead
        let received: BoundedAsyncQueue<Datagram>
        let outgoing: BoundedAsyncQueue<OutgoingDatagram>
    }

    private let state: Mutex<Open?>
    private let queue: DispatchQueue
    private let sendQueue: DispatchQueue

    package let localPort: UInt16

    package let datagrams: AsyncStream<Datagram>

    package init(port: UInt16 = 0, interfaceIndex: UInt32? = nil) throws(SocketError) {
        let descriptor = Darwin.socket(AF_INET, SOCK_DGRAM, 0)
        guard descriptor >= 0 else { throw .bindFailed(errnoName(errno)) }
        let (boundPort, setupError) = Self.prepare(descriptor, port: port, interfaceIndex: interfaceIndex)
        guard let boundPort else {
            Darwin.close(descriptor)
            throw .bindFailed(setupError)
        }

        let queue = DispatchQueue(label: "Swiftail.DatagramSocket")
        let sendQueue = DispatchQueue(label: "Swiftail.DatagramSocket.send")
        let received = BoundedAsyncQueue<Datagram>(
            countLimit: Self.queuedDatagramLimit, byteLimit: Self.queuedByteLimit, byteCount: { $0.bytes.count }
        )
        let outgoing = BoundedAsyncQueue<OutgoingDatagram>(
            countLimit: Self.queuedDatagramLimit, byteLimit: Self.queuedByteLimit, byteCount: { $0.bytes.count }
        )
        datagrams = received.makeStream()
        let source = DispatchSource.makeReadSource(fileDescriptor: descriptor, queue: queue)
        let buffer = ReadBuffer()
        source.setEventHandler {
            Self.drain(descriptor, using: buffer, into: received)
        }
        source.setCancelHandler {
            Darwin.close(descriptor)
        }
        localPort = boundPort
        self.queue = queue
        self.sendQueue = sendQueue
        state = Mutex(Open(descriptor: descriptor, source: source, received: received, outgoing: outgoing))
        source.activate()
    }

    deinit {
        close()
    }

    package func send(_ bytes: [UInt8], to destination: IPEndpoint) throws(SocketError) {
        guard destination.address.isIPv4 else { throw .sendFailed(errnoName(EAFNOSUPPORT)) }
        let failure: Int32? = state.withLock { state in
            guard let state else { return EBADF }
            return Self.sendOne(bytes, to: destination, descriptor: state.descriptor)
        }
        if let failure { throw .sendFailed(errnoName(failure)) }
    }

    package func enqueue(_ datagrams: [OutgoingDatagram]) {
        guard let outgoing = state.withLock({ $0?.outgoing }) else { return }
        let eligible = datagrams.filter { $0.bytes.count <= Self.maximumDatagramSize }
        guard outgoing.append(contentsOf: eligible) else { return }
        sendQueue.async {
            self.sendQueued()
        }
    }

    package func takeQueuedDatagrams() -> [Datagram] {
        state.withLock { $0?.received }?.takeAll() ?? []
    }

    var sendBufferSize: Int32 {
        socketBufferSize(option: SO_SNDBUF)
    }

    var receiveBufferSize: Int32 {
        socketBufferSize(option: SO_RCVBUF)
    }

    package func close() {
        let opened = state.withLock { state in
            defer { state = nil }
            return state
        }
        opened?.received.finish()
        opened?.outgoing.finish()
        opened?.source.cancel()
    }

    package func closeAfterSending() {
        sendQueue.async {
            self.sendQueued()
            self.close()
        }
    }

    private func sendQueued() {
        while let opened = state.withLock({ $0 }) {
            let batch = opened.outgoing.takeAll()
            guard !batch.isEmpty else { return }
            for datagram in batch {
                guard datagram.destination.address.isIPv4 else { continue }
                var attempt = 0
                while true {
                    let result: Int32? = state.withLock { current in
                        guard let current, current.descriptor == opened.descriptor else { return EBADF }
                        return Self.sendOne(datagram.bytes, to: datagram.destination, descriptor: current.descriptor)
                    }
                    guard let result else { break }
                    if result == EBADF { return }
                    guard (result == ENOBUFS || result == EAGAIN), attempt < Self.transientSendRetryLimit else { break }
                    attempt += 1
                    usleep(Self.transientSendRetryDelayMicroseconds)
                }
            }
        }
    }

    private func socketBufferSize(option: Int32) -> Int32 {
        state.withLock { current in
            guard let current else { return 0 }
            var value: Int32 = 0
            var length = socklen_t(MemoryLayout<Int32>.size)
            guard getsockopt(current.descriptor, SOL_SOCKET, option, &value, &length) == 0 else { return 0 }
            return value
        }
    }

    private static func prepare(
        _ descriptor: Int32, port: UInt16, interfaceIndex: UInt32?
    ) -> (port: UInt16?, error: String) {
        if let setupError = configureNonBlockingAndNoSIGPIPE(descriptor) {
            return (nil, errnoName(setupError))
        }
        configureSocketBuffers(descriptor)
        if var interfaceIndex {
            guard setsockopt(
                descriptor, IPPROTO_IP, IP_BOUND_IF, &interfaceIndex, socklen_t(MemoryLayout<UInt32>.size)
            ) == 0 else { return (nil, errnoName(errno)) }
        }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        address.sin_addr = in_addr(s_addr: INADDR_ANY)
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(descriptor, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0 else { return (nil, errnoName(errno)) }
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let named = withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(descriptor, $0, &length) }
        }
        guard named == 0 else { return (nil, errnoName(errno)) }
        return (UInt16(bigEndian: address.sin_port), "")
    }

    static func configureNonBlockingAndNoSIGPIPE(_ descriptor: Int32) -> Int32? {
        let flags = fcntl(descriptor, F_GETFL)
        guard flags >= 0, fcntl(descriptor, F_SETFL, flags | O_NONBLOCK) >= 0 else { return errno }
        var noSignal: Int32 = 1
        guard setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &noSignal, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
            return errno
        }
        return nil
    }

    private static func configureSocketBuffers(_ descriptor: Int32) {
        for option in [SO_SNDBUF, SO_RCVBUF] {
            for size in preferredSocketBufferSizes {
                var requested = size
                if setsockopt(descriptor, SOL_SOCKET, option, &requested, socklen_t(MemoryLayout<Int32>.size)) == 0 {
                    break
                }
            }
        }
    }

    private static func drain(_ descriptor: Int32, using buffer: ReadBuffer, into output: BoundedAsyncQueue<Datagram>) {
        buffer.bytes.withLock { bytes in
            while true {
                switch receiveOne(descriptor, into: &bytes) {
                case .datagram(let count, let source):
                    output.push((Array(bytes[..<count]), source))
                case .ignored, .failed(EINTR):
                    continue
                case .failed(EAGAIN):
                    return
                case .failed:
                    output.finish()
                    return
                }
            }
        }
    }

    private final class ReadBuffer: Sendable {
        let bytes = Mutex([UInt8](repeating: 0, count: DatagramSocket.maximumDatagramSize))
    }

    private enum Received {
        case datagram(count: Int, source: IPEndpoint)
        case ignored
        case failed(Int32)
    }

    private static func receiveOne(_ descriptor: Int32, into buffer: inout [UInt8]) -> Received {
        var address = sockaddr_in()
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let count = buffer.withUnsafeMutableBytes { bytes in
            withUnsafeMutablePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    recvfrom(descriptor, bytes.baseAddress, bytes.count, 0, $0, &length)
                }
            }
        }
        guard count >= 0 else { return .failed(errno) }
        guard address.sin_family == sa_family_t(AF_INET),
              let ip = IPAddress(bytes: UInt32(bigEndian: address.sin_addr.s_addr).bigEndianBytes)
        else { return .ignored }
        return .datagram(count: count, source: IPEndpoint(address: ip, port: UInt16(bigEndian: address.sin_port)))
    }

    private static func sendOne(_ bytes: [UInt8], to destination: IPEndpoint, descriptor: Int32) -> Int32? {
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = destination.port.bigEndian
        address.sin_addr.s_addr = UInt32(bigEndianBytes: destination.address.bytes).bigEndian
        let sent = bytes.withUnsafeBytes { payload in
            withUnsafePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    sendto(descriptor, payload.baseAddress, payload.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        if sent < 0 { return errno }
        return sent == bytes.count ? nil : EMSGSIZE
    }
}

func errnoName(_ code: Int32) -> String {
    switch code {
    case EACCES: "EACCES"
    case EADDRINUSE: "EADDRINUSE"
    case EADDRNOTAVAIL: "EADDRNOTAVAIL"
    case EAFNOSUPPORT: "EAFNOSUPPORT"
    case EAGAIN: "EAGAIN"
    case EBADF: "EBADF"
    case ECONNREFUSED: "ECONNREFUSED"
    case ECONNRESET: "ECONNRESET"
    case EHOSTDOWN: "EHOSTDOWN"
    case EHOSTUNREACH: "EHOSTUNREACH"
    case EINVAL: "EINVAL"
    case EMFILE: "EMFILE"
    case EMSGSIZE: "EMSGSIZE"
    case ENETDOWN: "ENETDOWN"
    case ENETUNREACH: "ENETUNREACH"
    case ENFILE: "ENFILE"
    case ENOBUFS: "ENOBUFS"
    case ENOMEM: "ENOMEM"
    case ENXIO: "ENXIO"
    case EPIPE: "EPIPE"
    case EPERM: "EPERM"
    default: "errno \(code)"
    }
}
