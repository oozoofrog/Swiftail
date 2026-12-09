extension HTTP2ClientConnection {
    mutating func handle(_ frame: Frame, events: inout [Event]) throws(HTTP2Error) {
        if !hasReceivedSettings {
            guard case .settings = frame else { throw .connection(.protocolError) }
        }
        if headerBlock != nil {
            guard case .continuation(let stream, let fragment, let endHeaders) = frame, stream == headerBlock?.stream else {
                throw .connection(.protocolError)
            }
            try appendToHeaderBlock(fragment, endHeaders: endHeaders, events: &events)
            return
        }

        switch frame {
        case .data(let id, let payload, let endStream, let flowControlledLength):
            try receiveData(id, payload, endStream: endStream, flowControlledLength: flowControlledLength, events: &events)
        case .headers(let id, let fragment, let endStream, let endHeaders):
            try requireNotIdle(id)
            headerBlock = HeaderBlockInProgress(stream: id, bytes: [], endStream: endStream)
            try appendToHeaderBlock(fragment, endHeaders: endHeaders, events: &events)
        case .continuation:
            throw .connection(.protocolError)
        case .rstStream(let id, let code):
            try requireNotIdle(id)
            if streams.removeValue(forKey: id) != nil {
                events.append(.streamClosed(id, resetCode: code))
            }
        case .settings(let settings):
            try applyPeerSettings(settings)
        case .settingsAcknowledgement, .priority, .unknown:
            break
        case .pushPromise:
            throw .connection(.protocolError)
        case .ping(let ack, let data):
            if !ack { queueControl(FrameEncoder.pingAcknowledgement(data)) }
        case .goAway(let lastStreamID, let code):
            if phase == .open { phase = .draining }
            streams = streams.filter { $0.key.rawValue <= lastStreamID.rawValue }
            events.append(.goAway(lastStreamID: lastStreamID, code: code))
        case .windowUpdate(let id, let increment):
            try receiveWindowUpdate(id, increment: Int(increment), events: &events)
        }
    }

    private func requireNotIdle(_ id: HTTP2StreamID) throws(HTTP2Error) {
        guard id.rawValue % 2 == 1, id.rawValue < nextStreamID else { throw .connection(.protocolError) }
    }

    private mutating func queueControl(_ frame: [UInt8]) {
        outbound += frame
        pendingControlBytes += frame.count
    }

    private mutating func receiveData(
        _ id: HTTP2StreamID, _ payload: [UInt8], endStream: Bool, flowControlledLength: Int, events: inout [Event]
    ) throws(HTTP2Error) {
        try requireNotIdle(id)
        pendingConnectionWindowCredit += flowControlledLength
        guard let stream = streams[id] else { return }
        guard stream.hasReceivedHead else {
            resetStream(id, code: .protocolError, events: &events)
            return
        }
        let received = stream.receivedBodyLength + payload.count
        if let declared = stream.declaredBodyLength, received > declared {
            resetStream(id, code: .protocolError, events: &events)
            return
        }
        streams[id]?.receivedBodyLength = received
        if !endStream { streams[id]?.pendingWindowCredit += flowControlledLength }
        if !payload.isEmpty { events.append(.responseData(id, payload)) }
        if endStream { finishResponse(id, events: &events) }
    }

    private mutating func appendToHeaderBlock(_ fragment: [UInt8], endHeaders: Bool, events: inout [Event]) throws(HTTP2Error) {
        guard var block = headerBlock else { throw .connection(.protocolError) }
        guard block.bytes.count + fragment.count <= Self.maximumHeaderBlockSize else { throw .connection(.enhanceYourCalm) }
        block.bytes += fragment
        guard endHeaders else {
            headerBlock = block
            return
        }
        headerBlock = nil
        let fields: [HeaderField]
        do throws(HPACKError) {
            fields = try decoder.decode(block.bytes)
        } catch {
            throw .connection(error == .headerListTooLarge ? .enhanceYourCalm : .compressionError)
        }
        receiveHeaders(block.stream, fields, endStream: block.endStream, events: &events)
    }

    private mutating func receiveHeaders(_ id: HTTP2StreamID, _ fields: [HeaderField], endStream: Bool, events: inout [Event]) {
        guard let stream = streams[id] else { return }
        guard !stream.hasReceivedHead else {
            guard endStream, fields.allSatisfy({ $0.name.utf8.first != UInt8(ascii: ":") && HeaderValidation.isValid($0) }) else {
                resetStream(id, code: .protocolError, events: &events)
                return
            }
            finishResponse(id, events: &events)
            return
        }
        guard let head = ResponseHead(validating: fields) else {
            resetStream(id, code: .protocolError, events: &events)
            return
        }
        if (100...199).contains(head.status) {
            if endStream || head.status == 101 { resetStream(id, code: .protocolError, events: &events) }
            return
        }
        streams[id]?.hasReceivedHead = true
        let hasNoBody = stream.isHeadRequest || head.status == 204 || head.status == 304
        streams[id]?.declaredBodyLength = hasNoBody ? nil : head.contentLength
        events.append(.responseHead(id, status: head.status, headers: head.headers))
        if endStream { finishResponse(id, events: &events) }
    }

    private mutating func finishResponse(_ id: HTTP2StreamID, events: inout [Event]) {
        if let stream = streams[id], let declared = stream.declaredBodyLength, stream.receivedBodyLength != declared {
            resetStream(id, code: .protocolError, events: &events)
            return
        }
        events.append(.streamClosed(id, resetCode: nil))
        if let stream = streams.removeValue(forKey: id), stream.unsentBody != nil {
            queueControl(FrameEncoder.rstStream(id, code: .cancel))
        }
    }

    private mutating func resetStream(_ id: HTTP2StreamID, code: HTTP2ErrorCode, events: inout [Event]) {
        guard streams.removeValue(forKey: id) != nil else { return }
        queueControl(FrameEncoder.rstStream(id, code: code))
        events.append(.streamClosed(id, resetCode: code.rawValue))
    }

    private mutating func applyPeerSettings(_ settings: [Frame.Setting]) throws(HTTP2Error) {
        hasReceivedSettings = true
        for setting in settings {
            let windowDelta = try peerSettings.apply(setting)
            guard windowDelta != 0 else { continue }
            for id in streams.keys {
                guard streams[id]?.sendWindow.adjust(by: windowDelta) == true else { throw .connection(.flowControlError) }
            }
        }
        queueControl(FrameEncoder.settingsAcknowledgement())
        sendPendingBodies()
    }

    private mutating func receiveWindowUpdate(_ id: HTTP2StreamID, increment: Int, events: inout [Event]) throws(HTTP2Error) {
        if id == .connection {
            guard increment > 0 else { throw .connection(.protocolError) }
            guard sendWindow.adjust(by: increment) else { throw .connection(.flowControlError) }
            sendPendingBodies()
            return
        }
        try requireNotIdle(id)
        guard streams[id] != nil else { return }
        guard increment > 0 else {
            resetStream(id, code: .protocolError, events: &events)
            return
        }
        guard streams[id]?.sendWindow.adjust(by: increment) == true else {
            resetStream(id, code: .flowControlError, events: &events)
            return
        }
        sendBody(of: id)
    }
}
