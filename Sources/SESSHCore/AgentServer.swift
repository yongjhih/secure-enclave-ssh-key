import Foundation
import Darwin

public enum AgentServerError: Error, LocalizedError {
    case socketPathTooLong(String)
    case socketFailed(Int32)
    case bindFailed(Int32)
    case listenFailed(Int32)

    public var errorDescription: String? {
        switch self {
        case .socketPathTooLong(let p):
            return "Unix socket path exceeds macOS 104-byte limit: \(p)"
        case .socketFailed(let e):
            return "socket() failed: \(String(cString: strerror(e)))"
        case .bindFailed(let e):
            return "bind() failed: \(String(cString: strerror(e)))"
        case .listenFailed(let e):
            return "listen() failed: \(String(cString: strerror(e)))"
        }
    }
}

/// Local per-user Unix domain socket daemon serving Secure Enclave SSHSIG signing requests,
/// with an optional authenticated localhost (`127.0.0.1`) TCP bridge for Docker / Dev Containers.
/// Intentionally does NOT speak the OpenSSH `SSH_AUTH_SOCK` authentication protocol.
public final class AgentServer {
    private let store: ConfigStore
    private let session: AgentSession
    private let tcpPort: UInt16?
    private var listenFD: Int32 = -1
    private var tcpListenFD: Int32 = -1
    private var bridgeToken: String?
    private var shouldStop = false
    private let stopLock = NSLock()

    public init(store: ConfigStore, session: AgentSession, tcpPort: UInt16? = nil) {
        self.store = store
        self.session = session
        self.tcpPort = tcpPort
    }

    public func start() throws {
        try store.ensureHomeDirectory()
        signal(SIGPIPE, SIG_IGN)

        let sockPath = store.socketURL.path
        guard sockPath.utf8.count < 104 else {
            throw AgentServerError.socketPathTooLong(sockPath)
        }

        // Remove stale socket if present
        unlink(sockPath)

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw AgentServerError.socketFailed(errno)
        }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in
            let utf8 = Array(sockPath.utf8)
            for i in 0..<utf8.count {
                buf[i] = utf8[i]
            }
            buf[utf8.count] = 0
        }

        let bindRes = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindRes == 0 else {
            let err = errno
            Darwin.close(fd)
            throw AgentServerError.bindFailed(err)
        }

        chmod(sockPath, 0o600)

        guard Darwin.listen(fd, 16) == 0 else {
            let err = errno
            Darwin.close(fd)
            unlink(sockPath)
            throw AgentServerError.listenFailed(err)
        }

        self.listenFD = fd

        // Optional localhost TCP bridge for Docker / Dev Container signing
        if let requestedPort = tcpPort {
            let token = try store.ensureBridgeToken()
            self.bridgeToken = token
            let (tfd, actualPort) = try bindLocalhostTCP(port: requestedPort)
            self.tcpListenFD = tfd
            try? "\(actualPort)\n".write(to: store.bridgePortURL, atomically: true, encoding: .utf8)
            chmod(store.bridgePortURL.path, 0o600)
        }

        try? "\(getpid())\n".write(to: store.pidURL, atomically: true, encoding: .utf8)
        chmod(store.pidURL.path, 0o600)

        defer {
            session.lock()
            if listenFD >= 0 {
                Darwin.close(listenFD)
                listenFD = -1
            }
            if tcpListenFD >= 0 {
                Darwin.close(tcpListenFD)
                tcpListenFD = -1
            }
            unlink(sockPath)
            try? FileManager.default.removeItem(at: store.pidURL)
            try? FileManager.default.removeItem(at: store.bridgePortURL)
        }

        while !isStopped() {
            var pfds: [pollfd] = [pollfd(fd: fd, events: Int16(POLLIN), revents: 0)]
            if tcpListenFD >= 0 {
                pfds.append(pollfd(fd: tcpListenFD, events: Int16(POLLIN), revents: 0))
            }

            let ready = pfds.withUnsafeMutableBufferPointer { buf in
                Darwin.poll(buf.baseAddress, nfds_t(buf.count), 500)
            }
            if ready < 0 {
                if errno == EINTR { continue }
                break
            }
            if ready == 0 {
                continue
            }

            if (pfds[0].revents & Int16(POLLIN)) != 0 {
                let clientFD = Darwin.accept(fd, nil, nil)
                if clientFD >= 0 {
                    handleClient(fd: clientFD, isTCP: false)
                }
            }
            if pfds.count > 1, (pfds[1].revents & Int16(POLLIN)) != 0 {
                let clientFD = Darwin.accept(tcpListenFD, nil, nil)
                if clientFD >= 0 {
                    handleClient(fd: clientFD, isTCP: true)
                }
            }
        }
    }

    public func stop() {
        stopLock.lock()
        shouldStop = true
        stopLock.unlock()
    }

    private func isStopped() -> Bool {
        stopLock.lock()
        defer { stopLock.unlock() }
        return shouldStop
    }

    private func bindLocalhostTCP(port: UInt16) throws -> (Int32, UInt16) {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw AgentServerError.socketFailed(errno)
        }
        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let bindRes = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRes == 0 else {
            let err = errno
            Darwin.close(fd)
            throw AgentServerError.bindFailed(err)
        }
        guard Darwin.listen(fd, 16) == 0 else {
            let err = errno
            Darwin.close(fd)
            throw AgentServerError.listenFailed(err)
        }

        var assigned = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &assigned) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.getsockname(fd, $0, &len)
            }
        }
        return (fd, UInt16(bigEndian: assigned.sin_port))
    }

    private func constantTimeEquals(_ a: String, _ b: String) -> Bool {
        let ab = Array(a.utf8)
        let bb = Array(b.utf8)
        guard ab.count == bb.count, !ab.isEmpty else { return false }
        var diff: UInt8 = 0
        for i in 0..<ab.count {
            diff |= ab[i] ^ bb[i]
        }
        return diff == 0
    }

    private func handleClient(fd: Int32, isTCP: Bool) {
        defer { Darwin.close(fd) }

        if !isTCP {
            // Enforce same-user peer credentials on Unix domain socket
            var peerUID: uid_t = 0
            var peerGID: gid_t = 0
            guard Darwin.getpeereid(fd, &peerUID, &peerGID) == 0, peerUID == geteuid() else {
                sendResponse(.failure("Unauthorized peer UID"), fd: fd)
                return
            }
        }

        guard let line = readLine(fd: fd) else {
            return
        }

        let request: AgentRequest
        do {
            request = try JSONDecoder().decode(AgentRequest.self, from: line)
        } catch {
            sendResponse(.failure("Malformed request: \(error.localizedDescription)"), fd: fd)
            return
        }

        if isTCP {
            guard let expected = bridgeToken,
                  let provided = request.authToken,
                  constantTimeEquals(provided, expected) else {
                sendResponse(.failure("Unauthorized TCP bridge token"), fd: fd)
                return
            }
            // Do not allow remote container clients to shut down the host agent
            if request.action == .shutdown {
                sendResponse(.failure("Shutdown is restricted to local Unix socket"), fd: fd)
                return
            }
        }

        let response = dispatch(request)
        sendResponse(response, fd: fd)
    }

    private func dispatch(_ request: AgentRequest) -> AgentResponse {
        do {
            switch request.action {
            case .status:
                let info = try session.status()
                return .success(status: info)

            case .unlock:
                let info = try session.unlock(
                    method: request.authMethod ?? .auto,
                    reason: request.reason
                )
                return .success(status: info)

            case .lock:
                session.lock()
                let info = try session.status()
                return .success(status: info)

            case .sign:
                guard let b64 = request.payloadBase64, let payload = Data(base64Encoded: b64) else {
                    return .failure("Missing or invalid payloadBase64")
                }
                let rawSig = try session.sign(
                    data: payload,
                    keyID: request.keyID,
                    authMethod: request.authMethod ?? .auto,
                    reason: request.reason
                )
                return .success(signatureBase64: rawSig.base64EncodedString())

            case .shutdown:
                stop()
                return .success()
            }
        } catch {
            return .failure(error.localizedDescription)
        }
    }

    private func readLine(fd: Int32) -> Data? {
        var tv = timeval(tv_sec: 10, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var data = Data()
        var buf = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = Darwin.read(fd, &buf, buf.count)
            if n <= 0 { break }
            for i in 0..<n {
                if buf[i] == 0x0A { // '\n'
                    return data
                }
                data.append(buf[i])
            }
            if data.count > 10 * 1024 * 1024 { // 10 MB safety cap
                return nil
            }
        }
        return data.isEmpty ? nil : data
    }

    private func sendResponse(_ response: AgentResponse, fd: Int32) {
        guard var encoded = try? JSONEncoder().encode(response) else { return }
        encoded.append(0x0A)
        encoded.withUnsafeBytes { ptr in
            guard let base = ptr.baseAddress else { return }
            var sent = 0
            while sent < encoded.count {
                let n = Darwin.write(fd, base.advanced(by: sent), encoded.count - sent)
                if n <= 0 { break }
                sent += n
            }
        }
    }
}
