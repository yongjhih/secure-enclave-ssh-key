import Foundation
import Darwin

public enum AgentClientError: Error, LocalizedError {
    case couldNotConnect(String)
    case agentLaunchFailed(String)
    case invalidResponse
    case agentError(String)

    public var errorDescription: String? {
        switch self {
        case .couldNotConnect(let msg):
            return "Could not connect to se-ssh-key agent: \(msg)"
        case .agentLaunchFailed(let msg):
            return "Failed to start se-ssh-key agent: \(msg)"
        case .invalidResponse:
            return "Received invalid response from se-ssh-key agent"
        case .agentError(let msg):
            return msg
        }
    }
}

public final class AgentClient {
    private let store: ConfigStore
    private let executablePath: String?

    public init(store: ConfigStore, executablePath: String? = nil) {
        self.store = store
        self.executablePath = executablePath
    }

    public func send(_ request: AgentRequest, autoStart: Bool = true) throws -> AgentResponse {
        do {
            return try sendOnce(request)
        } catch {
            guard autoStart else { throw error }
            try spawnDaemon()
            let deadline = Date().addingTimeInterval(3.0)
            while Date() < deadline {
                if let resp = try? sendOnce(request) {
                    return resp
                }
                usleep(50_000)
            }
            return try sendOnce(request)
        }
    }

    public func isRunning() -> Bool {
        (try? sendOnce(AgentRequest(action: .status)).ok) == true
    }

    private func sendOnce(_ request: AgentRequest) throws -> AgentResponse {
        signal(SIGPIPE, SIG_IGN)
        let sockPath = store.socketURL.path
        guard sockPath.utf8.count < 104 else {
            throw AgentClientError.couldNotConnect("Socket path too long: \(sockPath)")
        }

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw AgentClientError.couldNotConnect("socket() failed")
        }
        defer { Darwin.close(fd) }

        // Allow up to 150s for interactive Touch ID / Passkey confirmation
        var tv = timeval(tv_sec: 150, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in
            let utf8 = Array(sockPath.utf8)
            for i in 0..<utf8.count {
                buf[i] = utf8[i]
            }
            buf[utf8.count] = 0
        }

        let res = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard res == 0 else {
            throw AgentClientError.couldNotConnect(String(cString: strerror(errno)))
        }

        var payload = try JSONEncoder().encode(request)
        payload.append(0x0A)
        try writeAll(fd: fd, data: payload)

        var responseData = Data()
        var buf = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = Darwin.read(fd, &buf, buf.count)
            if n <= 0 { break }
            var foundNewline = false
            for i in 0..<n {
                if buf[i] == 0x0A {
                    foundNewline = true
                    break
                }
                responseData.append(buf[i])
            }
            if foundNewline { break }
        }

        guard !responseData.isEmpty else {
            throw AgentClientError.invalidResponse
        }
        let resp = try JSONDecoder().decode(AgentResponse.self, from: responseData)
        return resp
    }

    private func writeAll(fd: Int32, data: Data) throws {
        var sendError: Int32?
        data.withUnsafeBytes { ptr in
            guard let base = ptr.baseAddress else { return }
            var sent = 0
            while sent < data.count {
                let n = Darwin.write(fd, base.advanced(by: sent), data.count - sent)
                if n <= 0 {
                    sendError = errno
                    break
                }
                sent += n
            }
        }
        if let err = sendError {
            throw AgentClientError.couldNotConnect(String(cString: strerror(err)))
        }
    }

    private func spawnDaemon() throws {
        try store.ensureHomeDirectory()
        let execPath = executablePath ?? Bundle.main.executablePath ?? CommandLine.arguments[0]

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: execPath)
        proc.arguments = ["agent", "--foreground"]

        var env = ProcessInfo.processInfo.environment
        env["SE_SSH_KEY_HOME"] = store.homeDir.path
        proc.environment = env

        let devNull = FileHandle(forReadingAtPath: "/dev/null")
        proc.standardInput = devNull
        FileManager.default.createFile(atPath: store.logURL.path, contents: nil, attributes: [
            .posixPermissions: 0o600
        ])
        if let logHandle = FileHandle(forWritingAtPath: store.logURL.path) {
            logHandle.seekToEndOfFile()
            proc.standardOutput = logHandle
            proc.standardError = logHandle
        } else {
            proc.standardOutput = FileHandle(forWritingAtPath: "/dev/null")
            proc.standardError = FileHandle(forWritingAtPath: "/dev/null")
        }

        do {
            try proc.run()
        } catch {
            throw AgentClientError.agentLaunchFailed(error.localizedDescription)
        }
    }
}
