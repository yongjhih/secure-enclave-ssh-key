import Foundation
import CryptoKit
import AppKit
import Darwin

// MARK: - Base64URL Helpers

public extension Data {
    func base64URLEncodedString() -> String {
        base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    init?(base64URLEncoded string: String) {
        var b64 = string
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = b64.count % 4
        if rem > 0 {
            b64.append(String(repeating: "=", count: 4 - rem))
        }
        self.init(base64Encoded: b64)
    }
}

// MARK: - Minimal RFC 8949 CBOR Decoder

public enum CBORError: Error, LocalizedError {
    case unexpectedEndOfInput
    case unsupportedAdditionalInfo(UInt8)
    case invalidUTF8
    case unsupportedMajorType(UInt8)

    public var errorDescription: String? {
        switch self {
        case .unexpectedEndOfInput: return "Unexpected end of CBOR input"
        case .unsupportedAdditionalInfo(let info): return "Unsupported CBOR additional info: \(info)"
        case .invalidUTF8: return "Invalid UTF-8 string in CBOR"
        case .unsupportedMajorType(let mt): return "Unsupported CBOR major type: \(mt)"
        }
    }
}

public indirect enum CBORValue: Equatable, Sendable {
    case unsigned(UInt64)
    case negative(Int64)
    case bytes(Data)
    case text(String)
    case array([CBORValue])
    case map([(CBORValue, CBORValue)])
    case bool(Bool)
    case null

    public static func == (lhs: CBORValue, rhs: CBORValue) -> Bool {
        switch (lhs, rhs) {
        case (.unsigned(let a), .unsigned(let b)): return a == b
        case (.negative(let a), .negative(let b)): return a == b
        case (.bytes(let a), .bytes(let b)): return a == b
        case (.text(let a), .text(let b)): return a == b
        case (.array(let a), .array(let b)): return a == b
        case (.bool(let a), .bool(let b)): return a == b
        case (.null, .null): return true
        case (.map(let a), .map(let b)):
            guard a.count == b.count else { return false }
            return zip(a, b).allSatisfy { $0.0 == $1.0 && $0.1 == $1.1 }
        default: return false
        }
    }

    public func mapValue(for key: CBORValue) -> CBORValue? {
        guard case .map(let pairs) = self else { return nil }
        return pairs.first(where: { $0.0 == key })?.1
    }

    public var intValue: Int64? {
        switch self {
        case .unsigned(let u) where u <= UInt64(Int64.max): return Int64(u)
        case .negative(let n): return n
        default: return nil
        }
    }

    public var bytesValue: Data? {
        if case .bytes(let d) = self { return d }
        return nil
    }
}

public struct CBORDecoder {
    private let bytes: [UInt8]
    public private(set) var offset: Int = 0

    public init(_ data: Data) {
        self.bytes = Array(data)
    }

    public mutating func decode() throws -> CBORValue {
        let initial = try readByte()
        let majorType = initial >> 5
        let additional = initial & 0x1F

        switch majorType {
        case 0:
            let val = try readUInt(additional: additional)
            return .unsigned(val)
        case 1:
            let val = try readUInt(additional: additional)
            guard val <= UInt64(Int64.max) else {
                throw CBORError.unsupportedAdditionalInfo(additional)
            }
            return .negative(-1 - Int64(val))
        case 2:
            let len = Int(try readUInt(additional: additional))
            return .bytes(try readBytes(count: len))
        case 3:
            let len = Int(try readUInt(additional: additional))
            let raw = try readBytes(count: len)
            guard let str = String(data: raw, encoding: .utf8) else {
                throw CBORError.invalidUTF8
            }
            return .text(str)
        case 4:
            let count = Int(try readUInt(additional: additional))
            var items: [CBORValue] = []
            items.reserveCapacity(min(count, 64))
            for _ in 0..<count {
                items.append(try decode())
            }
            return .array(items)
        case 5:
            let count = Int(try readUInt(additional: additional))
            var pairs: [(CBORValue, CBORValue)] = []
            pairs.reserveCapacity(min(count, 64))
            for _ in 0..<count {
                let k = try decode()
                let v = try decode()
                pairs.append((k, v))
            }
            return .map(pairs)
        case 6:
            _ = try readUInt(additional: additional)
            return try decode()
        case 7:
            switch additional {
            case 20: return .bool(false)
            case 21: return .bool(true)
            case 22, 23: return .null
            case 25: _ = try readBytes(count: 2); return .null
            case 26: _ = try readBytes(count: 4); return .null
            case 27: _ = try readBytes(count: 8); return .null
            default:
                throw CBORError.unsupportedAdditionalInfo(additional)
            }
        default:
            throw CBORError.unsupportedMajorType(majorType)
        }
    }

    private mutating func readByte() throws -> UInt8 {
        guard offset < bytes.count else { throw CBORError.unexpectedEndOfInput }
        defer { offset += 1 }
        return bytes[offset]
    }

    private mutating func readBytes(count: Int) throws -> Data {
        guard count >= 0, offset + count <= bytes.count else {
            throw CBORError.unexpectedEndOfInput
        }
        let slice = bytes[offset..<(offset + count)]
        offset += count
        return Data(slice)
    }

    private mutating func readUInt(additional: UInt8) throws -> UInt64 {
        switch additional {
        case 0..<24:
            return UInt64(additional)
        case 24:
            return UInt64(try readByte())
        case 25:
            let d = try readBytes(count: 2)
            return (UInt64(d[0]) << 8) | UInt64(d[1])
        case 26:
            let d = try readBytes(count: 4)
            return (UInt64(d[0]) << 24) | (UInt64(d[1]) << 16) | (UInt64(d[2]) << 8) | UInt64(d[3])
        case 27:
            let d = try readBytes(count: 8)
            var v: UInt64 = 0
            for b in d { v = (v << 8) | UInt64(b) }
            return v
        default:
            throw CBORError.unsupportedAdditionalInfo(additional)
        }
    }
}

// MARK: - WebAuthn Cryptographic Verifier

public enum WebAuthnError: Error, LocalizedError {
    case invalidClientData(String)
    case challengeMismatch
    case originMismatch(expected: String, actual: String)
    case rpIDHashMismatch
    case userNotPresent
    case userNotVerified
    case missingAttestedCredentialData
    case invalidAuthDataLength(Int)
    case unsupportedCOSEKey(String)
    case credentialIDMismatch
    case signCountRollback(previous: UInt32, current: UInt32)
    case invalidSignature
    case noPasskeyRegistered
    case serverError(String)
    case timedOut
    case userCancelled(String)

    public var errorDescription: String? {
        switch self {
        case .invalidClientData(let msg): return "Invalid WebAuthn clientDataJSON: \(msg)"
        case .challengeMismatch: return "WebAuthn challenge mismatch"
        case .originMismatch(let exp, let act): return "WebAuthn origin mismatch (expected \(exp), got \(act))"
        case .rpIDHashMismatch: return "WebAuthn RP ID hash mismatch"
        case .userNotPresent: return "WebAuthn UP (User Present) flag was not set"
        case .userNotVerified: return "WebAuthn UV (User Verified) flag was not set"
        case .missingAttestedCredentialData: return "WebAuthn attestation missing attested credential data"
        case .invalidAuthDataLength(let n): return "Invalid WebAuthn authenticatorData length: \(n)"
        case .unsupportedCOSEKey(let msg): return "Unsupported Passkey COSE public key: \(msg) (ES256 / P-256 required)"
        case .credentialIDMismatch: return "WebAuthn credential ID does not match registered Passkey"
        case .signCountRollback(let prev, let cur): return "WebAuthn signCount rollback detected (prev=\(prev), current=\(cur))"
        case .invalidSignature: return "WebAuthn Passkey cryptographic signature verification failed"
        case .noPasskeyRegistered: return "No Passkey registered. Run `se-ssh-key passkey register` first."
        case .serverError(let msg): return "Local WebAuthn server error: \(msg)"
        case .timedOut: return "WebAuthn Passkey activation timed out"
        case .userCancelled(let msg): return "WebAuthn Passkey cancelled or failed in browser: \(msg)"
        }
    }
}

public enum WebAuthnVerifier {
    private struct ClientData: Decodable {
        let type: String
        let challenge: String
        let origin: String
    }

    public static func randomChallenge(byteCount: Int = 32) -> Data {
        var bytes = [UInt8](repeating: 0, count: byteCount)
        _ = SecRandomCopyBytes(kSecRandomDefault, byteCount, &bytes)
        return Data(bytes)
    }

    /// Verifies a WebAuthn `navigator.credentials.create` response and extracts the ES256 P-256 Passkey credential.
    public static func verifyRegistration(
        clientDataJSON: Data,
        attestationObject: Data,
        expectedChallenge: Data,
        expectedOrigin: String,
        expectedRPID: String,
        label: String
    ) throws -> PasskeyCredential {
        try verifyClientData(
            clientDataJSON: clientDataJSON,
            expectedType: "webauthn.create",
            expectedChallenge: expectedChallenge,
            expectedOrigin: expectedOrigin
        )

        var attDecoder = CBORDecoder(attestationObject)
        let attValue = try attDecoder.decode()
        guard let authData = attValue.mapValue(for: .text("authData"))?.bytesValue else {
            throw WebAuthnError.missingAttestedCredentialData
        }
        guard authData.count >= 55 else {
            throw WebAuthnError.invalidAuthDataLength(authData.count)
        }

        let rpHash = authData.prefix(32)
        let expectedHash = Data(SHA256.hash(data: Data(expectedRPID.utf8)))
        guard rpHash == expectedHash else {
            throw WebAuthnError.rpIDHashMismatch
        }

        let flags = authData[32]
        guard (flags & 0x01) != 0 else { throw WebAuthnError.userNotPresent }
        guard (flags & 0x40) != 0 else { throw WebAuthnError.missingAttestedCredentialData }

        let signCount = readUInt32BE(authData, offset: 33)
        let credIDLen = Int(readUInt16BE(authData, offset: 53))
        let credIDStart = 55
        let credIDEnd = credIDStart + credIDLen
        guard authData.count > credIDEnd else {
            throw WebAuthnError.invalidAuthDataLength(authData.count)
        }

        let credentialID = Data(authData[credIDStart..<credIDEnd])
        let coseKeyData = Data(authData[credIDEnd...])
        let publicKeyX963 = try extractP256PublicKeyFromCOSE(coseKeyData)

        // Validate it parses cleanly as a CryptoKit P-256 public key
        _ = try P256.Signing.PublicKey(x963Representation: publicKeyX963)

        return PasskeyCredential(
            credentialIDBase64URL: credentialID.base64URLEncodedString(),
            publicKeyX963Base64: publicKeyX963.base64EncodedString(),
            rpID: expectedRPID,
            signCount: signCount,
            label: label
        )
    }

    /// Verifies a WebAuthn `navigator.credentials.get` assertion against a registered ES256 P-256 Passkey.
    /// Returns the updated `signCount`.
    public static func verifyAssertion(
        credential: PasskeyCredential,
        credentialID: Data,
        clientDataJSON: Data,
        authenticatorData: Data,
        signatureDER: Data,
        expectedChallenge: Data,
        expectedOrigin: String,
        requireUserVerification: Bool = true
    ) throws -> UInt32 {
        guard credentialID.base64URLEncodedString() == credential.credentialIDBase64URL else {
            throw WebAuthnError.credentialIDMismatch
        }

        try verifyClientData(
            clientDataJSON: clientDataJSON,
            expectedType: "webauthn.get",
            expectedChallenge: expectedChallenge,
            expectedOrigin: expectedOrigin
        )

        guard authenticatorData.count >= 37 else {
            throw WebAuthnError.invalidAuthDataLength(authenticatorData.count)
        }

        let rpHash = authenticatorData.prefix(32)
        let expectedHash = Data(SHA256.hash(data: Data(credential.rpID.utf8)))
        guard rpHash == expectedHash else {
            throw WebAuthnError.rpIDHashMismatch
        }

        let flags = authenticatorData[32]
        guard (flags & 0x01) != 0 else { throw WebAuthnError.userNotPresent }
        if requireUserVerification {
            guard (flags & 0x04) != 0 else { throw WebAuthnError.userNotVerified }
        }

        let newSignCount = readUInt32BE(authenticatorData, offset: 33)
        if newSignCount != 0 || credential.signCount != 0 {
            guard newSignCount > credential.signCount else {
                throw WebAuthnError.signCountRollback(previous: credential.signCount, current: newSignCount)
            }
        }

        guard let pubKeyX963 = Data(base64Encoded: credential.publicKeyX963Base64) else {
            throw WebAuthnError.unsupportedCOSEKey("stored public key invalid base64")
        }
        let pubKey = try P256.Signing.PublicKey(x963Representation: pubKeyX963)
        let signature: P256.Signing.ECDSASignature
        do {
            signature = try P256.Signing.ECDSASignature(derRepresentation: signatureDER)
        } catch {
            throw WebAuthnError.invalidSignature
        }

        let clientDataHash = Data(SHA256.hash(data: clientDataJSON))
        var signedPayload = Data(capacity: authenticatorData.count + clientDataHash.count)
        signedPayload.append(authenticatorData)
        signedPayload.append(clientDataHash)

        guard pubKey.isValidSignature(signature, for: signedPayload) else {
            throw WebAuthnError.invalidSignature
        }

        return newSignCount
    }

    public static func extractP256PublicKeyFromCOSE(_ coseData: Data) throws -> Data {
        var decoder = CBORDecoder(coseData)
        let value = try decoder.decode()
        guard case .map = value else {
            throw WebAuthnError.unsupportedCOSEKey("not a CBOR map")
        }
        guard value.mapValue(for: .unsigned(1))?.intValue == 2 else {
            throw WebAuthnError.unsupportedCOSEKey("kty != EC2 (2)")
        }
        guard value.mapValue(for: .unsigned(3))?.intValue == -7 else {
            throw WebAuthnError.unsupportedCOSEKey("alg != ES256 (-7)")
        }
        guard value.mapValue(for: .negative(-1))?.intValue == 1 else {
            throw WebAuthnError.unsupportedCOSEKey("crv != P-256 (1)")
        }
        guard let x = value.mapValue(for: .negative(-2))?.bytesValue, x.count == 32,
              let y = value.mapValue(for: .negative(-3))?.bytesValue, y.count == 32 else {
            throw WebAuthnError.unsupportedCOSEKey("missing 32-byte x/y coordinates")
        }
        var x963 = Data(capacity: 65)
        x963.append(0x04)
        x963.append(x)
        x963.append(y)
        return x963
    }

    private static func verifyClientData(
        clientDataJSON: Data,
        expectedType: String,
        expectedChallenge: Data,
        expectedOrigin: String
    ) throws {
        let parsed: ClientData
        do {
            parsed = try JSONDecoder().decode(ClientData.self, from: clientDataJSON)
        } catch {
            throw WebAuthnError.invalidClientData(error.localizedDescription)
        }
        guard parsed.type == expectedType else {
            throw WebAuthnError.invalidClientData("type=\(parsed.type), expected \(expectedType)")
        }
        guard parsed.challenge == expectedChallenge.base64URLEncodedString() else {
            throw WebAuthnError.challengeMismatch
        }
        guard parsed.origin == expectedOrigin else {
            throw WebAuthnError.originMismatch(expected: expectedOrigin, actual: parsed.origin)
        }
    }

    private static func readUInt16BE(_ data: Data, offset: Int) -> UInt16 {
        let base = data.startIndex + offset
        return (UInt16(data[base]) << 8) | UInt16(data[base + 1])
    }

    private static func readUInt32BE(_ data: Data, offset: Int) -> UInt32 {
        let base = data.startIndex + offset
        return (UInt32(data[base]) << 24) |
               (UInt32(data[base + 1]) << 16) |
               (UInt32(data[base + 2]) << 8) |
               UInt32(data[base + 3])
    }
}

// MARK: - Ephemeral Localhost WebAuthn Ceremony Server

public final class WebAuthnLocalServer {
    public struct RegistrationPayload: Decodable {
        let clientDataJSON: String
        let attestationObject: String
        let error: String?
    }

    public struct AssertionPayload: Decodable {
        let id: String
        let clientDataJSON: String
        let authenticatorData: String
        let signature: String
        let error: String?
    }

    public static func runRegistration(
        userName: String,
        displayName: String,
        label: String,
        timeoutSeconds: TimeInterval = 120
    ) throws -> PasskeyCredential {
        let challenge = WebAuthnVerifier.randomChallenge()
        let challengeB64URL = challenge.base64URLEncodedString()
        let userIDB64URL = WebAuthnVerifier.randomChallenge(byteCount: 16).base64URLEncodedString()

        let (serverFD, port) = try bindLocalhost()
        defer { Darwin.close(serverFD) }

        let origin = "http://localhost:\(port)"
        let html = makeRegistrationHTML(
            challenge: challengeB64URL,
            userID: userIDB64URL,
            userName: userName,
            displayName: displayName,
            label: label
        )

        let previousApp = NSWorkspace.shared.frontmostApplication
        openInBrowser(url: origin)
        fputs("[se-ssh-key] Passkey registration opened at \(origin) (complete in browser)...\n", stderr)

        let bodyData = try serveUntilCallback(serverFD: serverFD, html: html, timeoutSeconds: timeoutSeconds)
        usleep(350_000)
        closeTabIfOptedIn(urlPrefix: origin)
        restoreFocus(to: previousApp)
        let payload = try JSONDecoder().decode(RegistrationPayload.self, from: bodyData)
        if let err = payload.error, !err.isEmpty {
            throw WebAuthnError.userCancelled(err)
        }
        guard let clientData = Data(base64URLEncoded: payload.clientDataJSON),
              let attObj = Data(base64URLEncoded: payload.attestationObject) else {
            throw WebAuthnError.invalidClientData("Invalid base64url fields in registration callback")
        }

        return try WebAuthnVerifier.verifyRegistration(
            clientDataJSON: clientData,
            attestationObject: attObj,
            expectedChallenge: challenge,
            expectedOrigin: origin,
            expectedRPID: "localhost",
            label: label
        )
    }

    public static func runAuthentication(
        credential: PasskeyCredential,
        reason: String,
        timeoutSeconds: TimeInterval = 120
    ) throws -> UInt32 {
        let challenge = WebAuthnVerifier.randomChallenge()
        let challengeB64URL = challenge.base64URLEncodedString()

        let (serverFD, port) = try bindLocalhost()
        defer { Darwin.close(serverFD) }

        let origin = "http://localhost:\(port)"
        let html = makeAuthenticationHTML(
            challenge: challengeB64URL,
            credentialID: credential.credentialIDBase64URL,
            reason: reason
        )

        let previousApp = NSWorkspace.shared.frontmostApplication
        openInBrowser(url: origin)
        fputs("[se-ssh-key] Passkey activation opened at \(origin) (complete in browser)...\n", stderr)

        let bodyData = try serveUntilCallback(serverFD: serverFD, html: html, timeoutSeconds: timeoutSeconds)
        usleep(350_000)
        closeTabIfOptedIn(urlPrefix: origin)
        restoreFocus(to: previousApp)
        let payload = try JSONDecoder().decode(AssertionPayload.self, from: bodyData)
        if let err = payload.error, !err.isEmpty {
            throw WebAuthnError.userCancelled(err)
        }
        guard let credID = Data(base64URLEncoded: payload.id),
              let clientData = Data(base64URLEncoded: payload.clientDataJSON),
              let authData = Data(base64URLEncoded: payload.authenticatorData),
              let sig = Data(base64URLEncoded: payload.signature) else {
            throw WebAuthnError.invalidClientData("Invalid base64url fields in assertion callback")
        }

        return try WebAuthnVerifier.verifyAssertion(
            credential: credential,
            credentialID: credID,
            clientDataJSON: clientData,
            authenticatorData: authData,
            signatureDER: sig,
            expectedChallenge: challenge,
            expectedOrigin: origin,
            requireUserVerification: true
        )
    }

    private static func bindLocalhost() throws -> (Int32, UInt16) {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw WebAuthnError.serverError("socket() failed: \(errno)")
        }
        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let bindRes = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRes == 0 else {
            Darwin.close(fd)
            throw WebAuthnError.serverError("bind() failed: \(errno)")
        }

        guard Darwin.listen(fd, 8) == 0 else {
            Darwin.close(fd)
            throw WebAuthnError.serverError("listen() failed: \(errno)")
        }

        var assigned = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let nameRes = withUnsafeMutablePointer(to: &assigned) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.getsockname(fd, $0, &len)
            }
        }
        guard nameRes == 0 else {
            Darwin.close(fd)
            throw WebAuthnError.serverError("getsockname() failed: \(errno)")
        }
        let port = UInt16(bigEndian: assigned.sin_port)
        return (fd, port)
    }

    private static func serveUntilCallback(
        serverFD: Int32,
        html: String,
        timeoutSeconds: TimeInterval
    ) throws -> Data {
        let deadline = Date().addingTimeInterval(timeoutSeconds)

        while Date() < deadline {
            let remainingMs = max(100, Int32(deadline.timeIntervalSinceNow * 1000))
            var pfd = pollfd(fd: serverFD, events: Int16(POLLIN), revents: 0)
            let ready = Darwin.poll(&pfd, 1, remainingMs)
            if ready == 0 {
                throw WebAuthnError.timedOut
            }
            if ready < 0 {
                if errno == EINTR { continue }
                throw WebAuthnError.serverError("poll() failed: \(errno)")
            }

            let clientFD = Darwin.accept(serverFD, nil, nil)
            guard clientFD >= 0 else { continue }
            defer { Darwin.close(clientFD) }

            let requestData = readHTTPRequest(fd: clientFD)
            guard let requestText = String(data: requestData, encoding: .utf8),
                  let firstLine = requestText.components(separatedBy: "\r\n").first else {
                continue
            }

            let parts = firstLine.split(separator: " ")
            guard parts.count >= 2 else { continue }
            let method = String(parts[0])
            let path = String(parts[1])

            if method == "GET" && (path == "/" || path.hasPrefix("/?")) {
                sendHTTPResponse(fd: clientFD, status: "200 OK", contentType: "text/html; charset=utf-8", body: Data(html.utf8))
            } else if method == "POST" && path == "/complete" {
                let body = extractHTTPBody(from: requestData)
                sendHTTPResponse(fd: clientFD, status: "200 OK", contentType: "application/json", body: Data("{\"ok\":true}".utf8))
                return body
            } else {
                sendHTTPResponse(fd: clientFD, status: "404 Not Found", contentType: "text/plain", body: Data("Not Found".utf8))
            }
        }
        throw WebAuthnError.timedOut
    }

    private static func readHTTPRequest(fd: Int32) -> Data {
        var tv = timeval(tv_sec: 5, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var buffer = Data()
        var chunk = [UInt8](repeating: 0, count: 4096)
        let separator = Data("\r\n\r\n".utf8)
        var expectedTotal: Int?

        while true {
            let n = Darwin.read(fd, &chunk, chunk.count)
            if n <= 0 { break }
            buffer.append(chunk, count: n)

            if expectedTotal == nil, let range = buffer.range(of: separator) {
                let headerData = buffer[..<range.lowerBound]
                var contentLength = 0
                if let headerStr = String(data: headerData, encoding: .utf8) {
                    for line in headerStr.components(separatedBy: "\r\n") {
                        if line.lowercased().hasPrefix("content-length:") {
                            let val = line.dropFirst("content-length:".count).trimmingCharacters(in: .whitespaces)
                            contentLength = Int(val) ?? 0
                        }
                    }
                }
                expectedTotal = range.upperBound + contentLength
            }

            if let total = expectedTotal, buffer.count >= total {
                break
            }
        }
        return buffer
    }

    private static func extractHTTPBody(from request: Data) -> Data {
        let separator = Data("\r\n\r\n".utf8)
        guard let range = request.range(of: separator) else { return Data() }
        return Data(request[range.upperBound...])
    }

    private static func sendHTTPResponse(fd: Int32, status: String, contentType: String, body: Data) {
        let header = "HTTP/1.1 \(status)\r\nContent-Type: \(contentType)\r\nContent-Length: \(body.count)\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n"
        var full = Data(header.utf8)
        full.append(body)
        full.withUnsafeBytes { ptr in
            guard let base = ptr.baseAddress else { return }
            var sent = 0
            while sent < full.count {
                let n = Darwin.write(fd, base.advanced(by: sent), full.count - sent)
                if n <= 0 { break }
                sent += n
            }
        }
    }

    private static func openInBrowser(url: String) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/open")
        proc.arguments = [url]
        try? proc.run()
    }

    private static func restoreFocus(to app: NSRunningApplication?) {
        guard let app, !app.isTerminated else { return }
        app.activate(options: [.activateIgnoringOtherApps])
    }

    /// Optional opt-in (`SE_SSH_KEY_AUTO_CLOSE_TAB=1`) AppleScript helper to close the exact localhost tab
    /// in browsers that block JS `window.close()` for tabs opened via `/usr/bin/open`.
    private static func closeTabIfOptedIn(urlPrefix: String) {
        guard ProcessInfo.processInfo.environment["SE_SSH_KEY_AUTO_CLOSE_TAB"] == "1" else { return }
        let safePrefix = urlPrefix.replacingOccurrences(of: "\"", with: "")
        let script = """
        set targetPrefix to "\(safePrefix)"
        tell application "System Events"
            set frontName to name of first application process whose frontmost is true
        end tell
        if frontName is "Safari" then
            tell application "Safari"
                repeat with w in windows
                    repeat with t in (tabs of w)
                        if (URL of t as text) starts with targetPrefix then
                            close t
                            return
                        end if
                    end repeat
                end repeat
            end tell
        else if frontName is in {"Google Chrome", "Brave Browser", "Microsoft Edge", "Chromium"} then
            tell application frontName
                repeat with w in windows
                    repeat with t in (tabs of w)
                        if (URL of t as text) starts with targetPrefix then
                            close t
                            return
                        end if
                    end repeat
                end repeat
            end tell
        else if frontName is "Arc" then
            tell application "Arc"
                repeat with w in windows
                    repeat with t in (tabs of w)
                        if (URL of t as text) starts with targetPrefix then
                            close t
                            return
                        end if
                    end repeat
                end repeat
            end tell
        end if
        """
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        proc.arguments = ["-e", script]
        proc.standardOutput = FileHandle(forWritingAtPath: "/dev/null")
        proc.standardError = FileHandle(forWritingAtPath: "/dev/null")
        try? proc.run()
        proc.waitUntilExit()
    }

    private static func escapeJS(_ s: String) -> String {
        s.replacingOccurrences(of: "\\", with: "\\\\")
         .replacingOccurrences(of: "\"", with: "\\\"")
         .replacingOccurrences(of: "\n", with: "\\n")
    }

    private static func makeRegistrationHTML(
        challenge: String,
        userID: String,
        userName: String,
        displayName: String,
        label: String
    ) -> String {
        return """
        <!doctype html>
        <html lang="en">
        <head>
        <meta charset="utf-8" />
        <title>se-ssh-key Passkey Registration</title>
        <style>
          body { font-family: -apple-system, BlinkMacSystemFont, sans-serif; background: #0f1115; color: #e6edf3; display: grid; place-items: center; min-height: 100vh; margin: 0; }
          .card { background: #161b22; border: 1px solid #30363d; border-radius: 14px; padding: 32px; max-width: 440px; width: 90%; text-align: center; box-shadow: 0 12px 32px rgba(0,0,0,.4); }
          h1 { font-size: 20px; margin: 0 0 8px; }
          p { color: #8b949e; font-size: 14px; line-height: 1.5; }
          button { margin-top: 16px; background: #238636; color: #fff; border: 0; border-radius: 8px; padding: 12px 20px; font-size: 15px; font-weight: 600; cursor: pointer; }
          button:hover { background: #2ea043; }
          .status { margin-top: 16px; font-size: 13px; color: #58a6ff; }
          .ok { color: #3fb950; }
          .err { color: #f85149; }
        </style>
        </head>
        <body>
        <div class="card">
          <h1>Register Passkey for se-ssh-key</h1>
          <p>Label: <strong>\(escapeJS(label))</strong><br/>Click below to register your Passkey (iCloud Keychain / Touch ID / 1Password / YubiKey).</p>
          <button id="btn">Register Passkey</button>
          <div id="status" class="status">Ready</div>
        </div>
        <script>
        const b64uToBuf = s => Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/') + '='.repeat((4 - s.length%4)%4)), c => c.charCodeAt(0));
        const bufToB64u = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');
        const statusEl = document.getElementById('status');
        async function run() {
          statusEl.textContent = 'Waiting for Passkey...';
          statusEl.className = 'status';
          try {
            const cred = await navigator.credentials.create({
              publicKey: {
                challenge: b64uToBuf("\(escapeJS(challenge))"),
                rp: { name: "se-ssh-key (Secure Enclave SSH Signing)", id: "localhost" },
                user: {
                  id: b64uToBuf("\(escapeJS(userID))"),
                  name: "\(escapeJS(userName))",
                  displayName: "\(escapeJS(displayName))"
                },
                pubKeyCredParams: [{ type: "public-key", alg: -7 }],
                authenticatorSelection: { userVerification: "required", residentKey: "preferred" },
                timeout: 90000
              }
            });
            await fetch('/complete', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({
                clientDataJSON: bufToB64u(cred.response.clientDataJSON),
                attestationObject: bufToB64u(cred.response.attestationObject)
              })
            });
            statusEl.textContent = 'Passkey registered! Returning to terminal...';
            statusEl.className = 'status ok';
            document.getElementById('btn').disabled = true;
            setTimeout(() => { window.open('', '_self'); window.close(); }, 300);
          } catch (e) {
            statusEl.textContent = 'Error: ' + e.message;
            statusEl.className = 'status err';
            await fetch('/complete', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ clientDataJSON: '', attestationObject: '', error: e.message })
            }).catch(()=>{});
          }
        }
        document.getElementById('btn').addEventListener('click', run);
        </script>
        </body>
        </html>
        """
    }

    private static func makeAuthenticationHTML(
        challenge: String,
        credentialID: String,
        reason: String
    ) -> String {
        return """
        <!doctype html>
        <html lang="en">
        <head>
        <meta charset="utf-8" />
        <title>se-ssh-key Passkey Activation</title>
        <style>
          body { font-family: -apple-system, BlinkMacSystemFont, sans-serif; background: #0f1115; color: #e6edf3; display: grid; place-items: center; min-height: 100vh; margin: 0; }
          .card { background: #161b22; border: 1px solid #30363d; border-radius: 14px; padding: 32px; max-width: 440px; width: 90%; text-align: center; box-shadow: 0 12px 32px rgba(0,0,0,.4); }
          h1 { font-size: 20px; margin: 0 0 8px; }
          p { color: #8b949e; font-size: 14px; line-height: 1.5; }
          button { margin-top: 16px; background: #1f6feb; color: #fff; border: 0; border-radius: 8px; padding: 12px 20px; font-size: 15px; font-weight: 600; cursor: pointer; }
          button:hover { background: #388bfd; }
          .status { margin-top: 16px; font-size: 13px; color: #58a6ff; }
          .ok { color: #3fb950; }
          .err { color: #f85149; }
        </style>
        </head>
        <body>
        <div class="card">
          <h1>Activate se-ssh-key Signing</h1>
          <p>\(escapeJS(reason))</p>
          <button id="btn">Verify with Passkey</button>
          <div id="status" class="status">Click button or respond to browser prompt</div>
        </div>
        <script>
        const b64uToBuf = s => Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/') + '='.repeat((4 - s.length%4)%4)), c => c.charCodeAt(0));
        const bufToB64u = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');
        const statusEl = document.getElementById('status');
        let inFlight = false;
        async function run() {
          if (inFlight) return;
          inFlight = true;
          statusEl.textContent = 'Waiting for Passkey verification...';
          statusEl.className = 'status';
          try {
            const assertion = await navigator.credentials.get({
              publicKey: {
                challenge: b64uToBuf("\(escapeJS(challenge))"),
                rpId: "localhost",
                allowCredentials: [{ type: "public-key", id: b64uToBuf("\(escapeJS(credentialID))") }],
                userVerification: "required",
                timeout: 90000
              }
            });
            await fetch('/complete', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({
                id: bufToB64u(assertion.rawId),
                clientDataJSON: bufToB64u(assertion.response.clientDataJSON),
                authenticatorData: bufToB64u(assertion.response.authenticatorData),
                signature: bufToB64u(assertion.response.signature)
              })
            });
            statusEl.textContent = 'Verified! Returning to terminal...';
            statusEl.className = 'status ok';
            document.getElementById('btn').disabled = true;
            setTimeout(() => { window.open('', '_self'); window.close(); }, 300);
          } catch (e) {
            inFlight = false;
            statusEl.textContent = 'Error: ' + e.message;
            statusEl.className = 'status err';
            await fetch('/complete', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ id: '', clientDataJSON: '', authenticatorData: '', signature: '', error: e.message })
            }).catch(()=>{});
          }
        }
        document.getElementById('btn').addEventListener('click', run);
        window.addEventListener('load', () => { setTimeout(run, 200); });
        </script>
        </body>
        </html>
        """
    }
}
