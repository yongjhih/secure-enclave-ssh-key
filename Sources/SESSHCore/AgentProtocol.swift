import Foundation

public enum AgentAuthRequestMethod: String, Codable, Sendable {
    case auto
    case touchid
    case passkey
}

public struct AgentRequest: Codable, Sendable {
    public enum Action: String, Codable, Sendable {
        case status
        case unlock
        case lock
        case sign
        case shutdown
    }

    public let action: Action
    /// Base64-encoded SSHSIG pre-sign payload (`"SSHSIG" || ...`) for `.sign`
    public let payloadBase64: String?
    /// Optional target key selector (keyID, slug, fingerprint, or principal email) for `.sign`; defaults to primary key.
    public let keyID: String?
    /// Auth method preference (for `.unlock` and `.sign`)
    public let authMethod: AgentAuthRequestMethod?
    /// Human-readable reason shown in Touch ID / Passkey prompt
    public let reason: String?
    /// Bearer token required for localhost TCP bridge connections (Docker / Devcontainer)
    public let authToken: String?

    public init(
        action: Action,
        payloadBase64: String? = nil,
        keyID: String? = nil,
        authMethod: AgentAuthRequestMethod? = nil,
        reason: String? = nil,
        authToken: String? = nil
    ) {
        self.action = action
        self.payloadBase64 = payloadBase64
        self.keyID = keyID
        self.authMethod = authMethod
        self.reason = reason
        self.authToken = authToken
    }
}

public struct AgentStatusInfo: Codable, Sendable, Equatable {
    public let running: Bool
    public let unlocked: Bool
    public let authMode: AuthMode
    public let preferredAuth: PreferredAuth
    public let ttlSeconds: Int
    public let remainingSeconds: Int
    public let unlockedBy: String?
    public let keyID: String
    public let fingerprint: String
    public let passkeyRegistered: Bool
    public let pid: Int32

    public init(
        running: Bool,
        unlocked: Bool,
        authMode: AuthMode,
        preferredAuth: PreferredAuth,
        ttlSeconds: Int,
        remainingSeconds: Int,
        unlockedBy: String?,
        keyID: String,
        fingerprint: String,
        passkeyRegistered: Bool,
        pid: Int32
    ) {
        self.running = running
        self.unlocked = unlocked
        self.authMode = authMode
        self.preferredAuth = preferredAuth
        self.ttlSeconds = ttlSeconds
        self.remainingSeconds = remainingSeconds
        self.unlockedBy = unlockedBy
        self.keyID = keyID
        self.fingerprint = fingerprint
        self.passkeyRegistered = passkeyRegistered
        self.pid = pid
    }
}

public struct AgentResponse: Codable, Sendable {
    public let ok: Bool
    public let error: String?
    /// Base64-encoded 64-byte raw ECDSA P-256 signature (r || s)
    public let signatureBase64: String?
    public let status: AgentStatusInfo?

    public init(
        ok: Bool,
        error: String? = nil,
        signatureBase64: String? = nil,
        status: AgentStatusInfo? = nil
    ) {
        self.ok = ok
        self.error = error
        self.signatureBase64 = signatureBase64
        self.status = status
    }

    public static func success(signatureBase64: String? = nil, status: AgentStatusInfo? = nil) -> AgentResponse {
        AgentResponse(ok: true, error: nil, signatureBase64: signatureBase64, status: status)
    }

    public static func failure(_ message: String) -> AgentResponse {
        AgentResponse(ok: false, error: message)
    }
}
