import Foundation
import LocalAuthentication

public protocol AuthProvider: Sendable {
    func authenticateTouchID(reason: String, reuseDurationSeconds: Int) throws -> LAContext
    func authenticatePasskey(credential: PasskeyCredential, reason: String) throws -> UInt32
}

public struct DefaultAuthProvider: AuthProvider {
    public init() {}

    public func authenticateTouchID(reason: String, reuseDurationSeconds: Int) throws -> LAContext {
        try SecureEnclaveSigner.authenticateTouchID(reason: reason, reuseDurationSeconds: reuseDurationSeconds)
    }

    public func authenticatePasskey(credential: PasskeyCredential, reason: String) throws -> UInt32 {
        try WebAuthnLocalServer.runAuthentication(credential: credential, reason: reason)
    }
}

/// Manages the in-memory unlocked signing session with a strict hardware-capped TTL (<= 300s / 5m).
/// Never exposes an SSH authentication agent (`SSH_AUTH_SOCK`) and never persists unlocked credentials.
public final class AgentSession {
    private let store: ConfigStore
    private let signer: SigningBackend
    private let authProvider: AuthProvider
    private let nowProvider: () -> Date
    private let lockObj = NSLock()

    private var activeContext: LAContext?
    private var expiresAt: Date?
    private var unlockedBy: String?
    private var expiryTimer: DispatchSourceTimer?
    private let timerQueue = DispatchQueue(label: "com.yongjhih.se-ssh-key.session-timer")

    public init(
        store: ConfigStore,
        signer: SigningBackend = SecureEnclaveSigner(),
        authProvider: AuthProvider = DefaultAuthProvider(),
        nowProvider: @escaping () -> Date = { Date() }
    ) {
        self.store = store
        self.signer = signer
        self.authProvider = authProvider
        self.nowProvider = nowProvider
    }

    public func status() throws -> AgentStatusInfo {
        let config = try store.loadConfig()
        lockObj.lock()
        defer { lockObj.unlock() }

        purgeIfExpiredLocked()
        let remaining = remainingSecondsLocked()
        return AgentStatusInfo(
            running: true,
            unlocked: remaining > 0,
            authMode: config.authMode,
            preferredAuth: config.preferredAuth,
            ttlSeconds: config.ttlSeconds,
            remainingSeconds: remaining,
            unlockedBy: remaining > 0 ? unlockedBy : nil,
            keyID: config.keyID,
            fingerprint: config.fingerprint,
            passkeyRegistered: config.passkey != nil,
            pid: getpid()
        )
    }

    public func lock() {
        lockObj.lock()
        defer { lockObj.unlock() }
        invalidateLocked()
    }

    public func unlock(method: AgentAuthRequestMethod = .auto, reason: String? = nil) throws -> AgentStatusInfo {
        var config = try store.loadConfig()
        let ttl = SESSHConfig.clampTTL(config.ttlSeconds)
        let promptReason = reason ?? "Activate Secure Enclave SSH signing (valid for \(ttl)s)"

        let (ctx, methodLabel) = try performAuthentication(
            config: &config,
            requested: method,
            ttl: ttl,
            reason: promptReason
        )

        lockObj.lock()
        invalidateLocked()
        let exp = nowProvider().addingTimeInterval(TimeInterval(ttl))
        self.activeContext = ctx
        self.expiresAt = exp
        self.unlockedBy = methodLabel
        scheduleExpiryTimerLocked(ttl: ttl)
        lockObj.unlock()

        return try status()
    }

    /// Signs `data` inside Secure Enclave. Uses the active <= 5m session if still valid;
    /// otherwise triggers Touch ID / Passkey re-activation automatically.
    /// Enforces SSHSIG domain separation: refuses to sign raw SSH userauth payloads that
    /// do not begin with the `"SSHSIG"` magic preamble.
    public func sign(
        data: Data,
        keyID: String? = nil,
        authMethod: AgentAuthRequestMethod = .auto,
        reason: String? = nil
    ) throws -> Data {
        guard data.starts(with: OpenSSH.sshsigMagic) else {
            throw OpenSSHError.invalidSSHSIGMagic
        }

        var config = try store.loadConfig()
        let resolvedKey = try store.resolveKey(selector: keyID, config: config)
        let keyBlob = try store.loadKeyBlob(for: resolvedKey)
        let ttl = SESSHConfig.clampTTL(config.ttlSeconds)

        // Check active session first
        lockObj.lock()
        purgeIfExpiredLocked()
        let isUnlocked = (expiresAt != nil)
        let cachedCtx = activeContext
        lockObj.unlock()

        // If target key enforces hardware .userPresence (.touchid) but current session has no LAContext
        // (e.g. unlocked via standalone passkey for a hybrid key), force fresh hardware authentication.
        let canReuseSession = isUnlocked && (resolvedKey.authMode == .hybrid || cachedCtx != nil)

        if canReuseSession {
            do {
                return try signer.sign(data: data, keyBlob: keyBlob, context: cachedCtx)
            } catch {
                // If Secure Enclave invalidated the ACM context early (e.g. Mac slept/locked),
                // drop the stale session and fall through to fresh authentication once.
                if resolvedKey.authMode == .touchid {
                    lock()
                } else {
                    throw error
                }
            }
        }

        // Session expired or not yet active -> re-activate
        let promptReason = reason ?? "Unlock Secure Enclave SSH key \(resolvedKey.keyID) (\(resolvedKey.principal)) for signing (valid for \(ttl)s)"
        let (freshCtx, methodLabel) = try performAuthentication(
            config: &config,
            targetAuthMode: resolvedKey.authMode,
            requested: authMethod,
            ttl: ttl,
            reason: promptReason
        )

        lockObj.lock()
        invalidateLocked()
        self.activeContext = freshCtx
        self.expiresAt = nowProvider().addingTimeInterval(TimeInterval(ttl))
        self.unlockedBy = methodLabel
        scheduleExpiryTimerLocked(ttl: ttl)
        lockObj.unlock()

        return try signer.sign(data: data, keyBlob: keyBlob, context: freshCtx)
    }

    private func performAuthentication(
        config: inout SESSHConfig,
        targetAuthMode: AuthMode? = nil,
        requested: AgentAuthRequestMethod,
        ttl: Int,
        reason: String
    ) throws -> (LAContext?, String) {
        let effectiveAuthMode = targetAuthMode ?? config.authMode
        let effectiveMethod: PreferredAuth = switch requested {
        case .touchid:
            .touchid
        case .passkey:
            .passkey
        case .auto:
            config.preferredAuth
        }

        switch (effectiveAuthMode, effectiveMethod) {
        case (.touchid, .touchid):
            let ctx = try authProvider.authenticateTouchID(reason: reason, reuseDurationSeconds: ttl)
            return (ctx, "touchid")

        case (.touchid, .passkey):
            // Strict hardware Secure Enclave (.userPresence) requires an Apple LAContext.
            // When passkey is requested in strict mode, we verify Passkey first (2FA) and then
            // acquire the hardware-enforced Touch ID LAContext.
            guard var cred = config.passkey else {
                throw WebAuthnError.noPasskeyRegistered
            }
            let newCount = try authProvider.authenticatePasskey(credential: cred, reason: reason)
            cred.signCount = newCount
            config.passkey = cred
            try store.saveConfig(config)
            let ctx = try authProvider.authenticateTouchID(reason: reason, reuseDurationSeconds: ttl)
            return (ctx, "passkey+touchid")

        case (.hybrid, .touchid):
            let ctx = try authProvider.authenticateTouchID(reason: reason, reuseDurationSeconds: ttl)
            return (ctx, "touchid")

        case (.hybrid, .passkey):
            guard var cred = config.passkey else {
                throw WebAuthnError.noPasskeyRegistered
            }
            let newCount = try authProvider.authenticatePasskey(credential: cred, reason: reason)
            cred.signCount = newCount
            config.passkey = cred
            try store.saveConfig(config)
            return (nil, "passkey")
        }
    }

    private func purgeIfExpiredLocked() {
        if let exp = expiresAt, nowProvider() >= exp {
            invalidateLocked()
        }
    }

    private func remainingSecondsLocked() -> Int {
        guard let exp = expiresAt else { return 0 }
        let diff = exp.timeIntervalSince(nowProvider())
        return diff > 0 ? Int(ceil(diff)) : 0
    }

    private func invalidateLocked() {
        expiryTimer?.cancel()
        expiryTimer = nil
        activeContext?.invalidate()
        activeContext = nil
        expiresAt = nil
        unlockedBy = nil
    }

    private func scheduleExpiryTimerLocked(ttl: Int) {
        let timer = DispatchSource.makeTimerSource(queue: timerQueue)
        timer.schedule(deadline: .now() + .seconds(ttl) + .milliseconds(50))
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            self.lockObj.lock()
            self.purgeIfExpiredLocked()
            self.lockObj.unlock()
        }
        timer.resume()
        self.expiryTimer = timer
    }
}
