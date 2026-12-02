import Foundation
import Security

public enum AuthMode: String, Codable, Sendable {
    /// Strict hardware-enforced Secure Enclave ACL ([.privateKeyUsage, .userPresence]).
    /// Apple Secure Enclave chip itself enforces LocalAuthentication (Touch ID / Apple Watch / Password).
    /// Passkey can still be used as an additional 2FA layer before Touch ID.
    case touchid

    /// Non-exportable Secure Enclave key ([.privateKeyUsage]) gated by the local agent session
    /// with strict <= 5 min expiry. Can be unlocked by EITHER Touch ID OR WebAuthn/FIDO2 Passkey.
    case hybrid
}

public enum PreferredAuth: String, Codable, Sendable {
    case touchid
    case passkey
}

public struct PasskeyCredential: Codable, Sendable, Equatable {
    public let credentialIDBase64URL: String
    public let publicKeyX963Base64: String
    public let rpID: String
    public var signCount: UInt32
    public let label: String
    public let registeredAt: UInt32

    public init(
        credentialIDBase64URL: String,
        publicKeyX963Base64: String,
        rpID: String,
        signCount: UInt32,
        label: String,
        registeredAt: UInt32 = UInt32(Date().timeIntervalSince1970)
    ) {
        self.credentialIDBase64URL = credentialIDBase64URL
        self.publicKeyX963Base64 = publicKeyX963Base64
        self.rpID = rpID
        self.signCount = signCount
        self.label = label
        self.registeredAt = registeredAt
    }
}

public struct SESSHConfig: Codable, Sendable, Equatable {
    /// Hard upper bound matching macOS `LATouchIDAuthenticationMaximumAllowableReuseDuration` (5 minutes).
    public static let maxHardwareTTLSeconds: Int = 300
    public static let defaultTTLSeconds: Int = 300

    public var version: Int
    public var keyID: String
    public var fingerprint: String
    public var principal: String
    public var comment: String
    public var creationTime: UInt32
    public var publicKeyX963Base64: String
    public var authMode: AuthMode
    public var preferredAuth: PreferredAuth
    public var ttlSeconds: Int
    public var passkey: PasskeyCredential?
    public var realSSHKeygenPath: String?

    public init(
        version: Int = 1,
        keyID: String,
        fingerprint: String,
        principal: String,
        comment: String,
        creationTime: UInt32,
        publicKeyX963Base64: String,
        authMode: AuthMode = .touchid,
        preferredAuth: PreferredAuth = .touchid,
        ttlSeconds: Int = SESSHConfig.defaultTTLSeconds,
        passkey: PasskeyCredential? = nil,
        realSSHKeygenPath: String? = nil
    ) {
        self.version = version
        self.keyID = keyID
        self.fingerprint = fingerprint
        self.principal = principal
        self.comment = comment
        self.creationTime = creationTime
        self.publicKeyX963Base64 = publicKeyX963Base64
        self.authMode = authMode
        self.preferredAuth = preferredAuth
        self.ttlSeconds = SESSHConfig.clampTTL(ttlSeconds)
        self.passkey = passkey
        self.realSSHKeygenPath = realSSHKeygenPath
    }

    public static func clampTTL(_ seconds: Int) -> Int {
        max(1, min(seconds, maxHardwareTTLSeconds))
    }

    public func publicKeyMaterial() throws -> OpenSSH.PublicKeyMaterial {
        guard let data = Data(base64Encoded: publicKeyX963Base64) else {
            throw ConfigStoreError.corruptPublicKey
        }
        return try OpenSSH.PublicKeyMaterial(publicKeyX963: data)
    }
}

public enum ConfigStoreError: Error, LocalizedError {
    case notInitialized(URL)
    case alreadyInitialized(URL)
    case corruptPublicKey
    case missingKeyBlob(URL)

    public var errorDescription: String? {
        switch self {
        case .notInitialized(let dir):
            return "se-ssh-key is not initialized in \(dir.path). Run `se-ssh-key init` first."
        case .alreadyInitialized(let dir):
            return "se-ssh-key is already initialized in \(dir.path). Pass --force to overwrite."
        case .corruptPublicKey:
            return "Stored public key in config.json is corrupted."
        case .missingKeyBlob(let url):
            return "Secure Enclave key blob missing at \(url.path)."
        }
    }
}

public final class ConfigStore: Sendable {
    public let homeDir: URL

    public var configURL: URL { homeDir.appendingPathComponent("config.json") }
    public var keyBlobURL: URL { homeDir.appendingPathComponent("key.se") }
    public var publicKeyURL: URL { homeDir.appendingPathComponent("id_ecdsa.pub") }
    public var allowedSignersURL: URL { homeDir.appendingPathComponent("allowed_signers") }
    public var socketURL: URL { homeDir.appendingPathComponent("agent.sock") }
    public var pidURL: URL { homeDir.appendingPathComponent("agent.pid") }
    public var logURL: URL { homeDir.appendingPathComponent("agent.log") }
    public var bridgeTokenURL: URL { homeDir.appendingPathComponent("bridge.token") }
    public var bridgePortURL: URL { homeDir.appendingPathComponent("bridge.port") }

    public init(homeDir: URL? = nil) {
        if let homeDir {
            self.homeDir = homeDir
        } else if let envHome = ProcessInfo.processInfo.environment["SE_SSH_KEY_HOME"], !envHome.isEmpty {
            self.homeDir = URL(fileURLWithPath: (envHome as NSString).expandingTildeInPath, isDirectory: true)
        } else {
            let home = FileManager.default.homeDirectoryForCurrentUser
            self.homeDir = home.appendingPathComponent(".se-ssh-key", isDirectory: true)
        }
    }

    public var isInitialized: Bool {
        FileManager.default.fileExists(atPath: configURL.path) &&
        FileManager.default.fileExists(atPath: keyBlobURL.path)
    }

    public func ensureHomeDirectory() throws {
        let fm = FileManager.default
        if !fm.fileExists(atPath: homeDir.path) {
            try fm.createDirectory(at: homeDir, withIntermediateDirectories: true, attributes: [
                .posixPermissions: 0o700
            ])
        } else {
            try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: homeDir.path)
        }
    }

    public func loadConfig() throws -> SESSHConfig {
        guard FileManager.default.fileExists(atPath: configURL.path) else {
            throw ConfigStoreError.notInitialized(homeDir)
        }
        let data = try Data(contentsOf: configURL)
        var config = try JSONDecoder().decode(SESSHConfig.self, from: data)
        config.ttlSeconds = SESSHConfig.clampTTL(config.ttlSeconds)
        return config
    }

    public func saveConfig(_ config: SESSHConfig) throws {
        try ensureHomeDirectory()
        var normalized = config
        normalized.ttlSeconds = SESSHConfig.clampTTL(config.ttlSeconds)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(normalized)
        try writeRestrictedFile(data, to: configURL, mode: 0o600)
    }

    public func loadKeyBlob() throws -> Data {
        guard FileManager.default.fileExists(atPath: keyBlobURL.path) else {
            throw ConfigStoreError.missingKeyBlob(keyBlobURL)
        }
        return try Data(contentsOf: keyBlobURL)
    }

    public func saveKeyBlob(_ blob: Data) throws {
        try ensureHomeDirectory()
        try writeRestrictedFile(blob, to: keyBlobURL, mode: 0o600)
    }

    public func savePublicKey(_ pubLine: String) throws {
        try ensureHomeDirectory()
        try writeRestrictedFile(Data(pubLine.utf8), to: publicKeyURL, mode: 0o644)
    }

    public func loadPublicKey() throws -> String {
        guard FileManager.default.fileExists(atPath: publicKeyURL.path) else {
            throw ConfigStoreError.notInitialized(homeDir)
        }
        return try String(contentsOf: publicKeyURL, encoding: .utf8)
    }

    public func saveAllowedSigners(_ content: String) throws {
        try ensureHomeDirectory()
        try writeRestrictedFile(Data(content.utf8), to: allowedSignersURL, mode: 0o644)
    }

    public func loadAllowedSigners() throws -> String {
        guard FileManager.default.fileExists(atPath: allowedSignersURL.path) else {
            throw ConfigStoreError.notInitialized(homeDir)
        }
        return try String(contentsOf: allowedSignersURL, encoding: .utf8)
    }

    /// Loads or creates a 32-byte hex bearer token (`0600`) used to authenticate
    /// localhost TCP bridge clients (e.g. Docker containers / VS Code Dev Containers).
    public func ensureBridgeToken() throws -> String {
        try ensureHomeDirectory()
        if FileManager.default.fileExists(atPath: bridgeTokenURL.path) {
            let existing = try String(contentsOf: bridgeTokenURL, encoding: .utf8)
                .trimmingCharacters(in: .whitespacesAndNewlines)
            if existing.count >= 32 {
                return existing
            }
        }
        var bytes = [UInt8](repeating: 0, count: 32)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        let token = bytes.map { String(format: "%02x", $0) }.joined()
        try writeRestrictedFile(Data((token + "\n").utf8), to: bridgeTokenURL, mode: 0o600)
        return token
    }

    public func resolveRealSSHKeygenPath(config: SESSHConfig? = nil) -> String {
        if let envPath = ProcessInfo.processInfo.environment["SE_SSH_KEY_REAL_SSH_KEYGEN"], !envPath.isEmpty {
            return envPath
        }
        if let configured = config?.realSSHKeygenPath, !configured.isEmpty,
           FileManager.default.isExecutableFile(atPath: configured) {
            return configured
        }
        let candidates = [
            "/usr/bin/ssh-keygen",
            "/opt/homebrew/bin/ssh-keygen",
            "/usr/local/bin/ssh-keygen"
        ]
        for candidate in candidates where FileManager.default.isExecutableFile(atPath: candidate) {
            return candidate
        }
        return "/usr/bin/ssh-keygen"
    }

    private func writeRestrictedFile(_ data: Data, to url: URL, mode: Int16) throws {
        let tmp = url.appendingPathExtension("tmp.\(UUID().uuidString)")
        FileManager.default.createFile(atPath: tmp.path, contents: nil, attributes: [
            .posixPermissions: mode
        ])
        try data.write(to: tmp, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: tmp.path)
        _ = try FileManager.default.replaceItemAt(url, withItemAt: tmp)
        try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: url.path)
    }
}
