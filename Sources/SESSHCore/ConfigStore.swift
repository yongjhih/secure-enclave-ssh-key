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

/// An additional independent Secure Enclave SSH signing key managed alongside the primary key
/// (e.g. for a separate GitHub bot account or work identity).
public struct ManagedKeyEntry: Codable, Sendable, Equatable {
    public var id: String
    public var keyID: String
    public var fingerprint: String
    public var principal: String
    public var extraPrincipals: [String]?
    public var comment: String
    public var creationTime: UInt32
    public var publicKeyX963Base64: String
    public var authMode: AuthMode

    public init(
        id: String,
        keyID: String,
        fingerprint: String,
        principal: String,
        extraPrincipals: [String]? = nil,
        comment: String,
        creationTime: UInt32,
        publicKeyX963Base64: String,
        authMode: AuthMode = .touchid
    ) {
        self.id = id
        self.keyID = keyID
        self.fingerprint = fingerprint
        self.principal = principal
        self.extraPrincipals = extraPrincipals
        self.comment = comment
        self.creationTime = creationTime
        self.publicKeyX963Base64 = publicKeyX963Base64
        self.authMode = authMode
    }

    public var allPrincipals: [String] {
        var result = [principal]
        for p in extraPrincipals ?? [] where !result.contains(p) {
            result.append(p)
        }
        return result
    }

    public func publicKeyMaterial() throws -> OpenSSH.PublicKeyMaterial {
        guard let data = Data(base64Encoded: publicKeyX963Base64) else {
            throw ConfigStoreError.corruptPublicKey
        }
        return try OpenSSH.PublicKeyMaterial(publicKeyX963: data)
    }
}

/// Unified resolved representation of either the primary key or an additional managed key.
public struct ResolvedKey: Sendable, Equatable {
    public let isPrimary: Bool
    public let id: String
    public let keyID: String
    public let fingerprint: String
    public let principal: String
    public let allPrincipals: [String]
    public let comment: String
    public let creationTime: UInt32
    public let publicKeyX963Base64: String
    public let authMode: AuthMode
    public let keyBlobURL: URL
    public let publicKeyURL: URL

    public func publicKeyMaterial() throws -> OpenSSH.PublicKeyMaterial {
        guard let data = Data(base64Encoded: publicKeyX963Base64) else {
            throw ConfigStoreError.corruptPublicKey
        }
        return try OpenSSH.PublicKeyMaterial(publicKeyX963: data)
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
    public var extraPrincipals: [String]?
    public var comment: String
    public var creationTime: UInt32
    public var publicKeyX963Base64: String
    public var authMode: AuthMode
    public var preferredAuth: PreferredAuth
    public var ttlSeconds: Int
    public var passkey: PasskeyCredential?
    public var realSSHKeygenPath: String?
    public var additionalKeys: [ManagedKeyEntry]?

    public init(
        version: Int = 1,
        keyID: String,
        fingerprint: String,
        principal: String,
        extraPrincipals: [String]? = nil,
        comment: String,
        creationTime: UInt32,
        publicKeyX963Base64: String,
        authMode: AuthMode = .touchid,
        preferredAuth: PreferredAuth = .touchid,
        ttlSeconds: Int = SESSHConfig.defaultTTLSeconds,
        passkey: PasskeyCredential? = nil,
        realSSHKeygenPath: String? = nil,
        additionalKeys: [ManagedKeyEntry]? = nil
    ) {
        self.version = version
        self.keyID = keyID
        self.fingerprint = fingerprint
        self.principal = principal
        self.extraPrincipals = extraPrincipals
        self.comment = comment
        self.creationTime = creationTime
        self.publicKeyX963Base64 = publicKeyX963Base64
        self.authMode = authMode
        self.preferredAuth = preferredAuth
        self.ttlSeconds = SESSHConfig.clampTTL(ttlSeconds)
        self.passkey = passkey
        self.realSSHKeygenPath = realSSHKeygenPath
        self.additionalKeys = additionalKeys
    }

    public static func clampTTL(_ seconds: Int) -> Int {
        max(1, min(seconds, maxHardwareTTLSeconds))
    }

    public var primaryAllPrincipals: [String] {
        var result = [principal]
        for p in extraPrincipals ?? [] where !result.contains(p) {
            result.append(p)
        }
        return result
    }

    public func publicKeyMaterial() throws -> OpenSSH.PublicKeyMaterial {
        guard let data = Data(base64Encoded: publicKeyX963Base64) else {
            throw ConfigStoreError.corruptPublicKey
        }
        return try OpenSSH.PublicKeyMaterial(publicKeyX963: data)
    }

    /// Generates a safe filesystem directory slug from a label or email address.
    public static func makeKeySlug(from raw: String) -> String {
        let lower = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        var out = ""
        var lastWasDash = false
        for ch in lower {
            if ch.isASCII && (ch.isLetter || ch.isNumber) {
                out.append(ch)
                lastWasDash = false
            } else if !lastWasDash && !out.isEmpty {
                out.append("-")
                lastWasDash = true
            }
        }
        while out.hasSuffix("-") {
            out.removeLast()
        }
        if out.isEmpty {
            return "key"
        }
        if out.count > 64 {
            out = String(out.prefix(64))
            while out.hasSuffix("-") { out.removeLast() }
        }
        return out
    }
}

public enum ConfigStoreError: Error, LocalizedError {
    case notInitialized(URL)
    case alreadyInitialized(URL)
    case keyAlreadyExists(String)
    case keyNotFound(String)
    case cannotRemovePrimaryKey
    case corruptPublicKey
    case missingKeyBlob(URL)

    public var errorDescription: String? {
        switch self {
        case .notInitialized(let dir):
            return "se-ssh-key is not initialized in \(dir.path). Run `se-ssh-key init` first."
        case .alreadyInitialized(let dir):
            return "se-ssh-key is already initialized in \(dir.path). Pass --force to overwrite."
        case .keyAlreadyExists(let id):
            return "A Secure Enclave SSH key for '\(id)' already exists. Pass --force to overwrite it, or specify a different --email / --name."
        case .keyNotFound(let selector):
            return "No managed Secure Enclave SSH key matches '\(selector)'. Run `se-ssh-key list` to inspect keys."
        case .cannotRemovePrimaryKey:
            return "Cannot remove the primary key via `remove`. Use `se-ssh-key init --force` to rotate it."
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
    public var keysDirURL: URL { homeDir.appendingPathComponent("keys", isDirectory: true) }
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

    public func keyDirectoryURL(forSlug slug: String) -> URL {
        keysDirURL.appendingPathComponent(slug, isDirectory: true)
    }

    public func keyBlobURL(forSlug slug: String) -> URL {
        keyDirectoryURL(forSlug: slug).appendingPathComponent("key.se")
    }

    public func publicKeyURL(forSlug slug: String) -> URL {
        keyDirectoryURL(forSlug: slug).appendingPathComponent("id_ecdsa.pub")
    }

    /// Returns all managed keys: primary key first, followed by any additional keys.
    public func allResolvedKeys(config: SESSHConfig) -> [ResolvedKey] {
        var result: [ResolvedKey] = [
            ResolvedKey(
                isPrimary: true,
                id: "default",
                keyID: config.keyID,
                fingerprint: config.fingerprint,
                principal: config.principal,
                allPrincipals: config.primaryAllPrincipals,
                comment: config.comment,
                creationTime: config.creationTime,
                publicKeyX963Base64: config.publicKeyX963Base64,
                authMode: config.authMode,
                keyBlobURL: keyBlobURL,
                publicKeyURL: publicKeyURL
            )
        ]
        for entry in config.additionalKeys ?? [] {
            result.append(
                ResolvedKey(
                    isPrimary: false,
                    id: entry.id,
                    keyID: entry.keyID,
                    fingerprint: entry.fingerprint,
                    principal: entry.principal,
                    allPrincipals: entry.allPrincipals,
                    comment: entry.comment,
                    creationTime: entry.creationTime,
                    publicKeyX963Base64: entry.publicKeyX963Base64,
                    authMode: entry.authMode,
                    keyBlobURL: keyBlobURL(forSlug: entry.id),
                    publicKeyURL: publicKeyURL(forSlug: entry.id)
                )
            )
        }
        return result
    }

    /// Resolves a managed key by optional selector (matching slug/id, keyID, fingerprint, principal email, or pub path).
    /// Returns the primary key when `selector` is nil or empty.
    public func resolveKey(selector: String?, config: SESSHConfig) throws -> ResolvedKey {
        let keys = allResolvedKeys(config: config)
        guard let raw = selector?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else {
            return keys[0]
        }
        let lower = raw.lowercased()
        let upper = raw.uppercased()
        for k in keys {
            if k.id.lowercased() == lower
                || k.keyID.uppercased() == upper
                || k.fingerprint == raw
                || k.principal.lowercased() == lower
                || k.allPrincipals.contains(where: { $0.lowercased() == lower })
                || k.publicKeyURL.path == raw {
                return k
            }
        }
        throw ConfigStoreError.keyNotFound(raw)
    }

    /// Rebuilds the combined `allowed_signers` file covering all managed keys and all of their principal emails.
    public func rebuildAllowedSigners(config: SESSHConfig) throws -> String {
        var lines: [String] = []
        for k in allResolvedKeys(config: config) {
            let material = try k.publicKeyMaterial()
            for principal in k.allPrincipals {
                lines.append(material.allowedSignersLine(principal: principal, namespaces: "git"))
            }
        }
        let content = lines.joined()
        try saveAllowedSigners(content)
        return content
    }

    public func ensureHomeDirectory() throws {
        try ensureDirectory(homeDir, mode: 0o700)
    }

    public func ensureKeyDirectory(forSlug slug: String) throws {
        try ensureHomeDirectory()
        try ensureDirectory(keysDirURL, mode: 0o700)
        try ensureDirectory(keyDirectoryURL(forSlug: slug), mode: 0o700)
    }

    private func ensureDirectory(_ dir: URL, mode: Int16) throws {
        let fm = FileManager.default
        if !fm.fileExists(atPath: dir.path) {
            try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [
                .posixPermissions: mode
            ])
        } else {
            try fm.setAttributes([.posixPermissions: mode], ofItemAtPath: dir.path)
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
        try loadKeyBlob(at: keyBlobURL)
    }

    public func loadKeyBlob(for key: ResolvedKey) throws -> Data {
        try loadKeyBlob(at: key.keyBlobURL)
    }

    public func loadKeyBlob(at url: URL) throws -> Data {
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw ConfigStoreError.missingKeyBlob(url)
        }
        return try Data(contentsOf: url)
    }

    public func saveKeyBlob(_ blob: Data) throws {
        try ensureHomeDirectory()
        try writeRestrictedFile(blob, to: keyBlobURL, mode: 0o600)
    }

    public func saveKeyBlob(_ blob: Data, forSlug slug: String) throws {
        try ensureKeyDirectory(forSlug: slug)
        try writeRestrictedFile(blob, to: keyBlobURL(forSlug: slug), mode: 0o600)
    }

    public func savePublicKey(_ pubLine: String) throws {
        try ensureHomeDirectory()
        try writeRestrictedFile(Data(pubLine.utf8), to: publicKeyURL, mode: 0o644)
    }

    public func savePublicKey(_ pubLine: String, forSlug slug: String) throws {
        try ensureKeyDirectory(forSlug: slug)
        try writeRestrictedFile(Data(pubLine.utf8), to: publicKeyURL(forSlug: slug), mode: 0o644)
    }

    public func loadPublicKey() throws -> String {
        guard FileManager.default.fileExists(atPath: publicKeyURL.path) else {
            throw ConfigStoreError.notInitialized(homeDir)
        }
        return try String(contentsOf: publicKeyURL, encoding: .utf8)
    }

    public func loadPublicKey(for key: ResolvedKey) throws -> String {
        guard FileManager.default.fileExists(atPath: key.publicKeyURL.path) else {
            throw ConfigStoreError.keyNotFound(key.id)
        }
        return try String(contentsOf: key.publicKeyURL, encoding: .utf8)
    }

    public func removeKeyFiles(forSlug slug: String) throws {
        let dir = keyDirectoryURL(forSlug: slug)
        if FileManager.default.fileExists(atPath: dir.path) {
            try FileManager.default.removeItem(at: dir)
        }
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
