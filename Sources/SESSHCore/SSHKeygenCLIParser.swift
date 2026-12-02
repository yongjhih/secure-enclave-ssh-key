import Foundation

/// Parsed subset of `ssh-keygen -Y ...` CLI invocations used by Git's `gpg.ssh.program`.
public struct ParsedSSHKeygenArgs: Equatable, Sendable {
    public var operation: String?
    public var namespace: String?
    public var keyFile: String?
    public var signatureFile: String?
    public var identity: String?
    public var options: [String] = []
    public var useAgentPublicKey: Bool = false
    public var quiet: Bool = false
    public var positionalFiles: [String] = []

    public init() {}

    /// True when invoked for `ssh-keygen -Y sign`.
    public var isSignOperation: Bool {
        operation == "sign"
    }

    /// Resolves `-O hashalg=sha256|sha512` (defaults to `sha512`, matching OpenSSH `ssh-keygen`).
    public var hashAlgorithm: OpenSSH.HashAlgorithm {
        for opt in options {
            let parts = opt.split(separator: "=", maxSplits: 1)
            if parts.count == 2 && parts[0].lowercased() == "hashalg" {
                if let alg = OpenSSH.HashAlgorithm(rawValue: parts[1].lowercased()) {
                    return alg
                }
            }
        }
        return .sha512
    }
}

public enum SSHKeygenCLIParser {
    public static func parse(_ args: [String]) -> ParsedSSHKeygenArgs {
        var result = ParsedSSHKeygenArgs()
        var i = 0
        var endOfOptions = false

        while i < args.count {
            let arg = args[i]
            if endOfOptions {
                result.positionalFiles.append(arg)
                i += 1
                continue
            }
            if arg == "--" {
                endOfOptions = true
                i += 1
                continue
            }

            switch arg {
            case "-Y":
                if i + 1 < args.count {
                    i += 1
                    result.operation = args[i]
                }
            case "-n":
                if i + 1 < args.count {
                    i += 1
                    result.namespace = args[i]
                }
            case "-f":
                if i + 1 < args.count {
                    i += 1
                    result.keyFile = args[i]
                }
            case "-s":
                if i + 1 < args.count {
                    i += 1
                    result.signatureFile = args[i]
                }
            case "-I":
                if i + 1 < args.count {
                    i += 1
                    result.identity = args[i]
                }
            case "-O":
                if i + 1 < args.count {
                    i += 1
                    result.options.append(args[i])
                }
            case "-r":
                if i + 1 < args.count {
                    i += 1
                }
            case "-U":
                result.useAgentPublicKey = true
            case "-q":
                result.quiet = true
            default:
                if arg.hasPrefix("-Y"), arg.count > 2 {
                    result.operation = String(arg.dropFirst(2))
                } else if arg.hasPrefix("-n"), arg.count > 2 {
                    result.namespace = String(arg.dropFirst(2))
                } else if arg.hasPrefix("-f"), arg.count > 2 {
                    result.keyFile = String(arg.dropFirst(2))
                } else if arg.hasPrefix("-O"), arg.count > 2 {
                    result.options.append(String(arg.dropFirst(2)))
                } else if arg.hasPrefix("-s"), arg.count > 2 {
                    result.signatureFile = String(arg.dropFirst(2))
                } else if arg.hasPrefix("-I"), arg.count > 2 {
                    result.identity = String(arg.dropFirst(2))
                } else if !arg.hasPrefix("-") {
                    result.positionalFiles.append(arg)
                }
            }
            i += 1
        }
        return result
    }

    /// Finds the managed Secure Enclave SSH key (primary or additional) matching `-f <keyFile>`.
    /// Supports:
    /// - Path pointing to any managed `id_ecdsa.pub` (or symlink resolving to it)
    /// - Any file (including Git's temporary `.git_signing_key_tmp*` for `key::` literals) whose
    ///   OpenSSH public key blob matches a managed Secure Enclave public key blob
    /// - Direct literal `key::ecdsa-sha2-nistp256 ...` or raw `ecdsa-sha2-nistp256 ...` string
    /// - Fingerprint (`SHA256:...`), short key ID, slug/name, or principal email match
    public static func findMatchingKey(
        requestedKeyFile: String?,
        config: SESSHConfig,
        store: ConfigStore
    ) -> ResolvedKey? {
        let allKeys = store.allResolvedKeys(config: config)
        guard let requested = requestedKeyFile?.trimmingCharacters(in: .whitespacesAndNewlines),
              !requested.isEmpty else {
            return allKeys.first
        }

        // 1. Direct fingerprint / keyID / slug / principal match
        let lower = requested.lowercased()
        let upper = requested.uppercased()
        for key in allKeys {
            if requested == key.fingerprint
                || upper == key.keyID.uppercased()
                || lower == key.id.lowercased()
                || key.allPrincipals.contains(where: { $0.lowercased() == lower }) {
                return key
            }
        }

        // 2. Direct path match with any stored id_ecdsa.pub
        let expanded = (requested as NSString).expandingTildeInPath
        let requestedURL = URL(fileURLWithPath: expanded).standardizedFileURL.resolvingSymlinksInPath()
        for key in allKeys {
            let storedPubURL = key.publicKeyURL.standardizedFileURL.resolvingSymlinksInPath()
            if requestedURL.path == storedPubURL.path {
                return key
            }
        }

        let keyBlobs: [(ResolvedKey, Data)] = allKeys.compactMap { key in
            guard let blob = try? key.publicKeyMaterial().publicKeyBlob() else { return nil }
            return (key, blob)
        }

        // 3. Literal key string (e.g. `key::ecdsa-sha2-nistp256 ...`)
        if let parsed = OpenSSH.parsePublicKeyLine(requested), parsed.keyType == OpenSSH.keyType {
            if let hit = keyBlobs.first(where: { $0.1 == parsed.blob }) {
                return hit.0
            }
        }

        // 4. Read file contents and compare OpenSSH public key blob (handles Git tmp key files & copies)
        if let content = try? String(contentsOfFile: expanded, encoding: .utf8) {
            for line in content.components(separatedBy: .newlines) {
                let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }
                if let parsed = OpenSSH.parsePublicKeyLine(trimmed), parsed.keyType == OpenSSH.keyType {
                    if let hit = keyBlobs.first(where: { $0.1 == parsed.blob }) {
                        return hit.0
                    }
                }
            }
        }

        return nil
    }

    /// Backwards-compatible boolean wrapper around `findMatchingKey`.
    public static func keyMatches(requestedKeyFile: String?, config: SESSHConfig, store: ConfigStore) -> Bool {
        findMatchingKey(requestedKeyFile: requestedKeyFile, config: config, store: store) != nil
    }
}
