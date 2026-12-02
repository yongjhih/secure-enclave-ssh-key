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
                // Revocation file (used in verify); consume its argument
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

    /// Determines whether `-f <keyFile>` refers to our configured Secure Enclave SSH key.
    /// Supports:
    /// - Path pointing to `~/.se-ssh-key/id_ecdsa.pub` (or symlink resolving to it)
    /// - Any file (including Git's temporary `.git_signing_key_tmp*` for `key::` literals) whose
    ///   OpenSSH public key blob matches our Secure Enclave public key blob
    /// - Direct literal `key::ecdsa-sha2-nistp256 ...` or raw `ecdsa-sha2-nistp256 ...` string
    /// - Fingerprint (`SHA256:...`) or short key ID match
    public static func keyMatches(requestedKeyFile: String?, config: SESSHConfig, store: ConfigStore) -> Bool {
        guard let requested = requestedKeyFile?.trimmingCharacters(in: .whitespacesAndNewlines),
              !requested.isEmpty else {
            return true
        }

        // 1. Direct fingerprint / keyID match
        if requested == config.fingerprint || requested.uppercased() == config.keyID.uppercased() {
            return true
        }

        // 2. Direct path match with stored id_ecdsa.pub
        let expanded = (requested as NSString).expandingTildeInPath
        let requestedURL = URL(fileURLWithPath: expanded).standardizedFileURL.resolvingSymlinksInPath()
        let storedPubURL = store.publicKeyURL.standardizedFileURL.resolvingSymlinksInPath()
        if requestedURL.path == storedPubURL.path {
            return true
        }

        guard let expectedBlob = try? config.publicKeyMaterial().publicKeyBlob() else {
            return false
        }

        // 3. Literal key string (e.g. `key::ecdsa-sha2-nistp256 ...`)
        if let parsed = OpenSSH.parsePublicKeyLine(requested) {
            return parsed.keyType == OpenSSH.keyType && parsed.blob == expectedBlob
        }

        // 4. Read file contents and compare OpenSSH public key blob (handles Git tmp key files & copies)
        if let content = try? String(contentsOfFile: expanded, encoding: .utf8) {
            for line in content.components(separatedBy: .newlines) {
                let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }
                if let parsed = OpenSSH.parsePublicKeyLine(trimmed) {
                    if parsed.keyType == OpenSSH.keyType && parsed.blob == expectedBlob {
                        return true
                    }
                }
            }
        }

        return false
    }
}
