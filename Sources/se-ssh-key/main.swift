import Foundation
import SESSHCore
import Darwin

let appVersion = "0.2.0"

let knownSubcommands: Set<String> = [
    "init", "list", "status", "unlock", "lock",
    "export-public", "export-allowed-signers",
    "add-email", "remove",
    "sign", "verify",
    "passkey", "config", "setup-git", "agent",
    "help", "version"
]

func printUsage() {
    let text = """
    se-ssh-key v\(appVersion) — Signing-Only OpenSSH (ECDSA P-256) Key backed by macOS Secure Enclave

    USAGE:
      se-ssh-key init [options]              Generate a Secure Enclave P-256 SSH signing key
                                             (Re-run with a new --email to add a bot/work key!)
        --email <EMAIL>                      Principal email (defaults to `git config user.email`)
        --name <SLUG>                        Optional short key name/alias (e.g. `bot`, `work`)
        --comment <COMMENT>                  Public key comment (defaults to email)
        --auth-mode <touchid|hybrid>         Hardware ACL mode (default: touchid)
                                               touchid: Secure Enclave enforces hardware .userPresence
                                               hybrid:  Non-exportable SE key, unlock via Touch ID OR Passkey
        --ttl <1..300>                       Auto-sign window in seconds (default & max: 300 = 5m)
        --setup-git                          Configure git SSH signing settings automatically
        --global | --local                   Scope for --setup-git (primary: global, additional: local)
        --force                              Overwrite existing key matching --email / --name

      se-ssh-key list                        List all managed Secure Enclave SSH signing keys
      se-ssh-key status                      Show agent state, hardware mode, keys, and remaining unlock time
      se-ssh-key unlock [--touchid|--passkey] Activate signing session (valid up to 5 minutes)
      se-ssh-key lock                        Immediately lock & invalidate active session

      se-ssh-key export-public [--email <EMAIL> | --key <ID|NAME>]
                                             Print OpenSSH public key line (for GitHub Signing Keys)
      se-ssh-key export-allowed-signers      Print combined allowed_signers for all managed keys
      se-ssh-key add-email <EMAIL> [--key <ID|NAME|EMAIL>]
                                             Add an alias email to an existing key (same GitHub account)
      se-ssh-key remove (--email <EMAIL> | --key <ID|NAME>)
                                             Remove an additional managed key

      se-ssh-key sign [--email <EMAIL> | --key <ID|NAME>] [-n <ns>] [--hash <sha512|sha256>] [<file>]
                                             Sign a file (writes <file>.sig) or stdin (prints SSHSIG)
      se-ssh-key verify -s <sigfile> [-n <ns>] [--email <EMAIL> | --key <ID|NAME>] [<file>]
                                             Verify an SSHSIG signature natively against managed keys

      se-ssh-key passkey register [--label <NAME>]  Register a WebAuthn/FIDO2 Passkey via localhost
      se-ssh-key passkey auth                       Test Passkey verification
      se-ssh-key passkey remove                     Remove registered Passkey

      se-ssh-key config [--ttl <1..300>] [--prefer-auth <touchid|passkey>]
      se-ssh-key setup-git [--global|--local] [--email <EMAIL> | --key <ID|NAME>] [--set-user-email] [--no-allowed-signers]
                                             Configure git gpg.format=ssh, gpg.ssh.program, signingkey
      se-ssh-key agent [--foreground] [--tcp-port <PORT>] [--stop]
                                             Manage local signing agent & Docker TCP bridge

    SECURITY ISOLATION:
      se-ssh-key intentionally does NOT expose an SSH_AUTH_SOCK authentication agent.
      It acts as Git's `gpg.ssh.program` (`ssh-keygen -Y sign` compatible), automatically
      routes signatures to the matching Secure Enclave key from `-f`, and enforces the
      `SSHSIG` preamble so keys stay 100% isolated from `ssh` / `git clone` authentication.
    """
    print(text)
}

func stderrPrint(_ message: String) {
    fputs(message + "\n", stderr)
}

func runProcessCapture(_ path: String, args: [String], stdinData: Data? = nil) -> (Int32, String, String) {
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: path)
    proc.arguments = args
    let outPipe = Pipe()
    let errPipe = Pipe()
    proc.standardOutput = outPipe
    proc.standardError = errPipe
    if let stdinData {
        let inPipe = Pipe()
        proc.standardInput = inPipe
        do {
            try proc.run()
            inPipe.fileHandleForWriting.write(stdinData)
            inPipe.fileHandleForWriting.closeFile()
        } catch {
            return (1, "", error.localizedDescription)
        }
    } else {
        do {
            try proc.run()
        } catch {
            return (1, "", error.localizedDescription)
        }
    }
    proc.waitUntilExit()
    let out = String(data: outPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
    let err = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
    return (proc.terminationStatus, out.trimmingCharacters(in: .whitespacesAndNewlines), err.trimmingCharacters(in: .whitespacesAndNewlines))
}

func execRealSSHKeygen(store: ConfigStore, args: [String]) -> Never {
    let config = try? store.loadConfig()
    let realPath = store.resolveRealSSHKeygenPath(config: config)
    let cArgs = ([realPath] + args).map { strdup($0) } + [nil]
    execv(realPath, cArgs)
    stderrPrint("se-ssh-key: failed to exec real ssh-keygen at \(realPath): \(String(cString: strerror(errno)))")
    exit(127)
}

func resolveInstalledExecutablePath() -> String {
    var size: UInt32 = 1024
    var buf = [CChar](repeating: 0, count: Int(size))
    if _NSGetExecutablePath(&buf, &size) == 0 {
        let raw = String(cString: buf)
        return URL(fileURLWithPath: raw).standardizedFileURL.path
    }
    return URL(fileURLWithPath: CommandLine.arguments[0]).standardizedFileURL.path
}

// MARK: - Subcommands

func cmdInit(store: ConfigStore, args: [String]) throws {
    var email: String?
    var nameSlug: String?
    var comment: String?
    var authMode: AuthMode = .touchid
    var ttl = SESSHConfig.defaultTTLSeconds
    var setupGit = false
    var explicitScope: String? = nil
    var force = false

    var i = 0
    while i < args.count {
        switch args[i] {
        case "--email":
            i += 1; guard i < args.count else { throw CLIError.missingValue("--email") }
            email = args[i]
        case "--name":
            i += 1; guard i < args.count else { throw CLIError.missingValue("--name") }
            nameSlug = args[i]
        case "--comment":
            i += 1; guard i < args.count else { throw CLIError.missingValue("--comment") }
            comment = args[i]
        case "--auth-mode":
            i += 1; guard i < args.count else { throw CLIError.missingValue("--auth-mode") }
            guard let m = AuthMode(rawValue: args[i].lowercased()) else {
                throw CLIError.invalidArgument("--auth-mode must be `touchid` or `hybrid`")
            }
            authMode = m
        case "--ttl":
            i += 1; guard i < args.count else { throw CLIError.missingValue("--ttl") }
            guard let parsed = Int(args[i]), parsed >= 1 else {
                throw CLIError.invalidArgument("--ttl must be an integer between 1 and 300")
            }
            if parsed > SESSHConfig.maxHardwareTTLSeconds {
                stderrPrint("[se-ssh-key] Note: TTL capped at hardware maximum \(SESSHConfig.maxHardwareTTLSeconds)s (5 minutes).")
            }
            ttl = SESSHConfig.clampTTL(parsed)
        case "--setup-git":
            setupGit = true
        case "--global":
            explicitScope = "--global"
        case "--local":
            explicitScope = "--local"
        case "--force":
            force = true
        default:
            throw CLIError.invalidArgument("Unknown option for init: \(args[i])")
        }
        i += 1
    }

    if email == nil {
        let (_, gitEmail, _) = runProcessCapture("/usr/bin/git", args: ["config", "--get", "user.email"])
        if !gitEmail.isEmpty { email = gitEmail }
    }
    guard let finalEmail = email, !finalEmail.isEmpty else {
        throw CLIError.invalidArgument("Could not determine email/principal. Provide --email or configure `git config user.email`.")
    }
    let finalComment = comment ?? finalEmail

    guard SecureEnclaveSigner.isAvailable else {
        throw SecureEnclaveError.unavailable
    }

    let signer = SecureEnclaveSigner()
    let creationTime = UInt32(Date().timeIntervalSince1970)

    // Case A: First-time initialization (primary key)
    if !store.isInitialized {
        let (blob, pubX963) = try signer.createKey(authMode: authMode, context: nil)
        let material = try OpenSSH.PublicKeyMaterial(publicKeyX963: pubX963)
        let pubLine = material.openSSHPublicKeyLine(comment: finalComment)
        let realSSHKeygen = store.resolveRealSSHKeygenPath()

        let config = SESSHConfig(
            keyID: material.shortKeyID(),
            fingerprint: material.fingerprintSHA256(),
            principal: finalEmail,
            comment: finalComment,
            creationTime: creationTime,
            publicKeyX963Base64: pubX963.base64EncodedString(),
            authMode: authMode,
            preferredAuth: .touchid,
            ttlSeconds: ttl,
            passkey: nil,
            realSSHKeygenPath: FileManager.default.isExecutableFile(atPath: realSSHKeygen) ? realSSHKeygen : nil
        )

        try store.saveKeyBlob(blob)
        try store.saveConfig(config)
        try store.savePublicKey(pubLine)
        _ = try store.rebuildAllowedSigners(config: config)

        print("Initialized primary Secure Enclave SSH signing key!")
        print("  Principal:       \(config.principal)")
        print("  Key ID:          \(config.keyID)")
        print("  Fingerprint:     \(config.fingerprint)")
        print("  Auth Mode:       \(config.authMode.rawValue) (TTL cap: \(config.ttlSeconds)s)")
        print("  Public Key:      \(store.publicKeyURL.path)")
        print("  Allowed Signers: \(store.allowedSignersURL.path)")
        print("  Home Dir:        \(store.homeDir.path)")

        if setupGit {
            try cmdSetupGit(store: store, args: [explicitScope ?? "--global"])
        }

        print("\nNext step: upload your public key as a GitHub Signing Key (NOT Authentication Key):")
        print("  se-ssh-key export-public | gh ssh-key add --type signing -t \"Mac Secure Enclave\" -")
        return
    }

    // Case B: Already initialized — either rotating an existing key (--force) or adding a new key for another email/bot
    var config = try store.loadConfig()
    let desiredSlug = SESSHConfig.makeKeySlug(from: nameSlug ?? finalEmail)

    // Check if target matches primary key
    let matchesPrimary = (config.principal.lowercased() == finalEmail.lowercased())
        || (nameSlug?.lowercased() == "default")

    if matchesPrimary {
        guard force else {
            throw ConfigStoreError.keyAlreadyExists(finalEmail)
        }
        let client = AgentClient(store: store, executablePath: resolveInstalledExecutablePath())
        if client.isRunning() {
            _ = try? client.send(AgentRequest(action: .shutdown), autoStart: false)
        }

        let (blob, pubX963) = try signer.createKey(authMode: authMode, context: nil)
        let material = try OpenSSH.PublicKeyMaterial(publicKeyX963: pubX963)
        let pubLine = material.openSSHPublicKeyLine(comment: finalComment)

        config.keyID = material.shortKeyID()
        config.fingerprint = material.fingerprintSHA256()
        config.principal = finalEmail
        config.comment = finalComment
        config.creationTime = creationTime
        config.publicKeyX963Base64 = pubX963.base64EncodedString()
        config.authMode = authMode
        config.ttlSeconds = SESSHConfig.clampTTL(ttl)

        try store.saveKeyBlob(blob)
        try store.saveConfig(config)
        try store.savePublicKey(pubLine)
        _ = try store.rebuildAllowedSigners(config: config)

        print("Rotated primary Secure Enclave SSH signing key!")
        print("  Principal:       \(config.principal)")
        print("  Key ID:          \(config.keyID)")
        print("  Fingerprint:     \(config.fingerprint)")
        print("  Public Key:      \(store.publicKeyURL.path)")

        if setupGit {
            try cmdSetupGit(store: store, args: [explicitScope ?? "--global"])
        }
        return
    }

    // Check if target matches an existing additional key
    var extras = config.additionalKeys ?? []
    let existingIdx = extras.firstIndex { entry in
        entry.principal.lowercased() == finalEmail.lowercased()
            || entry.id.lowercased() == desiredSlug.lowercased()
    }

    if existingIdx != nil && !force {
        throw ConfigStoreError.keyAlreadyExists(finalEmail)
    }

    // Determine final slug (keep existing slug on --force overwrite, else ensure uniqueness)
    let slug: String
    if let idx = existingIdx {
        slug = extras[idx].id
    } else {
        slug = desiredSlug == "default" ? "key-\(creationTime)" : desiredSlug
    }

    let (blob, pubX963) = try signer.createKey(authMode: authMode, context: nil)
    let material = try OpenSSH.PublicKeyMaterial(publicKeyX963: pubX963)
    let pubLine = material.openSSHPublicKeyLine(comment: finalComment)

    let entry = ManagedKeyEntry(
        id: slug,
        keyID: material.shortKeyID(),
        fingerprint: material.fingerprintSHA256(),
        principal: finalEmail,
        extraPrincipals: existingIdx.flatMap { extras[$0].extraPrincipals },
        comment: finalComment,
        creationTime: creationTime,
        publicKeyX963Base64: pubX963.base64EncodedString(),
        authMode: authMode
    )

    if let idx = existingIdx {
        extras[idx] = entry
    } else {
        extras.append(entry)
    }
    config.additionalKeys = extras

    try store.saveKeyBlob(blob, forSlug: slug)
    try store.savePublicKey(pubLine, forSlug: slug)
    try store.saveConfig(config)
    _ = try store.rebuildAllowedSigners(config: config)

    let pubPath = store.publicKeyURL(forSlug: slug).path
    print(existingIdx != nil ? "Rotated additional Secure Enclave SSH signing key!" : "Added new Secure Enclave SSH signing key!")
    print("  Name (slug):     \(entry.id)")
    print("  Principal:       \(entry.principal)")
    print("  Key ID:          \(entry.keyID)")
    print("  Fingerprint:     \(entry.fingerprint)")
    print("  Auth Mode:       \(entry.authMode.rawValue)")
    print("  Public Key:      \(pubPath)")
    print("  Allowed Signers: \(store.allowedSignersURL.path) (updated with all keys)")

    if setupGit {
        let scope = explicitScope ?? "--local"
        try cmdSetupGit(store: store, args: [scope, "--email", entry.principal])
    }

    print("\nNext steps:")
    print("  1. Upload this key as a Signing Key on the target GitHub account:")
    print("       se-ssh-key export-public --email \"\(entry.principal)\"")
    print("  2. Configure a repository to sign commits with this key:")
    print("       se-ssh-key setup-git --local --email \"\(entry.principal)\" --set-user-email")
}

func cmdList(store: ConfigStore) throws {
    let config = try store.loadConfig()
    let keys = store.allResolvedKeys(config: config)
    print("Managed Secure Enclave SSH signing keys (\(keys.count)):")
    for k in keys {
        let tag = k.isPrimary ? "primary" : "additional"
        print("  [\(k.id)] (\(tag), \(k.authMode.rawValue))")
        print("    Principals:  \(k.allPrincipals.joined(separator: ", "))")
        print("    Key ID:      \(k.keyID)")
        print("    Fingerprint: \(k.fingerprint)")
        print("    Public Key:  \(k.publicKeyURL.path)")
    }
}

func cmdStatus(store: ConfigStore) throws {
    let config = try store.loadConfig()
    let keys = store.allResolvedKeys(config: config)
    let client = AgentClient(store: store, executablePath: resolveInstalledExecutablePath())

    if let resp = try? client.send(AgentRequest(action: .status), autoStart: false),
       resp.ok, let st = resp.status {
        print("se-ssh-key status:")
        print("  Agent:        running (pid \(st.pid), signing-only — no SSH_AUTH_SOCK)")
        print("  Session:      \(st.unlocked ? "UNLOCKED (\(st.remainingSeconds)s remaining, via \(st.unlockedBy ?? "unknown"))" : "LOCKED")")
        print("  Auth Mode:    \(st.authMode.rawValue)")
        print("  Preferred:    \(st.preferredAuth.rawValue)")
        print("  TTL Window:   \(st.ttlSeconds)s (hardware max: \(SESSHConfig.maxHardwareTTLSeconds)s)")
        print("  Passkey:      \(st.passkeyRegistered ? "registered (\(config.passkey?.label ?? ""))" : "not registered")")
        print("  Key ID:       \(st.keyID)")
        print("  Fingerprint:  \(st.fingerprint)")
        print("  Principal:    \(config.primaryAllPrincipals.joined(separator: ", "))")
        print("  Public Key:   \(store.publicKeyURL.path)")
    } else {
        print("se-ssh-key status:")
        print("  Agent:        stopped (will auto-start on next git commit or unlock)")
        print("  Session:      LOCKED")
        print("  Auth Mode:    \(config.authMode.rawValue)")
        print("  Preferred:    \(config.preferredAuth.rawValue)")
        print("  TTL Window:   \(config.ttlSeconds)s (hardware max: \(SESSHConfig.maxHardwareTTLSeconds)s)")
        print("  Passkey:      \(config.passkey != nil ? "registered (\(config.passkey?.label ?? ""))" : "not registered")")
        print("  Key ID:       \(config.keyID)")
        print("  Fingerprint:  \(config.fingerprint)")
        print("  Principal:    \(config.primaryAllPrincipals.joined(separator: ", "))")
        print("  Public Key:   \(store.publicKeyURL.path)")
    }

    if keys.count > 1 {
        print("  Extra Keys:   \(keys.count - 1) additional key(s) — run `se-ssh-key list` for details")
        for k in keys.dropFirst() {
            print("    - [\(k.id)] \(k.principal) (\(k.keyID), \(k.authMode.rawValue))")
        }
    }
}

func cmdUnlock(store: ConfigStore, args: [String]) throws {
    _ = try store.loadConfig()
    var method: AgentAuthRequestMethod = .auto
    for arg in args {
        switch arg {
        case "--touchid": method = .touchid
        case "--passkey": method = .passkey
        default: throw CLIError.invalidArgument("Unknown option for unlock: \(arg)")
        }
    }
    let client = AgentClient(store: store, executablePath: resolveInstalledExecutablePath())
    let resp = try client.send(AgentRequest(action: .unlock, authMethod: method))
    guard resp.ok, let st = resp.status else {
        throw AgentClientError.agentError(resp.error ?? "Unlock failed")
    }
    print("Unlocked se-ssh-key signing session via \(st.unlockedBy ?? method.rawValue) (valid for \(st.remainingSeconds)s).")
}

func cmdLock(store: ConfigStore) throws {
    let client = AgentClient(store: store, executablePath: resolveInstalledExecutablePath())
    if !client.isRunning() {
        print("se-ssh-key agent is not running (already locked).")
        return
    }
    let resp = try client.send(AgentRequest(action: .lock), autoStart: false)
    guard resp.ok else {
        throw AgentClientError.agentError(resp.error ?? "Lock failed")
    }
    print("Locked se-ssh-key signing session. Next commit will require re-activation.")
}

func cmdExportPublic(store: ConfigStore, args: [String]) throws {
    let config = try store.loadConfig()
    var selector: String? = nil
    var i = 0
    while i < args.count {
        switch args[i] {
        case "--email", "--key":
            i += 1; guard i < args.count else { throw CLIError.missingValue(args[i - 1]) }
            selector = args[i]
        default:
            throw CLIError.invalidArgument("Unknown option for export-public: \(args[i])")
        }
        i += 1
    }
    let key = try store.resolveKey(selector: selector, config: config)
    let pub = try store.loadPublicKey(for: key)
    print(pub, terminator: "")
}

func cmdExportAllowedSigners(store: ConfigStore) throws {
    let config = try store.loadConfig()
    let content = try store.rebuildAllowedSigners(config: config)
    print(content, terminator: "")
}

func cmdAddEmail(store: ConfigStore, args: [String]) throws {
    var newEmail: String? = nil
    var selector: String? = nil

    var i = 0
    while i < args.count {
        switch args[i] {
        case "--key":
            i += 1; guard i < args.count else { throw CLIError.missingValue("--key") }
            selector = args[i]
        case "--email":
            i += 1; guard i < args.count else { throw CLIError.missingValue("--email") }
            newEmail = args[i]
        default:
            if args[i].hasPrefix("-") {
                throw CLIError.invalidArgument("Unknown option for add-email: \(args[i])")
            }
            newEmail = args[i]
        }
        i += 1
    }

    guard let emailToAdd = newEmail?.trimmingCharacters(in: .whitespacesAndNewlines), !emailToAdd.isEmpty else {
        throw CLIError.invalidArgument("Usage: se-ssh-key add-email <EMAIL> [--key <ID|NAME|EMAIL>]")
    }

    var config = try store.loadConfig()
    let target = try store.resolveKey(selector: selector, config: config)

    if target.isPrimary {
        var extra = config.extraPrincipals ?? []
        if !config.primaryAllPrincipals.contains(where: { $0.lowercased() == emailToAdd.lowercased() }) {
            extra.append(emailToAdd)
            config.extraPrincipals = extra
        }
    } else {
        var extras = config.additionalKeys ?? []
        if let idx = extras.firstIndex(where: { $0.id == target.id }) {
            var ep = extras[idx].extraPrincipals ?? []
            if !extras[idx].allPrincipals.contains(where: { $0.lowercased() == emailToAdd.lowercased() }) {
                ep.append(emailToAdd)
                extras[idx].extraPrincipals = ep
                config.additionalKeys = extras
            }
        }
    }

    try store.saveConfig(config)
    _ = try store.rebuildAllowedSigners(config: config)
    print("Added alias email '\(emailToAdd)' to key [\(target.id)] (\(target.keyID)) and updated \(store.allowedSignersURL.path).")
}

func cmdRemove(store: ConfigStore, args: [String]) throws {
    var selector: String? = nil
    var i = 0
    while i < args.count {
        switch args[i] {
        case "--email", "--key":
            i += 1; guard i < args.count else { throw CLIError.missingValue(args[i - 1]) }
            selector = args[i]
        default:
            if args[i].hasPrefix("-") {
                throw CLIError.invalidArgument("Unknown option for remove: \(args[i])")
            }
            selector = args[i]
        }
        i += 1
    }

    guard let sel = selector, !sel.isEmpty else {
        throw CLIError.invalidArgument("Usage: se-ssh-key remove (--email <EMAIL> | --key <ID|NAME>)")
    }

    var config = try store.loadConfig()
    let target = try store.resolveKey(selector: sel, config: config)
    guard !target.isPrimary else {
        throw ConfigStoreError.cannotRemovePrimaryKey
    }

    var extras = config.additionalKeys ?? []
    extras.removeAll { $0.id == target.id }
    config.additionalKeys = extras.isEmpty ? nil : extras

    try store.removeKeyFiles(forSlug: target.id)
    try store.saveConfig(config)
    _ = try store.rebuildAllowedSigners(config: config)
    print("Removed additional key [\(target.id)] (\(target.principal), \(target.keyID)) and updated allowed_signers.")
}

func performSSHSIGSign(
    store: ConfigStore,
    key: ResolvedKey,
    message: Data,
    namespace: String,
    hashAlgorithm: OpenSSH.HashAlgorithm
) throws -> String {
    let material = try key.publicKeyMaterial()
    let prepared = OpenSSH.prepareSignature(
        material: material,
        message: message,
        namespace: namespace,
        hashAlgorithm: hashAlgorithm
    )

    let client = AgentClient(store: store, executablePath: resolveInstalledExecutablePath())
    let resp = try client.send(AgentRequest(
        action: .sign,
        payloadBase64: prepared.signedData.base64EncodedString(),
        keyID: key.keyID,
        authMethod: .auto,
        reason: "Sign \(namespace) payload with Secure Enclave SSH key \(key.keyID) (\(key.principal))"
    ))

    guard resp.ok,
          let sigB64 = resp.signatureBase64,
          let rawSig = Data(base64Encoded: sigB64) else {
        throw AgentClientError.agentError(resp.error ?? "Agent failed to sign")
    }

    let (_, armored) = try OpenSSH.completeSignature(prepared: prepared, rawSignature: rawSig)
    return armored
}

func cmdSign(store: ConfigStore, args: [String]) throws {
    let config = try store.loadConfig()
    var namespace = "file"
    var hashAlg: OpenSSH.HashAlgorithm = .sha512
    var selector: String? = nil
    var files: [String] = []

    var i = 0
    while i < args.count {
        switch args[i] {
        case "-n", "--namespace":
            i += 1; guard i < args.count else { throw CLIError.missingValue(args[i - 1]) }
            namespace = args[i]
        case "--hash":
            i += 1; guard i < args.count else { throw CLIError.missingValue("--hash") }
            guard let h = OpenSSH.HashAlgorithm(rawValue: args[i].lowercased()) else {
                throw CLIError.invalidArgument("--hash must be `sha512` or `sha256`")
            }
            hashAlg = h
        case "--email", "--key":
            i += 1; guard i < args.count else { throw CLIError.missingValue(args[i - 1]) }
            selector = args[i]
        default:
            if args[i].hasPrefix("-") && args[i] != "-" {
                throw CLIError.invalidArgument("Unknown option for sign: \(args[i])")
            }
            files.append(args[i])
        }
        i += 1
    }

    let targetKey = try store.resolveKey(selector: selector, config: config)

    if files.isEmpty || (files.count == 1 && files[0] == "-") {
        let message = FileHandle.standardInput.readDataToEndOfFile()
        let armored = try performSSHSIGSign(
            store: store,
            key: targetKey,
            message: message,
            namespace: namespace,
            hashAlgorithm: hashAlg
        )
        FileHandle.standardOutput.write(Data(armored.utf8))
    } else {
        for file in files {
            let message = try Data(contentsOf: URL(fileURLWithPath: file))
            let armored = try performSSHSIGSign(
                store: store,
                key: targetKey,
                message: message,
                namespace: namespace,
                hashAlgorithm: hashAlg
            )
            let sigPath = file + ".sig"
            try Data(armored.utf8).write(to: URL(fileURLWithPath: sigPath), options: .atomic)
            stderrPrint("Signing file \(file)")
            stderrPrint("Write signature to \(sigPath)")
        }
    }
}

func cmdVerify(store: ConfigStore, args: [String]) throws {
    let config = try store.loadConfig()
    var namespace = "file"
    var sigFile: String?
    var selector: String? = nil
    var file: String?

    var i = 0
    while i < args.count {
        switch args[i] {
        case "-n", "--namespace":
            i += 1; guard i < args.count else { throw CLIError.missingValue(args[i - 1]) }
            namespace = args[i]
        case "-s", "--signature":
            i += 1; guard i < args.count else { throw CLIError.missingValue(args[i - 1]) }
            sigFile = args[i]
        case "--email", "--key":
            i += 1; guard i < args.count else { throw CLIError.missingValue(args[i - 1]) }
            selector = args[i]
        default:
            if args[i].hasPrefix("-") && args[i] != "-" {
                throw CLIError.invalidArgument("Unknown option for verify: \(args[i])")
            }
            file = args[i]
        }
        i += 1
    }

    guard let sigPath = sigFile else {
        throw CLIError.invalidArgument("Usage: se-ssh-key verify -s <sigfile> [-n <namespace>] [--email <EMAIL> | --key <ID|NAME>] [<file>]")
    }

    let armored = try String(contentsOfFile: sigPath, encoding: .utf8)
    let message: Data
    if let file, file != "-" {
        message = try Data(contentsOf: URL(fileURLWithPath: file))
    } else {
        message = FileHandle.standardInput.readDataToEndOfFile()
    }

    let candidates: [ResolvedKey]
    if let selector {
        candidates = [try store.resolveKey(selector: selector, config: config)]
    } else {
        candidates = store.allResolvedKeys(config: config)
    }

    var lastError: Error = OpenSSHError.publicKeyMismatch
    for key in candidates {
        let expectedBlob = try key.publicKeyMaterial().publicKeyBlob()
        do {
            let info = try OpenSSH.verifySignature(
                armoredSignature: armored,
                message: message,
                expectedNamespace: namespace,
                expectedPublicKeyBlob: expectedBlob
            )
            print("Good \"\(info.namespace)\" signature for \(key.principal) with \(OpenSSH.keyType) key \(info.publicKeyMaterial.fingerprintSHA256())")
            return
        } catch {
            lastError = error
        }
    }
    throw lastError
}

func cmdPasskey(store: ConfigStore, args: [String]) throws {
    guard let sub = args.first else {
        throw CLIError.invalidArgument("Usage: se-ssh-key passkey <register|auth|remove>")
    }
    var config = try store.loadConfig()

    switch sub {
    case "register":
        var label = Host.current().localizedName ?? "Mac Passkey"
        var i = 1
        while i < args.count {
            if args[i] == "--label", i + 1 < args.count {
                i += 1
                label = args[i]
            }
            i += 1
        }
        let cred = try WebAuthnLocalServer.runRegistration(
            userName: config.principal,
            displayName: config.comment,
            label: label
        )
        config.passkey = cred
        try store.saveConfig(config)
        print("Registered Passkey '\(cred.label)' (credential ID: \(cred.credentialIDBase64URL)).")
        if config.authMode == .touchid {
            print("Note: Key is in strict `touchid` hardware mode; `--passkey` will verify Passkey + Touch ID (2FA).")
            print("To allow standalone Passkey unlock without Touch ID, initialize with `--auth-mode hybrid`.")
        }

    case "auth":
        guard var cred = config.passkey else {
            throw WebAuthnError.noPasskeyRegistered
        }
        let newCount = try WebAuthnLocalServer.runAuthentication(
            credential: cred,
            reason: "Test Passkey verification for se-ssh-key (\(config.keyID))"
        )
        cred.signCount = newCount
        config.passkey = cred
        try store.saveConfig(config)
        print("Passkey verified successfully! (signCount=\(newCount))")

    case "remove":
        config.passkey = nil
        if config.preferredAuth == .passkey {
            config.preferredAuth = .touchid
        }
        try store.saveConfig(config)
        print("Removed registered Passkey.")

    default:
        throw CLIError.invalidArgument("Unknown passkey subcommand: \(sub)")
    }
}

func cmdConfig(store: ConfigStore, args: [String]) throws {
    var config = try store.loadConfig()
    if args.isEmpty {
        print("ttlSeconds    = \(config.ttlSeconds) (max: \(SESSHConfig.maxHardwareTTLSeconds))")
        print("authMode      = \(config.authMode.rawValue)")
        print("preferredAuth = \(config.preferredAuth.rawValue)")
        return
    }

    var i = 0
    while i < args.count {
        switch args[i] {
        case "--ttl":
            i += 1; guard i < args.count else { throw CLIError.missingValue("--ttl") }
            guard let v = Int(args[i]), v >= 1 else {
                throw CLIError.invalidArgument("--ttl must be between 1 and 300")
            }
            if v > SESSHConfig.maxHardwareTTLSeconds {
                stderrPrint("[se-ssh-key] Note: TTL capped at hardware maximum \(SESSHConfig.maxHardwareTTLSeconds)s (5 minutes).")
            }
            config.ttlSeconds = SESSHConfig.clampTTL(v)
        case "--prefer-auth":
            i += 1; guard i < args.count else { throw CLIError.missingValue("--prefer-auth") }
            guard let p = PreferredAuth(rawValue: args[i].lowercased()) else {
                throw CLIError.invalidArgument("--prefer-auth must be `touchid` or `passkey`")
            }
            if p == .passkey && config.passkey == nil {
                throw WebAuthnError.noPasskeyRegistered
            }
            config.preferredAuth = p
        default:
            throw CLIError.invalidArgument("Unknown option for config: \(args[i])")
        }
        i += 1
    }

    try store.saveConfig(config)
    print("Updated se-ssh-key config: ttlSeconds=\(config.ttlSeconds), preferredAuth=\(config.preferredAuth.rawValue)")
}

func cmdSetupGit(store: ConfigStore, args: [String]) throws {
    let config = try store.loadConfig()
    var scope = "--global"
    var setAllowedSigners = true
    var setUserEmail = false
    var selector: String? = nil

    var i = 0
    while i < args.count {
        switch args[i] {
        case "--local":
            scope = "--local"
        case "--global":
            scope = "--global"
        case "--no-allowed-signers":
            setAllowedSigners = false
        case "--set-user-email":
            setUserEmail = true
        case "--email", "--key":
            i += 1; guard i < args.count else { throw CLIError.missingValue(args[i - 1]) }
            selector = args[i]
        default:
            throw CLIError.invalidArgument("Unknown option for setup-git: \(args[i])")
        }
        i += 1
    }

    let targetKey = try store.resolveKey(selector: selector, config: config)
    let binPath = resolveInstalledExecutablePath()

    var settings: [(String, String)] = [
        ("gpg.format", "ssh"),
        ("gpg.ssh.program", binPath),
        ("user.signingkey", targetKey.publicKeyURL.path),
        ("commit.gpgsign", "true"),
        ("tag.gpgsign", "true")
    ]
    if setUserEmail {
        settings.append(("user.email", targetKey.principal))
    }
    if setAllowedSigners {
        _ = try store.rebuildAllowedSigners(config: config)
        settings.append(("gpg.ssh.allowedSignersFile", store.allowedSignersURL.path))
    }

    for (k, v) in settings {
        let (code, _, err) = runProcessCapture("/usr/bin/git", args: ["config", scope, k, v])
        if code != 0 {
            throw CLIError.commandFailed("git config \(scope) \(k) \(v) failed: \(err)")
        }
    }
    print("Configured git (\(scope)) for key [\(targetKey.id)] (\(targetKey.principal)):")
    for (k, v) in settings {
        print("  \(k) = \(v)")
    }
}

func cmdAgent(store: ConfigStore, args: [String]) throws {
    if args.contains("--stop") {
        let client = AgentClient(store: store, executablePath: resolveInstalledExecutablePath())
        if !client.isRunning() {
            print("se-ssh-key agent is not running.")
            return
        }
        _ = try client.send(AgentRequest(action: .shutdown), autoStart: false)
        print("Stopped se-ssh-key agent.")
        return
    }

    var tcpPort: UInt16? = nil
    if let envPort = ProcessInfo.processInfo.environment["SE_SSH_KEY_TCP_PORT"], let parsed = UInt16(envPort) {
        tcpPort = parsed
    }
    var i = 0
    while i < args.count {
        if args[i] == "--tcp-port", i + 1 < args.count {
            i += 1
            guard let parsed = UInt16(args[i]) else {
                throw CLIError.invalidArgument("--tcp-port must be a valid TCP port (1..65535)")
            }
            tcpPort = parsed
        }
        i += 1
    }

    let session = AgentSession(store: store)
    let server = AgentServer(store: store, session: session, tcpPort: tcpPort)

    let stopQueue = DispatchQueue(label: "com.yongjhih.se-ssh-key.signals")
    let sigInt = DispatchSource.makeSignalSource(signal: SIGINT, queue: stopQueue)
    sigInt.setEventHandler { server.stop() }
    sigInt.resume()
    signal(SIGINT, SIG_IGN)

    let sigTerm = DispatchSource.makeSignalSource(signal: SIGTERM, queue: stopQueue)
    sigTerm.setEventHandler { server.stop() }
    sigTerm.resume()
    signal(SIGTERM, SIG_IGN)

    try server.start()
}

// MARK: - Git `gpg.ssh.program` (`ssh-keygen -Y`) Compatible Mode

func cmdSSHKeygenCompat(store: ConfigStore, args: [String]) throws {
    let parsed = SSHKeygenCLIParser.parse(args)

    // Always delegate verification (`-Y verify`, `-Y find-principals`, `-Y check-novalidate`)
    // and all other non-signing ssh-keygen operations to real `/usr/bin/ssh-keygen`.
    guard parsed.isSignOperation else {
        execRealSSHKeygen(store: store, args: args)
    }

    let config: SESSHConfig
    do {
        config = try store.loadConfig()
    } catch {
        // Not initialized -> delegate to real ssh-keygen
        execRealSSHKeygen(store: store, args: args)
    }

    // Match `-f <keyFile>` against ALL managed Secure Enclave keys (primary + additional)
    guard let matchedKey = SSHKeygenCLIParser.findMatchingKey(
        requestedKeyFile: parsed.keyFile,
        config: config,
        store: store
    ) else {
        execRealSSHKeygen(store: store, args: args)
    }

    guard let namespace = parsed.namespace, !namespace.isEmpty else {
        throw CLIError.invalidArgument("Missing required -n <namespace> for -Y sign")
    }

    let hashAlg = parsed.hashAlgorithm

    if parsed.positionalFiles.isEmpty || (parsed.positionalFiles.count == 1 && parsed.positionalFiles[0] == "-") {
        let message = FileHandle.standardInput.readDataToEndOfFile()
        let armored = try performSSHSIGSign(
            store: store,
            key: matchedKey,
            message: message,
            namespace: namespace,
            hashAlgorithm: hashAlg
        )
        FileHandle.standardOutput.write(Data(armored.utf8))
    } else {
        for filePath in parsed.positionalFiles {
            let message = try Data(contentsOf: URL(fileURLWithPath: filePath))
            let armored = try performSSHSIGSign(
                store: store,
                key: matchedKey,
                message: message,
                namespace: namespace,
                hashAlgorithm: hashAlg
            )
            let sigPath = filePath + ".sig"
            try Data(armored.utf8).write(to: URL(fileURLWithPath: sigPath), options: .atomic)
            if !parsed.quiet {
                stderrPrint("Signing file \(filePath)")
                stderrPrint("Write signature to \(sigPath)")
            }
        }
    }
}

enum CLIError: Error, LocalizedError {
    case missingValue(String)
    case invalidArgument(String)
    case commandFailed(String)

    var errorDescription: String? {
        switch self {
        case .missingValue(let opt): return "Missing value for option \(opt)"
        case .invalidArgument(let msg): return msg
        case .commandFailed(let msg): return msg
        }
    }
}

// MARK: - Main Entrypoint

let rawArgs = Array(CommandLine.arguments.dropFirst())
let store = ConfigStore()

do {
    if rawArgs.isEmpty {
        printUsage()
        exit(0)
    }

    let first = rawArgs[0]
    let rest = Array(rawArgs.dropFirst())

    if first == "-h" || first == "--help" || first == "help" {
        printUsage()
        exit(0)
    }
    if first == "--version" || first == "version" {
        print("se-ssh-key \(appVersion) (OpenSSH ECDSA P-256 SSHSIG / Apple Secure Enclave)")
        exit(0)
    }

    if knownSubcommands.contains(first) {
        switch first {
        case "init":
            try cmdInit(store: store, args: rest)
        case "list":
            try cmdList(store: store)
        case "status":
            try cmdStatus(store: store)
        case "unlock":
            try cmdUnlock(store: store, args: rest)
        case "lock":
            try cmdLock(store: store)
        case "export-public":
            try cmdExportPublic(store: store, args: rest)
        case "export-allowed-signers":
            try cmdExportAllowedSigners(store: store)
        case "add-email":
            try cmdAddEmail(store: store, args: rest)
        case "remove":
            try cmdRemove(store: store, args: rest)
        case "sign":
            try cmdSign(store: store, args: rest)
        case "verify":
            try cmdVerify(store: store, args: rest)
        case "passkey":
            try cmdPasskey(store: store, args: rest)
        case "config":
            try cmdConfig(store: store, args: rest)
        case "setup-git":
            try cmdSetupGit(store: store, args: rest)
        case "agent":
            try cmdAgent(store: store, args: rest)
        default:
            printUsage()
        }
    } else if first.hasPrefix("-") {
        try cmdSSHKeygenCompat(store: store, args: rawArgs)
    } else {
        stderrPrint("se-ssh-key: unknown command '\(first)'. Run `se-ssh-key help` for usage.")
        exit(2)
    }
} catch {
    stderrPrint("se-ssh-key error: \(error.localizedDescription)")
    exit(1)
}
