import Foundation
import SESSHCore
import Darwin

let appVersion = "0.1.0"

let knownSubcommands: Set<String> = [
    "init", "status", "unlock", "lock",
    "export-public", "export-allowed-signers",
    "sign", "verify",
    "passkey", "config", "setup-git", "agent",
    "help", "version"
]

func printUsage() {
    let text = """
    se-ssh-key v\(appVersion) — Signing-Only OpenSSH (ECDSA P-256) Key backed by macOS Secure Enclave

    USAGE:
      se-ssh-key init [options]              Generate a Secure Enclave P-256 SSH signing key
        --email <EMAIL>                      Principal email (defaults to `git config user.email`)
        --comment <COMMENT>                  Public key comment (defaults to email)
        --auth-mode <touchid|hybrid>         Hardware ACL mode (default: touchid)
                                               touchid: Secure Enclave enforces hardware .userPresence
                                               hybrid:  Non-exportable SE key, unlock via Touch ID OR Passkey
        --ttl <1..300>                       Auto-sign window in seconds (default & max: 300 = 5m)
        --setup-git                          Configure global git SSH signing settings automatically
        --force                              Overwrite existing key in $SE_SSH_KEY_HOME

      se-ssh-key status                      Show key fingerprint, hardware mode, and remaining unlock time
      se-ssh-key unlock [--touchid|--passkey] Activate signing session (valid up to 5 minutes)
      se-ssh-key lock                        Immediately lock & invalidate active session
      se-ssh-key export-public               Print OpenSSH public key line (for GitHub Signing Keys)
      se-ssh-key export-allowed-signers      Print OpenSSH allowed_signers entry (for git verify-commit)

      se-ssh-key sign [-n <ns>] [--hash <sha512|sha256>] [<file>]
                                             Sign a file (writes <file>.sig) or stdin (prints SSHSIG)
      se-ssh-key verify -s <sigfile> [-n <ns>] [<file>]
                                             Verify an SSHSIG signature natively against stored public key

      se-ssh-key passkey register [--label <NAME>]  Register a WebAuthn/FIDO2 Passkey via localhost
      se-ssh-key passkey auth                       Test Passkey verification
      se-ssh-key passkey remove                     Remove registered Passkey

      se-ssh-key config [--ttl <1..300>] [--prefer-auth <touchid|passkey>]
      se-ssh-key setup-git [--global|--local] [--no-allowed-signers]
                                             Configure git gpg.format=ssh, gpg.ssh.program, signingkey
      se-ssh-key agent [--foreground] [--tcp-port <PORT>] [--stop]
                                             Manage local signing agent & Docker TCP bridge

    SECURITY ISOLATION:
      se-ssh-key intentionally does NOT expose an SSH_AUTH_SOCK authentication agent.
      It acts as Git's `gpg.ssh.program` (`ssh-keygen -Y sign` compatible) and enforces the
      `SSHSIG` preamble, so the key can sign commits/tags/files while staying 100% isolated
      from `ssh` / `git clone` authentication.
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
    var comment: String?
    var authMode: AuthMode = .touchid
    var ttl = SESSHConfig.defaultTTLSeconds
    var setupGit = false
    var force = false

    var i = 0
    while i < args.count {
        switch args[i] {
        case "--email":
            i += 1; guard i < args.count else { throw CLIError.missingValue("--email") }
            email = args[i]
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
        case "--force":
            force = true
        default:
            throw CLIError.invalidArgument("Unknown option for init: \(args[i])")
        }
        i += 1
    }

    if store.isInitialized && !force {
        throw ConfigStoreError.alreadyInitialized(store.homeDir)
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

    // Stop running agent if overwriting
    let client = AgentClient(store: store, executablePath: resolveInstalledExecutablePath())
    if client.isRunning() {
        _ = try? client.send(AgentRequest(action: .shutdown), autoStart: false)
    }

    let signer = SecureEnclaveSigner()
    let creationTime = UInt32(Date().timeIntervalSince1970)
    let (blob, pubX963) = try signer.createKey(authMode: authMode, context: nil)
    let material = try OpenSSH.PublicKeyMaterial(publicKeyX963: pubX963)
    let pubLine = material.openSSHPublicKeyLine(comment: finalComment)
    let allowedSigners = material.allowedSignersLine(principal: finalEmail, namespaces: "git")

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
    try store.saveAllowedSigners(allowedSigners)

    print("Initialized Secure Enclave SSH signing key!")
    print("  Principal:       \(config.principal)")
    print("  Key ID:          \(config.keyID)")
    print("  Fingerprint:     \(config.fingerprint)")
    print("  Auth Mode:       \(config.authMode.rawValue) (TTL cap: \(config.ttlSeconds)s)")
    print("  Public Key:      \(store.publicKeyURL.path)")
    print("  Allowed Signers: \(store.allowedSignersURL.path)")
    print("  Home Dir:        \(store.homeDir.path)")

    if setupGit {
        try cmdSetupGit(store: store, args: ["--global"])
    }

    print("\nNext step: upload your public key as a GitHub Signing Key (NOT Authentication Key):")
    print("  se-ssh-key export-public | gh ssh-key add --type signing -t \"Mac Secure Enclave\" -")
}

func cmdStatus(store: ConfigStore) throws {
    let config = try store.loadConfig()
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
        print("  Principal:    \(config.principal)")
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
        print("  Principal:    \(config.principal)")
        print("  Public Key:   \(store.publicKeyURL.path)")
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

func cmdExportPublic(store: ConfigStore) throws {
    let pub = try store.loadPublicKey()
    print(pub, terminator: "")
}

func cmdExportAllowedSigners(store: ConfigStore) throws {
    let content = try store.loadAllowedSigners()
    print(content, terminator: "")
}

func performSSHSIGSign(
    store: ConfigStore,
    config: SESSHConfig,
    message: Data,
    namespace: String,
    hashAlgorithm: OpenSSH.HashAlgorithm
) throws -> String {
    let material = try config.publicKeyMaterial()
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
        authMethod: .auto,
        reason: "Sign \(namespace) payload with Secure Enclave SSH key \(config.keyID)"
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
        default:
            if args[i].hasPrefix("-") && args[i] != "-" {
                throw CLIError.invalidArgument("Unknown option for sign: \(args[i])")
            }
            files.append(args[i])
        }
        i += 1
    }

    if files.isEmpty || (files.count == 1 && files[0] == "-") {
        let message = FileHandle.standardInput.readDataToEndOfFile()
        let armored = try performSSHSIGSign(
            store: store,
            config: config,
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
                config: config,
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
        default:
            if args[i].hasPrefix("-") && args[i] != "-" {
                throw CLIError.invalidArgument("Unknown option for verify: \(args[i])")
            }
            file = args[i]
        }
        i += 1
    }

    guard let sigPath = sigFile else {
        throw CLIError.invalidArgument("Usage: se-ssh-key verify -s <sigfile> [-n <namespace>] [<file>]")
    }

    let armored = try String(contentsOfFile: sigPath, encoding: .utf8)
    let message: Data
    if let file, file != "-" {
        message = try Data(contentsOf: URL(fileURLWithPath: file))
    } else {
        message = FileHandle.standardInput.readDataToEndOfFile()
    }

    let expectedBlob = try config.publicKeyMaterial().publicKeyBlob()
    let info = try OpenSSH.verifySignature(
        armoredSignature: armored,
        message: message,
        expectedNamespace: namespace,
        expectedPublicKeyBlob: expectedBlob
    )
    print("Good \"\(info.namespace)\" signature for \(config.principal) with \(OpenSSH.keyType) key \(info.publicKeyMaterial.fingerprintSHA256())")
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
    _ = try store.loadConfig()
    let scope = args.contains("--local") ? "--local" : "--global"
    let setAllowedSigners = !args.contains("--no-allowed-signers")
    let binPath = resolveInstalledExecutablePath()

    var settings: [(String, String)] = [
        ("gpg.format", "ssh"),
        ("gpg.ssh.program", binPath),
        ("user.signingkey", store.publicKeyURL.path),
        ("commit.gpgsign", "true"),
        ("tag.gpgsign", "true")
    ]
    if setAllowedSigners {
        settings.append(("gpg.ssh.allowedSignersFile", store.allowedSignersURL.path))
    }

    for (k, v) in settings {
        let (code, _, err) = runProcessCapture("/usr/bin/git", args: ["config", scope, k, v])
        if code != 0 {
            throw CLIError.commandFailed("git config \(scope) \(k) \(v) failed: \(err)")
        }
    }
    print("Configured git (\(scope)):")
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

    // If caller explicitly specified a DIFFERENT SSH key, delegate to real ssh-keygen
    if !SSHKeygenCLIParser.keyMatches(requestedKeyFile: parsed.keyFile, config: config, store: store) {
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
            config: config,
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
                config: config,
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
        case "status":
            try cmdStatus(store: store)
        case "unlock":
            try cmdUnlock(store: store, args: rest)
        case "lock":
            try cmdLock(store: store)
        case "export-public":
            try cmdExportPublic(store: store)
        case "export-allowed-signers":
            try cmdExportAllowedSigners(store: store)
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
