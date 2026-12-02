import XCTest
import CryptoKit
import LocalAuthentication
import Darwin
@testable import SESSHCore

private final class MockAuthProvider: AuthProvider, @unchecked Sendable {
    var touchIDCalls = 0
    var passkeyCalls = 0
    var nextPasskeySignCount: UInt32 = 1

    func authenticateTouchID(reason: String, reuseDurationSeconds: Int) throws -> LAContext {
        touchIDCalls += 1
        return LAContext()
    }

    func authenticatePasskey(credential: PasskeyCredential, reason: String) throws -> UInt32 {
        passkeyCalls += 1
        defer { nextPasskeySignCount += 1 }
        return nextPasskeySignCount
    }
}

private final class SoftwareTestSigner: SigningBackend, @unchecked Sendable {
    func createKey(authMode: AuthMode, context: LAContext?) throws -> (dataRepresentation: Data, publicKeyX963: Data) {
        let key = P256.Signing.PrivateKey()
        return (key.rawRepresentation, key.publicKey.x963Representation)
    }

    func sign(data: Data, keyBlob: Data, context: LAContext?) throws -> Data {
        let key = try P256.Signing.PrivateKey(rawRepresentation: keyBlob)
        return try key.signature(for: data).rawRepresentation
    }
}

final class SESSHCoreTests: XCTestCase {

    // MARK: - OpenSSH + Real Secure Enclave + Real ssh-keygen Verification

    func testOpenSSHWithRealSecureEnclaveAndSSHKeygenVerify() throws {
        guard SecureEnclaveSigner.isAvailable else {
            throw XCTSkip("Secure Enclave unavailable")
        }

        let signer = SecureEnclaveSigner()
        let (blob, pubX963) = try signer.createKey(authMode: .hybrid)
        let material = try OpenSSH.PublicKeyMaterial(publicKeyX963: pubX963)
        let principal = "se-ssh-test@example.com"
        let pubLine = material.openSSHPublicKeyLine(comment: principal)
        let allowedLine = material.allowedSignersLine(principal: principal, namespaces: "git")

        let commitPayload = Data("""
        tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904
        author SE SSH Test <se-ssh-test@example.com> 1700000000 +0800
        committer SE SSH Test <se-ssh-test@example.com> 1700000000 +0800

        Test commit signed by Apple Secure Enclave SSHSIG
        """.utf8)

        let sshKeygen = "/usr/bin/ssh-keygen"
        guard FileManager.default.isExecutableFile(atPath: sshKeygen) else {
            throw XCTSkip("ssh-keygen not found at \(sshKeygen)")
        }

        let tmpDir = URL(fileURLWithPath: "/tmp/se-ssh-test-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        // Verify OpenSSH SHA256 fingerprint matches `ssh-keygen -lf`
        let pubFile = tmpDir.appendingPathComponent("id_ecdsa.pub")
        try Data(pubLine.utf8).write(to: pubFile)
        let fpRes = runCommand(sshKeygen, args: ["-lf", pubFile.path])
        XCTAssertEqual(fpRes.status, 0, "ssh-keygen -lf failed: \(fpRes.stderr)")
        XCTAssertTrue(fpRes.stdout.contains(material.fingerprintSHA256()), "Fingerprint mismatch:\n\(fpRes.stdout)\nexpected: \(material.fingerprintSHA256())")
        XCTAssertTrue(fpRes.stdout.contains("(ECDSA)"), "Expected (ECDSA) in ssh-keygen -lf output:\n\(fpRes.stdout)")

        let allowedFile = tmpDir.appendingPathComponent("allowed_signers")
        try Data(allowedLine.utf8).write(to: allowedFile)

        // Test both sha512 (default) and sha256 hash algorithms
        for alg in [OpenSSH.HashAlgorithm.sha512, OpenSSH.HashAlgorithm.sha256] {
            let (_, armoredSig) = try OpenSSH.buildSignature(
                material: material,
                message: commitPayload,
                namespace: "git",
                hashAlgorithm: alg
            ) { signedData in
                try signer.sign(data: signedData, keyBlob: blob)
            }

            // 1. Native Swift verification
            let verified = try OpenSSH.verifySignature(
                armoredSignature: armoredSig,
                message: commitPayload,
                expectedNamespace: "git",
                expectedPublicKeyBlob: material.publicKeyBlob()
            )
            XCTAssertEqual(verified.namespace, "git")
            XCTAssertEqual(verified.hashAlgorithm, alg)
            XCTAssertEqual(verified.publicKeyMaterial, material)

            // 2. Tampered message must fail
            XCTAssertThrowsError(try OpenSSH.verifySignature(
                armoredSignature: armoredSig,
                message: Data("tampered".utf8),
                expectedNamespace: "git"
            ))

            // 3. Wrong namespace must fail
            XCTAssertThrowsError(try OpenSSH.verifySignature(
                armoredSignature: armoredSig,
                message: commitPayload,
                expectedNamespace: "file"
            ))

            // 4. Real OpenSSH `ssh-keygen -Y verify` verification
            let sigFile = tmpDir.appendingPathComponent("commit-\(alg.rawValue).sig")
            try Data(armoredSig.utf8).write(to: sigFile)

            let verifyRes = runCommand(
                sshKeygen,
                args: ["-Y", "verify", "-f", allowedFile.path, "-I", principal, "-n", "git", "-s", sigFile.path],
                stdin: commitPayload
            )
            XCTAssertEqual(verifyRes.status, 0, "ssh-keygen -Y verify (\(alg.rawValue)) failed:\nstdout: \(verifyRes.stdout)\nstderr: \(verifyRes.stderr)")
            XCTAssertTrue(verifyRes.stdout.contains("Good \"git\" signature"), "Expected Good signature:\n\(verifyRes.stdout)")
        }
    }

    func testHardwareGatedSecureEnclaveKeyCreation() throws {
        guard SecureEnclaveSigner.isAvailable else {
            throw XCTSkip("Secure Enclave unavailable")
        }
        let signer = SecureEnclaveSigner()
        let (blob, pubX963) = try signer.createKey(authMode: .touchid)
        XCTAssertGreaterThan(blob.count, 300)
        XCTAssertEqual(pubX963.count, 65)
        XCTAssertEqual(pubX963[0], 0x04)
    }

    // MARK: - OpenSSH Wire Format Edge Cases

    func testMPIntEncodingAndPublicKeyParsing() throws {
        // Zero encodes as empty string (4 zero bytes)
        XCTAssertEqual(OpenSSH.encodeMPInt(Data([0x00, 0x00])), Data([0x00, 0x00, 0x00, 0x00]))
        // High bit set gets leading 0x00
        XCTAssertEqual(OpenSSH.encodeMPInt(Data([0x80, 0x01])), Data([0x00, 0x00, 0x00, 0x03, 0x00, 0x80, 0x01]))
        // Leading zeros stripped when high bit clear
        XCTAssertEqual(OpenSSH.encodeMPInt(Data([0x00, 0x00, 0x7F, 0x02])), Data([0x00, 0x00, 0x00, 0x02, 0x7F, 0x02]))

        let key = P256.Signing.PrivateKey()
        let mat = try OpenSSH.PublicKeyMaterial(publicKeyX963: key.publicKey.x963Representation)
        let line = mat.openSSHPublicKeyLine(comment: "alice@example.com")

        let parsedPlain = OpenSSH.parsePublicKeyLine(line)
        XCTAssertEqual(parsedPlain?.keyType, OpenSSH.keyType)
        XCTAssertEqual(parsedPlain?.blob, mat.publicKeyBlob())

        let parsedLiteral = OpenSSH.parsePublicKeyLine("key::" + line)
        XCTAssertEqual(parsedLiteral?.keyType, OpenSSH.keyType)
        XCTAssertEqual(parsedLiteral?.blob, mat.publicKeyBlob())

        XCTAssertThrowsError(try OpenSSH.dearmorSSHSIG("not armored"))
        XCTAssertThrowsError(try OpenSSH.PublicKeyMaterial(publicKeyX963: Data([0x04, 0x01])))
    }

    // MARK: - SSHKeygenCLIParser Tests

    func testSSHKeygenCLIParserAndKeyMatching() throws {
        let parsed = SSHKeygenCLIParser.parse([
            "-Y", "sign", "-n", "git", "-f", "/tmp/id_ecdsa.pub", "-U", "-q",
            "-O", "hashalg=sha256", "/tmp/commit_buf"
        ])
        XCTAssertTrue(parsed.isSignOperation)
        XCTAssertEqual(parsed.namespace, "git")
        XCTAssertEqual(parsed.keyFile, "/tmp/id_ecdsa.pub")
        XCTAssertTrue(parsed.useAgentPublicKey)
        XCTAssertTrue(parsed.quiet)
        XCTAssertEqual(parsed.hashAlgorithm, .sha256)
        XCTAssertEqual(parsed.positionalFiles, ["/tmp/commit_buf"])

        let verifyParsed = SSHKeygenCLIParser.parse([
            "-Y", "verify", "-f", "/tmp/allowed_signers", "-I", "a@b.com", "-n", "git", "-s", "/tmp/sig"
        ])
        XCTAssertFalse(verifyParsed.isSignOperation)
        XCTAssertEqual(verifyParsed.operation, "verify")
        XCTAssertEqual(verifyParsed.identity, "a@b.com")
        XCTAssertEqual(verifyParsed.signatureFile, "/tmp/sig")
        XCTAssertEqual(verifyParsed.hashAlgorithm, .sha512)

        // Key matching test
        let tmpDir = URL(fileURLWithPath: "/tmp/se-ssh-match-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let store = ConfigStore(homeDir: tmpDir)
        let key1 = P256.Signing.PrivateKey()
        let key2 = P256.Signing.PrivateKey()
        let mat1 = try OpenSSH.PublicKeyMaterial(publicKeyX963: key1.publicKey.x963Representation)
        let mat2 = try OpenSSH.PublicKeyMaterial(publicKeyX963: key2.publicKey.x963Representation)

        let cfg = SESSHConfig(
            keyID: mat1.shortKeyID(),
            fingerprint: mat1.fingerprintSHA256(),
            principal: "test@example.com",
            comment: "test@example.com",
            creationTime: 1_700_000_000,
            publicKeyX963Base64: key1.publicKey.x963Representation.base64EncodedString()
        )
        try store.saveConfig(cfg)
        try store.savePublicKey(mat1.openSSHPublicKeyLine(comment: "test@example.com"))

        // Matches stored path
        XCTAssertTrue(SSHKeygenCLIParser.keyMatches(requestedKeyFile: store.publicKeyURL.path, config: cfg, store: store))
        // Matches Git temporary copy of public key
        let tmpCopy = tmpDir.appendingPathComponent(".git_signing_key_tmp123")
        try Data(mat1.openSSHPublicKeyLine(comment: "other-comment").utf8).write(to: tmpCopy)
        XCTAssertTrue(SSHKeygenCLIParser.keyMatches(requestedKeyFile: tmpCopy.path, config: cfg, store: store))
        // Matches literal key::
        XCTAssertTrue(SSHKeygenCLIParser.keyMatches(requestedKeyFile: "key::" + mat1.openSSHPublicKeyLine(), config: cfg, store: store))
        // Matches fingerprint
        XCTAssertTrue(SSHKeygenCLIParser.keyMatches(requestedKeyFile: cfg.fingerprint, config: cfg, store: store))
        // Does NOT match a different key
        let otherPub = tmpDir.appendingPathComponent("other.pub")
        try Data(mat2.openSSHPublicKeyLine().utf8).write(to: otherPub)
        XCTAssertFalse(SSHKeygenCLIParser.keyMatches(requestedKeyFile: otherPub.path, config: cfg, store: store))
    }

    // MARK: - Agent Session TTL, Domain Separation, Lock & 2FA

    func testAgentSessionTTLAndDomainSeparation() throws {
        let tmpDir = URL(fileURLWithPath: "/tmp/se-ssh-sess-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let store = ConfigStore(homeDir: tmpDir)
        let signer = SoftwareTestSigner()
        let (blob, pubX963) = try signer.createKey(authMode: .hybrid, context: nil)
        let material = try OpenSSH.PublicKeyMaterial(publicKeyX963: pubX963)

        // Verify TTL > 300s is strictly clamped to 300s hardware max
        let cfg = SESSHConfig(
            keyID: material.shortKeyID(),
            fingerprint: material.fingerprintSHA256(),
            principal: "test@example.com",
            comment: "test@example.com",
            creationTime: 1_700_000_000,
            publicKeyX963Base64: pubX963.base64EncodedString(),
            authMode: .hybrid,
            preferredAuth: .touchid,
            ttlSeconds: 9999,
            passkey: PasskeyCredential(
                credentialIDBase64URL: "abc",
                publicKeyX963Base64: pubX963.base64EncodedString(),
                rpID: "localhost",
                signCount: 0,
                label: "Test Passkey"
            )
        )
        XCTAssertEqual(cfg.ttlSeconds, 300)
        try store.saveConfig(cfg)
        try store.saveKeyBlob(blob)

        var fakeNow = Date(timeIntervalSince1970: 1_700_000_000)
        let auth = MockAuthProvider()
        let session = AgentSession(store: store, signer: signer, authProvider: auth, nowProvider: { fakeNow })

        // Domain separation: raw SSH userauth / non-SSHSIG payload MUST be rejected!
        XCTAssertThrowsError(try session.sign(data: Data("not-sshsig-userauth-challenge".utf8))) { err in
            XCTAssertEqual(err as? OpenSSHError, .invalidSSHSIGMagic)
        }
        XCTAssertEqual(auth.touchIDCalls, 0)

        let sshsigPayload1 = OpenSSH.prepareSignature(material: material, message: Data("commit 1".utf8)).signedData
        let sshsigPayload2 = OpenSSH.prepareSignature(material: material, message: Data("commit 2".utf8)).signedData
        let sshsigPayload3 = OpenSSH.prepareSignature(material: material, message: Data("commit 3".utf8)).signedData
        let sshsigPayload4 = OpenSSH.prepareSignature(material: material, message: Data("commit 4".utf8)).signedData

        // Initially locked
        XCTAssertFalse(try session.status().unlocked)

        // 1st sign triggers Touch ID once
        _ = try session.sign(data: sshsigPayload1)
        XCTAssertEqual(auth.touchIDCalls, 1)
        XCTAssertTrue(try session.status().unlocked)
        XCTAssertEqual(try session.status().remainingSeconds, 300)

        // 2nd sign 2 minutes later reuses active window (NO new prompt)
        fakeNow = fakeNow.addingTimeInterval(120)
        _ = try session.sign(data: sshsigPayload2)
        XCTAssertEqual(auth.touchIDCalls, 1)
        XCTAssertEqual(try session.status().remainingSeconds, 180)

        // Advance past 5-minute hardware window -> expired!
        fakeNow = fakeNow.addingTimeInterval(181)
        XCTAssertFalse(try session.status().unlocked)

        // Re-activate via Passkey in hybrid mode
        let st = try session.unlock(method: .passkey)
        XCTAssertTrue(st.unlocked)
        XCTAssertEqual(st.unlockedBy, "passkey")
        XCTAssertEqual(auth.passkeyCalls, 1)
        XCTAssertEqual(auth.touchIDCalls, 1)

        // Sign within passkey window -> no additional prompt
        _ = try session.sign(data: sshsigPayload3)
        XCTAssertEqual(auth.passkeyCalls, 1)
        XCTAssertEqual(auth.touchIDCalls, 1)

        // Manual lock forces fresh auth
        session.lock()
        XCTAssertFalse(try session.status().unlocked)
        _ = try session.sign(data: sshsigPayload4)
        XCTAssertEqual(auth.touchIDCalls, 2)
    }

    func testStrictTouchIDModeWithPasskeyEnforces2FA() throws {
        let tmpDir = URL(fileURLWithPath: "/tmp/se-ssh-2fa-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let store = ConfigStore(homeDir: tmpDir)
        let signer = SoftwareTestSigner()
        let (blob, pubX963) = try signer.createKey(authMode: .touchid, context: nil)
        let material = try OpenSSH.PublicKeyMaterial(publicKeyX963: pubX963)

        let cfg = SESSHConfig(
            keyID: material.shortKeyID(),
            fingerprint: material.fingerprintSHA256(),
            principal: "strict@example.com",
            comment: "strict@example.com",
            creationTime: 1_700_000_000,
            publicKeyX963Base64: pubX963.base64EncodedString(),
            authMode: .touchid,
            preferredAuth: .passkey,
            ttlSeconds: 300,
            passkey: PasskeyCredential(
                credentialIDBase64URL: "cred1",
                publicKeyX963Base64: pubX963.base64EncodedString(),
                rpID: "localhost",
                signCount: 0,
                label: "2FA Passkey"
            )
        )
        try store.saveConfig(cfg)
        try store.saveKeyBlob(blob)

        let auth = MockAuthProvider()
        let session = AgentSession(store: store, signer: signer, authProvider: auth)
        let status = try session.unlock(method: .auto)
        XCTAssertTrue(status.unlocked)
        XCTAssertEqual(status.unlockedBy, "passkey+touchid")
        XCTAssertEqual(auth.passkeyCalls, 1)
        XCTAssertEqual(auth.touchIDCalls, 1)
    }

    // MARK: - AgentServer + AgentClient Unix Socket & TCP Bridge

    func testAgentServerUnixSocketAndTCPBridge() throws {
        let tmpDir = URL(fileURLWithPath: "/tmp/se-ssh-ipc-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let store = ConfigStore(homeDir: tmpDir)
        let signer = SoftwareTestSigner()
        let (blob, pubX963) = try signer.createKey(authMode: .hybrid, context: nil)
        let material = try OpenSSH.PublicKeyMaterial(publicKeyX963: pubX963)
        let cfg = SESSHConfig(
            keyID: material.shortKeyID(),
            fingerprint: material.fingerprintSHA256(),
            principal: "ipc@example.com",
            comment: "ipc@example.com",
            creationTime: 1_700_000_000,
            publicKeyX963Base64: pubX963.base64EncodedString(),
            authMode: .hybrid
        )
        try store.saveConfig(cfg)
        try store.saveKeyBlob(blob)

        let auth = MockAuthProvider()
        let session = AgentSession(store: store, signer: signer, authProvider: auth)
        let server = AgentServer(store: store, session: session, tcpPort: 0)

        let exp = expectation(description: "server stopped")
        DispatchQueue.global().async {
            try? server.start()
            exp.fulfill()
        }

        let client = AgentClient(store: store)
        var ready = false
        for _ in 0..<40 {
            if client.isRunning() {
                ready = true
                break
            }
            usleep(50_000)
        }
        XCTAssertTrue(ready, "AgentServer did not start in time")

        // Unix socket sign + verify
        let prepared = OpenSSH.prepareSignature(material: material, message: Data("hello ipc".utf8), namespace: "git")
        let signResp = try client.send(AgentRequest(
            action: .sign,
            payloadBase64: prepared.signedData.base64EncodedString()
        ), autoStart: false)
        XCTAssertTrue(signResp.ok)
        let rawSig = try XCTUnwrap(signResp.signatureBase64.flatMap { Data(base64Encoded: $0) })
        let (_, armored) = try OpenSSH.completeSignature(prepared: prepared, rawSignature: rawSig)
        let verified = try OpenSSH.verifySignature(
            armoredSignature: armored,
            message: Data("hello ipc".utf8),
            expectedNamespace: "git",
            expectedPublicKeyBlob: material.publicKeyBlob()
        )
        XCTAssertEqual(verified.publicKeyMaterial, material)

        // TCP bridge checks
        let portStr = try String(contentsOf: store.bridgePortURL, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        let port = try XCTUnwrap(UInt16(portStr))
        let token = try store.ensureBridgeToken()

        // Bad token rejected
        let badResp = try sendTCPRequest(port: port, request: AgentRequest(action: .status, authToken: "wrong-token"))
        XCTAssertFalse(badResp.ok)

        // Valid token succeeds
        let okResp = try sendTCPRequest(port: port, request: AgentRequest(action: .status, authToken: token))
        XCTAssertTrue(okResp.ok)
        XCTAssertEqual(okResp.status?.unlocked, true)

        // Shutdown blocked over TCP
        let shutTCP = try sendTCPRequest(port: port, request: AgentRequest(action: .shutdown, authToken: token))
        XCTAssertFalse(shutTCP.ok)

        // Shutdown succeeds over local Unix socket
        let shutLocal = try client.send(AgentRequest(action: .shutdown), autoStart: false)
        XCTAssertTrue(shutLocal.ok)
        wait(for: [exp], timeout: 5.0)
    }

    // MARK: - WebAuthn CBOR/COSE & Assertion Verification

    func testWebAuthnPasskeyVerificationAndRollbackProtection() throws {
        let privKey = P256.Signing.PrivateKey()
        let x963 = privKey.publicKey.x963Representation
        let x = Data(x963[1..<33])
        let y = Data(x963[33..<65])

        // Build minimal CBOR COSE_Key map: {1: 2, 3: -7, -1: 1, -2: x, -3: y}
        var cose = Data([0xA5]) // map(5)
        cose.append(contentsOf: [0x01, 0x02]) // 1: 2 (EC2)
        cose.append(contentsOf: [0x03, 0x26]) // 3: -7 (ES256)
        cose.append(contentsOf: [0x20, 0x01]) // -1: 1 (P-256)
        cose.append(contentsOf: [0x21, 0x58, 0x20]); cose.append(x) // -2: bytes(32)
        cose.append(contentsOf: [0x22, 0x58, 0x20]); cose.append(y) // -3: bytes(32)

        let credID = Data([0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04])
        var authData = Data(SHA256.hash(data: Data("localhost".utf8)))
        authData.append(0x45) // UP | UV | AT
        authData.append(contentsOf: [0x00, 0x00, 0x00, 0x05]) // signCount = 5
        authData.append(Data(repeating: 0x00, count: 16)) // AAGUID
        authData.append(contentsOf: [0x00, UInt8(credID.count)])
        authData.append(credID)
        authData.append(cose)

        // Wrap authData in CBOR attestationObject map: {"authData": authData}
        var attObj = Data([0xA1])
        attObj.append(contentsOf: [0x68]); attObj.append(Data("authData".utf8))
        attObj.append(contentsOf: [0x58, UInt8(authData.count)]); attObj.append(authData)

        let challenge = WebAuthnVerifier.randomChallenge()
        let origin = "http://localhost:54321"
        let regClientData = Data("""
        {"type":"webauthn.create","challenge":"\(challenge.base64URLEncodedString())","origin":"\(origin)"}
        """.utf8)

        let registered = try WebAuthnVerifier.verifyRegistration(
            clientDataJSON: regClientData,
            attestationObject: attObj,
            expectedChallenge: challenge,
            expectedOrigin: origin,
            expectedRPID: "localhost",
            label: "Unit Test Key"
        )
        XCTAssertEqual(registered.signCount, 5)
        XCTAssertEqual(registered.publicKeyX963Base64, x963.base64EncodedString())

        // Valid assertion with signCount = 6
        let authChallenge = WebAuthnVerifier.randomChallenge()
        let getClientData = Data("""
        {"type":"webauthn.get","challenge":"\(authChallenge.base64URLEncodedString())","origin":"\(origin)"}
        """.utf8)
        var getAuthData = Data(SHA256.hash(data: Data("localhost".utf8)))
        getAuthData.append(0x05) // UP | UV
        getAuthData.append(contentsOf: [0x00, 0x00, 0x00, 0x06]) // signCount = 6

        var signedPayload = getAuthData
        signedPayload.append(Data(SHA256.hash(data: getClientData)))
        let sigDER = try privKey.signature(for: signedPayload).derRepresentation

        let updatedCount = try WebAuthnVerifier.verifyAssertion(
            credential: registered,
            credentialID: credID,
            clientDataJSON: getClientData,
            authenticatorData: getAuthData,
            signatureDER: sigDER,
            expectedChallenge: authChallenge,
            expectedOrigin: origin
        )
        XCTAssertEqual(updatedCount, 6)

        // Rollback signCount = 5 must fail
        var rollbackAuthData = Data(SHA256.hash(data: Data("localhost".utf8)))
        rollbackAuthData.append(0x05)
        rollbackAuthData.append(contentsOf: [0x00, 0x00, 0x00, 0x05])
        var rollbackPayload = rollbackAuthData
        rollbackPayload.append(Data(SHA256.hash(data: getClientData)))
        let rollbackSig = try privKey.signature(for: rollbackPayload).derRepresentation

        XCTAssertThrowsError(try WebAuthnVerifier.verifyAssertion(
            credential: registered,
            credentialID: credID,
            clientDataJSON: getClientData,
            authenticatorData: rollbackAuthData,
            signatureDER: rollbackSig,
            expectedChallenge: authChallenge,
            expectedOrigin: origin
        ))
    }

    // MARK: - End-to-End Real Git Commit & Tag Signing + Verification

    func testEndToEndGitCommitAndTagSignWithRealSecureEnclave() throws {
        guard SecureEnclaveSigner.isAvailable else {
            throw XCTSkip("Secure Enclave unavailable")
        }

        // Locate built `se-ssh-key` binary alongside test bundle
        let bundleURL = Bundle(for: type(of: self)).bundleURL
        let binURL = bundleURL.deletingLastPathComponent().appendingPathComponent("se-ssh-key")
        guard FileManager.default.isExecutableFile(atPath: binURL.path) else {
            throw XCTSkip("se-ssh-key binary not built at \(binURL.path)")
        }

        let tmpRoot = URL(fileURLWithPath: "/tmp/se-ssh-e2e-\(UUID().uuidString.prefix(8))")
        let homeDir = tmpRoot.appendingPathComponent("sehome", isDirectory: true)
        let repoDir = tmpRoot.appendingPathComponent("repo", isDirectory: true)
        try FileManager.default.createDirectory(at: homeDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: repoDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpRoot) }

        let store = ConfigStore(homeDir: homeDir)
        let signer = SecureEnclaveSigner()
        let (blob, pubX963) = try signer.createKey(authMode: .hybrid)
        let material = try OpenSSH.PublicKeyMaterial(publicKeyX963: pubX963)
        let email = "e2e-se-ssh@example.com"

        let cfg = SESSHConfig(
            keyID: material.shortKeyID(),
            fingerprint: material.fingerprintSHA256(),
            principal: email,
            comment: email,
            creationTime: UInt32(Date().timeIntervalSince1970),
            publicKeyX963Base64: pubX963.base64EncodedString(),
            authMode: .hybrid
        )
        try store.saveKeyBlob(blob)
        try store.saveConfig(cfg)
        try store.savePublicKey(material.openSSHPublicKeyLine(comment: email))
        try store.saveAllowedSigners(material.allowedSignersLine(principal: email, namespaces: "git"))

        // Start in-process AgentServer with MockAuthProvider so no interactive Touch ID dialog blocks CI/tests,
        // while still performing real Apple Secure Enclave hardware ECDSA P-256 signing!
        let mockAuth = MockAuthProvider()
        let session = AgentSession(store: store, signer: signer, authProvider: mockAuth)
        let server = AgentServer(store: store, session: session)
        let stoppedExp = expectation(description: "e2e server stopped")
        DispatchQueue.global().async {
            try? server.start()
            stoppedExp.fulfill()
        }
        defer {
            let c = AgentClient(store: store)
            _ = try? c.send(AgentRequest(action: .shutdown), autoStart: false)
            wait(for: [stoppedExp], timeout: 5.0)
        }

        let client = AgentClient(store: store)
        for _ in 0..<40 where !client.isRunning() {
            usleep(50_000)
        }
        XCTAssertTrue(client.isRunning())

        let env = [
            "SE_SSH_KEY_HOME": homeDir.path,
            "PATH": "/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin",
            "HOME": tmpRoot.path,
            "GIT_CONFIG_NOSYSTEM": "1"
        ]

        XCTAssertEqual(runCommand("/usr/bin/git", args: ["init"], cwd: repoDir, env: env).status, 0)
        XCTAssertEqual(runCommand("/usr/bin/git", args: ["config", "user.name", "E2E SE SSH"], cwd: repoDir, env: env).status, 0)
        XCTAssertEqual(runCommand("/usr/bin/git", args: ["config", "user.email", email], cwd: repoDir, env: env).status, 0)

        // Use `se-ssh-key setup-git --local`
        let setupRes = runCommand(binURL.path, args: ["setup-git", "--local"], cwd: repoDir, env: env)
        XCTAssertEqual(setupRes.status, 0, "setup-git failed: \(setupRes.stderr)")

        // Create and commit a file (signed via real Secure Enclave!)
        try Data("hello secure enclave ssh\n".utf8).write(to: repoDir.appendingPathComponent("hello.txt"))
        XCTAssertEqual(runCommand("/usr/bin/git", args: ["add", "hello.txt"], cwd: repoDir, env: env).status, 0)

        let commitRes = runCommand("/usr/bin/git", args: ["commit", "-S", "-m", "Signed by Secure Enclave SSH"], cwd: repoDir, env: env)
        XCTAssertEqual(commitRes.status, 0, "git commit -S failed:\nstdout: \(commitRes.stdout)\nstderr: \(commitRes.stderr)")

        let verifyCommitRes = runCommand("/usr/bin/git", args: ["verify-commit", "HEAD"], cwd: repoDir, env: env)
        XCTAssertEqual(verifyCommitRes.status, 0, "git verify-commit failed:\n\(verifyCommitRes.stderr)")
        XCTAssertTrue(verifyCommitRes.stderr.contains("Good \"git\" signature"), "Expected Good git signature:\n\(verifyCommitRes.stderr)")

        // Create signed tag and verify (should reuse active 5-minute window -> still 1 Touch ID call!)
        let tagRes = runCommand("/usr/bin/git", args: ["tag", "-s", "v0.1.0", "-m", "Release v0.1.0"], cwd: repoDir, env: env)
        XCTAssertEqual(tagRes.status, 0, "git tag -s failed:\n\(tagRes.stderr)")

        let verifyTagRes = runCommand("/usr/bin/git", args: ["verify-tag", "v0.1.0"], cwd: repoDir, env: env)
        XCTAssertEqual(verifyTagRes.status, 0, "git verify-tag failed:\n\(verifyTagRes.stderr)")
        XCTAssertTrue(verifyTagRes.stderr.contains("Good \"git\" signature"), "Expected Good git signature on tag:\n\(verifyTagRes.stderr)")

        XCTAssertEqual(mockAuth.touchIDCalls, 1, "Expected 2nd signing operation to reuse active <=5m window")

        // Also test `se-ssh-key sign` and `se-ssh-key verify` CLI subcommands
        let sampleFile = tmpRoot.appendingPathComponent("artifact.bin")
        try Data("release tarball bytes".utf8).write(to: sampleFile)
        let cliSign = runCommand(binURL.path, args: ["sign", "-n", "release", sampleFile.path], env: env)
        XCTAssertEqual(cliSign.status, 0, "se-ssh-key sign failed: \(cliSign.stderr)")
        let cliVerify = runCommand(binURL.path, args: ["verify", "-n", "release", "-s", sampleFile.path + ".sig", sampleFile.path], env: env)
        XCTAssertEqual(cliVerify.status, 0, "se-ssh-key verify failed: \(cliVerify.stderr)")
        XCTAssertTrue(cliVerify.stdout.contains("Good \"release\" signature"))
    }

    // MARK: - Multi-Key & Multi-Email (Bot Account + Alias Principals)

    func testMultiKeyAndBotEmailRoutingEndToEnd() throws {
        guard SecureEnclaveSigner.isAvailable else {
            throw XCTSkip("Secure Enclave unavailable")
        }

        let bundleURL = Bundle(for: type(of: self)).bundleURL
        let binURL = bundleURL.deletingLastPathComponent().appendingPathComponent("se-ssh-key")
        guard FileManager.default.isExecutableFile(atPath: binURL.path) else {
            throw XCTSkip("se-ssh-key binary not built at \(binURL.path)")
        }

        XCTAssertEqual(
            SESSHConfig.makeKeySlug(from: "364063943+repropertyx-bot@users.noreply.github.com"),
            "364063943-repropertyx-bot-users-noreply-github-com"
        )

        let tmpRoot = URL(fileURLWithPath: "/tmp/se-ssh-multi-\(UUID().uuidString.prefix(8))")
        let homeDir = tmpRoot.appendingPathComponent("sehome", isDirectory: true)
        let repoPrimary = tmpRoot.appendingPathComponent("repo-primary", isDirectory: true)
        let repoBot = tmpRoot.appendingPathComponent("repo-bot", isDirectory: true)
        try FileManager.default.createDirectory(at: homeDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: repoPrimary, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: repoBot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpRoot) }

        let env = [
            "SE_SSH_KEY_HOME": homeDir.path,
            "PATH": "/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin",
            "HOME": tmpRoot.path,
            "GIT_CONFIG_NOSYSTEM": "1"
        ]

        let personalEmail = "personal@example.com"
        let aliasEmail = "work-alias@example.com"
        let botEmail = "364063943+repropertyx-bot@users.noreply.github.com"

        // 1. Initialize primary key via CLI
        let init1 = runCommand(binURL.path, args: ["init", "--email", personalEmail, "--auth-mode", "hybrid"], env: env)
        XCTAssertEqual(init1.status, 0, "primary init failed: \(init1.stderr)")

        // 2. Re-running init with SAME email without --force must fail
        let dupInit = runCommand(binURL.path, args: ["init", "--email", personalEmail, "--auth-mode", "hybrid"], env: env)
        XCTAssertNotEqual(dupInit.status, 0)

        // 3. Running init with a NEW bot email creates an additional independent Secure Enclave key!
        let initBot = runCommand(binURL.path, args: ["init", "--email", botEmail, "--auth-mode", "hybrid"], env: env)
        XCTAssertEqual(initBot.status, 0, "bot init failed: \(initBot.stderr)")

        // 4. Add an alias email to the primary key
        let addAlias = runCommand(binURL.path, args: ["add-email", aliasEmail], env: env)
        XCTAssertEqual(addAlias.status, 0, "add-email failed: \(addAlias.stderr)")

        // 5. Export both public keys and verify they are distinct valid keys
        let pubPersonal = runCommand(binURL.path, args: ["export-public"], env: env)
        let pubBot = runCommand(binURL.path, args: ["export-public", "--email", botEmail], env: env)
        XCTAssertEqual(pubPersonal.status, 0)
        XCTAssertEqual(pubBot.status, 0)
        XCTAssertNotEqual(pubPersonal.stdout, pubBot.stdout)

        let listRes = runCommand(binURL.path, args: ["list"], env: env)
        XCTAssertEqual(listRes.status, 0)
        XCTAssertTrue(listRes.stdout.contains(personalEmail))
        XCTAssertTrue(listRes.stdout.contains(aliasEmail))
        XCTAssertTrue(listRes.stdout.contains(botEmail))

        let store = ConfigStore(homeDir: homeDir)
        let cfg = try store.loadConfig()
        XCTAssertEqual(store.allResolvedKeys(config: cfg).count, 2)

        let allowedContent = try store.loadAllowedSigners()
        XCTAssertTrue(allowedContent.contains(personalEmail))
        XCTAssertTrue(allowedContent.contains(aliasEmail))
        XCTAssertTrue(allowedContent.contains(botEmail))

        // Start in-process agent with MockAuthProvider + real SecureEnclaveSigner
        let mockAuth = MockAuthProvider()
        let session = AgentSession(store: store, signer: SecureEnclaveSigner(), authProvider: mockAuth)
        let server = AgentServer(store: store, session: session)
        let stoppedExp = expectation(description: "multi-key server stopped")
        DispatchQueue.global().async {
            try? server.start()
            stoppedExp.fulfill()
        }
        defer {
            let c = AgentClient(store: store)
            _ = try? c.send(AgentRequest(action: .shutdown), autoStart: false)
            wait(for: [stoppedExp], timeout: 5.0)
        }

        let client = AgentClient(store: store)
        for _ in 0..<40 where !client.isRunning() {
            usleep(50_000)
        }
        XCTAssertTrue(client.isRunning())

        // 6. Commit in repoPrimary with primary key
        XCTAssertEqual(runCommand("/usr/bin/git", args: ["init"], cwd: repoPrimary, env: env).status, 0)
        XCTAssertEqual(runCommand("/usr/bin/git", args: ["config", "user.name", "Personal"], cwd: repoPrimary, env: env).status, 0)
        XCTAssertEqual(runCommand("/usr/bin/git", args: ["config", "user.email", personalEmail], cwd: repoPrimary, env: env).status, 0)
        XCTAssertEqual(runCommand(binURL.path, args: ["setup-git", "--local"], cwd: repoPrimary, env: env).status, 0)
        try Data("primary\n".utf8).write(to: repoPrimary.appendingPathComponent("a.txt"))
        XCTAssertEqual(runCommand("/usr/bin/git", args: ["add", "a.txt"], cwd: repoPrimary, env: env).status, 0)
        let c1 = runCommand("/usr/bin/git", args: ["commit", "-S", "-m", "Personal commit"], cwd: repoPrimary, env: env)
        XCTAssertEqual(c1.status, 0, "primary commit failed: \(c1.stderr)")
        let v1 = runCommand("/usr/bin/git", args: ["verify-commit", "HEAD"], cwd: repoPrimary, env: env)
        XCTAssertEqual(v1.status, 0, "primary verify failed: \(v1.stderr)")
        XCTAssertTrue(v1.stderr.contains("Good \"git\" signature for \(personalEmail)"))

        // 7. Commit in repoBot with bot key (auto-routed by `-f` public key!)
        XCTAssertEqual(runCommand("/usr/bin/git", args: ["init"], cwd: repoBot, env: env).status, 0)
        XCTAssertEqual(runCommand("/usr/bin/git", args: ["config", "user.name", "repropertyx-bot"], cwd: repoBot, env: env).status, 0)
        let setupBot = runCommand(binURL.path, args: ["setup-git", "--local", "--email", botEmail, "--set-user-email"], cwd: repoBot, env: env)
        XCTAssertEqual(setupBot.status, 0, "setup-git bot failed: \(setupBot.stderr)")
        try Data("bot\n".utf8).write(to: repoBot.appendingPathComponent("b.txt"))
        XCTAssertEqual(runCommand("/usr/bin/git", args: ["add", "b.txt"], cwd: repoBot, env: env).status, 0)
        let c2 = runCommand("/usr/bin/git", args: ["commit", "-S", "-m", "Bot commit"], cwd: repoBot, env: env)
        XCTAssertEqual(c2.status, 0, "bot commit failed: \(c2.stderr)")
        let v2 = runCommand("/usr/bin/git", args: ["verify-commit", "HEAD"], cwd: repoBot, env: env)
        XCTAssertEqual(v2.status, 0, "bot verify failed: \(v2.stderr)")
        XCTAssertTrue(v2.stderr.contains("Good \"git\" signature for \(botEmail)"), "Expected bot principal:\n\(v2.stderr)")

        // Both commits reused the single active <=5m session (only 1 auth prompt total!)
        XCTAssertEqual(mockAuth.touchIDCalls, 1)

        // 8. Remove bot key cleanly while preserving primary key
        let rmBot = runCommand(binURL.path, args: ["remove", "--email", botEmail], env: env)
        XCTAssertEqual(rmBot.status, 0, "remove bot failed: \(rmBot.stderr)")
        let cfgAfter = try store.loadConfig()
        XCTAssertEqual(store.allResolvedKeys(config: cfgAfter).count, 1)
    }

    // MARK: - Helpers

    private func runCommand(
        _ executable: String,
        args: [String],
        cwd: URL? = nil,
        env: [String: String]? = nil,
        stdin: Data? = nil
    ) -> (status: Int32, stdout: String, stderr: String) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: executable)
        proc.arguments = args
        if let cwd { proc.currentDirectoryURL = cwd }
        if let env { proc.environment = env }
        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe
        if let stdin {
            let inPipe = Pipe()
            proc.standardInput = inPipe
            try? proc.run()
            inPipe.fileHandleForWriting.write(stdin)
            inPipe.fileHandleForWriting.closeFile()
        } else {
            try? proc.run()
        }
        proc.waitUntilExit()
        let out = String(data: outPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        let err = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        return (proc.terminationStatus, out, err)
    }

    private func sendTCPRequest(port: UInt16, request: AgentRequest) throws -> AgentResponse {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        XCTAssertGreaterThanOrEqual(fd, 0)
        defer { Darwin.close(fd) }

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let res = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        XCTAssertEqual(res, 0)

        var payload = try JSONEncoder().encode(request)
        payload.append(0x0A)
        payload.withUnsafeBytes { ptr in
            _ = Darwin.write(fd, ptr.baseAddress!, payload.count)
        }

        var responseData = Data()
        var buf = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = Darwin.read(fd, &buf, buf.count)
            if n <= 0 { break }
            var done = false
            for i in 0..<n {
                if buf[i] == 0x0A { done = true; break }
                responseData.append(buf[i])
            }
            if done { break }
        }
        return try JSONDecoder().decode(AgentResponse.self, from: responseData)
    }
}
