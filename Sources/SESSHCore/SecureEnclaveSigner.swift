import Foundation
import CryptoKit
import Security
import LocalAuthentication

public enum SecureEnclaveError: Error, LocalizedError {
    case unavailable
    case accessControlCreationFailed(String)
    case authenticationFailed(String)
    case authenticationNotAvailable(String)
    case signingFailed(String)

    public var errorDescription: String? {
        switch self {
        case .unavailable:
            return "Apple Secure Enclave is not available on this Mac."
        case .accessControlCreationFailed(let detail):
            return "Failed to create Secure Enclave SecAccessControl: \(detail)"
        case .authenticationFailed(let detail):
            return "LocalAuthentication (Touch ID / macOS auth) failed: \(detail)"
        case .authenticationNotAvailable(let detail):
            return "LocalAuthentication is unavailable in this session: \(detail)"
        case .signingFailed(let detail):
            return "Secure Enclave signing failed: \(detail)"
        }
    }
}

public protocol SigningBackend: Sendable {
    func createKey(authMode: AuthMode, context: LAContext?) throws -> (dataRepresentation: Data, publicKeyX963: Data)
    func sign(data: Data, keyBlob: Data, context: LAContext?) throws -> Data
}

public final class SecureEnclaveSigner: SigningBackend, Sendable {
    public init() {}

    public static var isAvailable: Bool {
        SecureEnclave.isAvailable
    }

    public func createKey(
        authMode: AuthMode,
        context: LAContext? = nil
    ) throws -> (dataRepresentation: Data, publicKeyX963: Data) {
        guard SecureEnclave.isAvailable else {
            throw SecureEnclaveError.unavailable
        }

        let flags: SecAccessControlCreateFlags = switch authMode {
        case .touchid:
            [.privateKeyUsage, .userPresence]
        case .hybrid:
            [.privateKeyUsage]
        }

        var cfError: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            flags,
            &cfError
        ) else {
            let msg = cfError?.takeRetainedValue().localizedDescription ?? "unknown error"
            throw SecureEnclaveError.accessControlCreationFailed(msg)
        }

        let privateKey = try SecureEnclave.P256.Signing.PrivateKey(
            accessControl: accessControl,
            authenticationContext: context
        )
        return (privateKey.dataRepresentation, privateKey.publicKey.x963Representation)
    }

    /// Signs `data` (hashed internally with SHA-256) inside the Apple Secure Enclave and returns
    /// the 64-byte raw ECDSA P-256 signature (`r || s`).
    public func sign(data: Data, keyBlob: Data, context: LAContext? = nil) throws -> Data {
        guard SecureEnclave.isAvailable else {
            throw SecureEnclaveError.unavailable
        }
        do {
            let privateKey = try SecureEnclave.P256.Signing.PrivateKey(
                dataRepresentation: keyBlob,
                authenticationContext: context
            )
            let sig = try privateKey.signature(for: data)
            return sig.rawRepresentation
        } catch {
            throw SecureEnclaveError.signingFailed(error.localizedDescription)
        }
    }

    /// Runs macOS LocalAuthentication (Touch ID / Apple Watch / macOS user password) and returns
    /// the authenticated `LAContext` configured with a hardware-capped reuse duration (<= 300s).
    public static func authenticateTouchID(
        reason: String,
        reuseDurationSeconds: Int
    ) throws -> LAContext {
        let context = LAContext()
        let capped = min(
            TimeInterval(SESSHConfig.clampTTL(reuseDurationSeconds)),
            LATouchIDAuthenticationMaximumAllowableReuseDuration
        )
        context.touchIDAuthenticationAllowableReuseDuration = capped

        var authError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &authError) else {
            let msg = authError?.localizedDescription ?? "No biometric or device passcode available"
            throw SecureEnclaveError.authenticationNotAvailable(msg)
        }

        let semaphore = DispatchSemaphore(value: 0)
        var evalSuccess = false
        var evalError: Error?

        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, error in
            evalSuccess = success
            evalError = error
            semaphore.signal()
        }

        semaphore.wait()

        guard evalSuccess else {
            let msg = evalError?.localizedDescription ?? "User cancelled authentication"
            throw SecureEnclaveError.authenticationFailed(msg)
        }

        return context
    }
}
