import Foundation
import CryptoKit

public enum OpenSSHError: Error, LocalizedError, Equatable {
    case invalidPublicKeyLength(Int)
    case invalidPublicKeyFormat
    case invalidSignatureLength(Int)
    case invalidArmorFormat
    case invalidSSHSIGMagic
    case unsupportedSSHSIGVersion(UInt32)
    case unsupportedKeyType(String)
    case unsupportedCurve(String)
    case unsupportedHashAlgorithm(String)
    case namespaceMismatch(expected: String, actual: String)
    case publicKeyMismatch
    case truncatedWireData
    case signatureVerificationFailed

    public var errorDescription: String? {
        switch self {
        case .invalidPublicKeyLength(let n):
            return "Invalid P-256 uncompressed public key length: \(n) (expected 65)"
        case .invalidPublicKeyFormat:
            return "Invalid OpenSSH public key format"
        case .invalidSignatureLength(let n):
            return "Invalid raw ECDSA P-256 signature length: \(n) (expected 64)"
        case .invalidArmorFormat:
            return "Invalid SSH signature armor (expected BEGIN/END SSH SIGNATURE)"
        case .invalidSSHSIGMagic:
            return "Invalid SSHSIG magic preamble"
        case .unsupportedSSHSIGVersion(let v):
            return "Unsupported SSHSIG version: \(v)"
        case .unsupportedKeyType(let t):
            return "Unsupported SSH key type: \(t)"
        case .unsupportedCurve(let c):
            return "Unsupported ECDSA curve: \(c)"
        case .unsupportedHashAlgorithm(let h):
            return "Unsupported SSHSIG hash algorithm: \(h)"
        case .namespaceMismatch(let expected, let actual):
            return "SSHSIG namespace mismatch: expected '\(expected)', got '\(actual)'"
        case .publicKeyMismatch:
            return "SSHSIG public key does not match expected key"
        case .truncatedWireData:
            return "Truncated OpenSSH wire data"
        case .signatureVerificationFailed:
            return "ECDSA P-256 SSH signature verification failed"
        }
    }
}

/// Pure Swift OpenSSH ECDSA NIST P-256 (RFC 5656) and SSHSIG (`PROTOCOL.sshsig`) implementation.
/// Zero external dependencies; verified interoperable with OpenSSH `ssh-keygen -Y` and GitHub/GitLab.
public enum OpenSSH {
    public static let keyType = "ecdsa-sha2-nistp256"
    public static let curveName = "nistp256"
    public static let sshsigMagic = Data("SSHSIG".utf8)
    public static let sshsigVersion: UInt32 = 1
    public static let beginHeader = "-----BEGIN SSH SIGNATURE-----"
    public static let endFooter = "-----END SSH SIGNATURE-----"

    public enum HashAlgorithm: String, Codable, Sendable, Equatable {
        case sha512
        case sha256

        public func hash(_ data: Data) -> Data {
            switch self {
            case .sha512:
                return Data(SHA512.hash(data: data))
            case .sha256:
                return Data(SHA256.hash(data: data))
            }
        }
    }

    // MARK: - Wire Encoding & Decoding Helpers

    public static func encodeUInt32(_ value: UInt32) -> Data {
        var be = value.bigEndian
        return Data(bytes: &be, count: 4)
    }

    public static func encodeString(_ bytes: Data) -> Data {
        var out = encodeUInt32(UInt32(bytes.count))
        out.append(bytes)
        return out
    }

    public static func encodeString(_ text: String) -> Data {
        encodeString(Data(text.utf8))
    }

    /// Encodes an unsigned big-endian integer as an SSH `mpint` (RFC 4251 Section 5).
    public static func encodeMPInt(_ bigEndianUnsigned: Data) -> Data {
        let trimmed = bigEndianUnsigned.drop(while: { $0 == 0 })
        if trimmed.isEmpty {
            return encodeUInt32(0)
        }
        var payload = Data()
        if let first = trimmed.first, (first & 0x80) != 0 {
            payload.append(0x00)
        }
        payload.append(contentsOf: trimmed)
        return encodeString(payload)
    }

    public struct WireReader {
        private let bytes: [UInt8]
        public private(set) var offset: Int = 0

        public init(_ data: Data) {
            self.bytes = Array(data)
        }

        public var remainingCount: Int {
            bytes.count - offset
        }

        public mutating func readExact(_ count: Int) throws -> Data {
            guard count >= 0, offset + count <= bytes.count else {
                throw OpenSSHError.truncatedWireData
            }
            let slice = Data(bytes[offset..<(offset + count)])
            offset += count
            return slice
        }

        public mutating func readUInt32() throws -> UInt32 {
            let raw = try readExact(4)
            return (UInt32(raw[0]) << 24)
                | (UInt32(raw[1]) << 16)
                | (UInt32(raw[2]) << 8)
                | UInt32(raw[3])
        }

        public mutating func readString() throws -> Data {
            let len = Int(try readUInt32())
            return try readExact(len)
        }

        public mutating func readUTF8String() throws -> String {
            let data = try readString()
            guard let str = String(data: data, encoding: .utf8) else {
                throw OpenSSHError.invalidPublicKeyFormat
            }
            return str
        }

        public mutating func readMPIntFixed32() throws -> Data {
            let raw = try readString()
            let stripped = raw.drop(while: { $0 == 0 })
            guard stripped.count <= 32 else {
                throw OpenSSHError.invalidSignatureLength(stripped.count)
            }
            var padded = Data(repeating: 0, count: 32 - stripped.count)
            padded.append(contentsOf: stripped)
            return padded
        }
    }

    // MARK: - Public Key Material

    public struct PublicKeyMaterial: Sendable, Equatable {
        /// 65-byte ANSI X9.63 uncompressed point (`0x04 || X(32) || Y(32)`)
        public let publicKeyX963: Data

        public init(publicKeyX963: Data) throws {
            guard publicKeyX963.count == 65, publicKeyX963[0] == 0x04 else {
                throw OpenSSHError.invalidPublicKeyLength(publicKeyX963.count)
            }
            self.publicKeyX963 = publicKeyX963
        }

        /// RFC 5656 OpenSSH public key wire blob:
        /// `string("ecdsa-sha2-nistp256") || string("nistp256") || string(Q)`
        public func publicKeyBlob() -> Data {
            var blob = Data()
            blob.append(OpenSSH.encodeString(OpenSSH.keyType))
            blob.append(OpenSSH.encodeString(OpenSSH.curveName))
            blob.append(OpenSSH.encodeString(publicKeyX963))
            return blob
        }

        /// Standard OpenSSH SHA-256 fingerprint (`SHA256:<base64-without-padding>`),
        /// identical to `ssh-keygen -lf`.
        public func fingerprintSHA256() -> String {
            let digest = Data(SHA256.hash(data: publicKeyBlob()))
            let b64 = digest.base64EncodedString().replacingOccurrences(of: "=", with: "")
            return "SHA256:\(b64)"
        }

        /// Compact 16-character uppercase hex key ID derived from SHA-256(publicKeyBlob).
        public func shortKeyID() -> String {
            let digest = Data(SHA256.hash(data: publicKeyBlob()))
            return digest.prefix(8).map { String(format: "%02X", $0) }.joined()
        }

        /// Standard `.pub` single-line OpenSSH public key representation.
        public func openSSHPublicKeyLine(comment: String? = nil) -> String {
            let b64 = publicKeyBlob().base64EncodedString()
            if let comment, !comment.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                let clean = comment.trimmingCharacters(in: .whitespacesAndNewlines)
                return "\(OpenSSH.keyType) \(b64) \(clean)\n"
            }
            return "\(OpenSSH.keyType) \(b64)\n"
        }

        /// Standard `allowed_signers` line for `git verify-commit` / `ssh-keygen -Y verify`.
        public func allowedSignersLine(principal: String, namespaces: String = "git") -> String {
            let b64 = publicKeyBlob().base64EncodedString()
            return "\(principal) namespaces=\"\(namespaces)\" \(OpenSSH.keyType) \(b64)\n"
        }
    }

    /// Parses an OpenSSH public key line (with optional `key::` Git literal prefix) into `(keyType, blob)`.
    public static func parsePublicKeyLine(_ line: String) -> (keyType: String, blob: Data)? {
        var trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("key::") {
            trimmed = String(trimmed.dropFirst(5)).trimmingCharacters(in: .whitespaces)
        }
        let parts = trimmed.split(whereSeparator: { $0 == " " || $0 == "\t" })
        guard parts.count >= 2 else { return nil }
        let kt = String(parts[0])
        guard let blob = Data(base64Encoded: String(parts[1])) else { return nil }
        return (kt, blob)
    }

    /// Extracts the 65-byte X9.63 public point from an `ecdsa-sha2-nistp256` OpenSSH public key blob.
    public static func parseECDSAP256PublicKeyBlob(_ blob: Data) throws -> PublicKeyMaterial {
        var reader = WireReader(blob)
        let kt = try reader.readUTF8String()
        guard kt == keyType else {
            throw OpenSSHError.unsupportedKeyType(kt)
        }
        let curve = try reader.readUTF8String()
        guard curve == curveName else {
            throw OpenSSHError.unsupportedCurve(curve)
        }
        let q = try reader.readString()
        return try PublicKeyMaterial(publicKeyX963: q)
    }

    // MARK: - SSHSIG Signing & Verification (`PROTOCOL.sshsig`)

    public struct PreparedSignature: Sendable, Equatable {
        public let publicKeyBlob: Data
        public let namespace: String
        public let hashAlgorithm: HashAlgorithm
        /// The exact byte sequence passed to ECDSA-SHA256 signing (`"SSHSIG" || ...`).
        public let signedData: Data
    }

    /// Builds the `PROTOCOL.sshsig` pre-sign payload (`SSHSIG || namespace || reserved || hash_alg || H(message)`).
    public static func prepareSignature(
        material: PublicKeyMaterial,
        message: Data,
        namespace: String = "git",
        hashAlgorithm: HashAlgorithm = .sha512
    ) -> PreparedSignature {
        let messageHash = hashAlgorithm.hash(message)
        var signedData = Data()
        signedData.append(sshsigMagic)
        signedData.append(encodeString(namespace))
        signedData.append(encodeString(Data())) // reserved
        signedData.append(encodeString(hashAlgorithm.rawValue))
        signedData.append(encodeString(messageHash))

        return PreparedSignature(
            publicKeyBlob: material.publicKeyBlob(),
            namespace: namespace,
            hashAlgorithm: hashAlgorithm,
            signedData: signedData
        )
    }

    /// Completes an SSHSIG signature using a 64-byte raw ECDSA P-256 signature (`r || s`),
    /// returning `(binaryBlob, armoredString)`.
    public static func completeSignature(
        prepared: PreparedSignature,
        rawSignature: Data
    ) throws -> (blob: Data, armored: String) {
        guard rawSignature.count == 64 else {
            throw OpenSSHError.invalidSignatureLength(rawSignature.count)
        }
        let r = rawSignature.prefix(32)
        let s = rawSignature.suffix(32)

        var innerECDSA = Data()
        innerECDSA.append(encodeMPInt(r))
        innerECDSA.append(encodeMPInt(s))

        var sigBlob = Data()
        sigBlob.append(encodeString(keyType))
        sigBlob.append(encodeString(innerECDSA))

        var sshsigBlob = Data()
        sshsigBlob.append(sshsigMagic)
        sshsigBlob.append(encodeUInt32(sshsigVersion))
        sshsigBlob.append(encodeString(prepared.publicKeyBlob))
        sshsigBlob.append(encodeString(prepared.namespace))
        sshsigBlob.append(encodeString(Data())) // reserved
        sshsigBlob.append(encodeString(prepared.hashAlgorithm.rawValue))
        sshsigBlob.append(encodeString(sigBlob))

        let armored = armorSSHSIG(sshsigBlob)
        return (sshsigBlob, armored)
    }

    /// Convenience helper combining `prepareSignature`, signing callback, and `completeSignature`.
    public static func buildSignature(
        material: PublicKeyMaterial,
        message: Data,
        namespace: String = "git",
        hashAlgorithm: HashAlgorithm = .sha512,
        sign: (Data) throws -> Data
    ) throws -> (blob: Data, armored: String) {
        let prepared = prepareSignature(
            material: material,
            message: message,
            namespace: namespace,
            hashAlgorithm: hashAlgorithm
        )
        let rawSig = try sign(prepared.signedData)
        return try completeSignature(prepared: prepared, rawSignature: rawSig)
    }

    /// Wraps raw SSHSIG binary bytes into OpenSSH PEM-style armor (70-char lines).
    public static func armorSSHSIG(_ blob: Data) -> String {
        let b64 = blob.base64EncodedString()
        var lines: [String] = [beginHeader]
        var idx = b64.startIndex
        while idx < b64.endIndex {
            let next = b64.index(idx, offsetBy: 70, limitedBy: b64.endIndex) ?? b64.endIndex
            lines.append(String(b64[idx..<next]))
            idx = next
        }
        lines.append(endFooter)
        return lines.joined(separator: "\n") + "\n"
    }

    /// Extracts raw binary bytes from an armored `-----BEGIN SSH SIGNATURE-----` block.
    public static func dearmorSSHSIG(_ armored: String) throws -> Data {
        let normalized = armored.replacingOccurrences(of: "\r\n", with: "\n")
        let rawLines = normalized.components(separatedBy: "\n")
        guard let beginIdx = rawLines.firstIndex(where: { $0.trimmingCharacters(in: .whitespaces) == beginHeader }),
              let endIdx = rawLines[(beginIdx + 1)...].firstIndex(where: { $0.trimmingCharacters(in: .whitespaces) == endFooter }) else {
            throw OpenSSHError.invalidArmorFormat
        }
        let body = rawLines[(beginIdx + 1)..<endIdx]
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .joined()
        guard !body.isEmpty, let data = Data(base64Encoded: body) else {
            throw OpenSSHError.invalidArmorFormat
        }
        return data
    }

    public struct VerifiedSignatureInfo: Sendable, Equatable {
        public let publicKeyMaterial: PublicKeyMaterial
        public let namespace: String
        public let hashAlgorithm: HashAlgorithm
    }

    /// Verifies an armored SSHSIG signature natively using CryptoKit ECDSA P-256.
    public static func verifySignature(
        armoredSignature: String,
        message: Data,
        expectedNamespace: String = "git",
        expectedPublicKeyBlob: Data? = nil
    ) throws -> VerifiedSignatureInfo {
        let blob = try dearmorSSHSIG(armoredSignature)
        var reader = WireReader(blob)

        let magic = try reader.readExact(6)
        guard magic == sshsigMagic else {
            throw OpenSSHError.invalidSSHSIGMagic
        }
        let version = try reader.readUInt32()
        guard version == sshsigVersion else {
            throw OpenSSHError.unsupportedSSHSIGVersion(version)
        }
        let pubBlob = try reader.readString()
        let namespace = try reader.readUTF8String()
        let reserved = try reader.readString()
        let hashAlgRaw = try reader.readUTF8String()
        let sigBlob = try reader.readString()

        guard namespace == expectedNamespace else {
            throw OpenSSHError.namespaceMismatch(expected: expectedNamespace, actual: namespace)
        }
        if let expectedPub = expectedPublicKeyBlob, pubBlob != expectedPub {
            throw OpenSSHError.publicKeyMismatch
        }
        guard let hashAlg = HashAlgorithm(rawValue: hashAlgRaw) else {
            throw OpenSSHError.unsupportedHashAlgorithm(hashAlgRaw)
        }

        let material = try parseECDSAP256PublicKeyBlob(pubBlob)

        // Parse outer signature blob
        var sigReader = WireReader(sigBlob)
        let sigKeyType = try sigReader.readUTF8String()
        guard sigKeyType == keyType else {
            throw OpenSSHError.unsupportedKeyType(sigKeyType)
        }
        let innerECDSA = try sigReader.readString()
        var ecdsaReader = WireReader(innerECDSA)
        let r = try ecdsaReader.readMPIntFixed32()
        let s = try ecdsaReader.readMPIntFixed32()
        var rawSig = Data()
        rawSig.append(r)
        rawSig.append(s)

        // Reconstruct signedData using the exact reserved bytes from the signature
        let messageHash = hashAlg.hash(message)
        var signedData = Data()
        signedData.append(sshsigMagic)
        signedData.append(encodeString(namespace))
        signedData.append(encodeString(reserved))
        signedData.append(encodeString(hashAlg.rawValue))
        signedData.append(encodeString(messageHash))

        let pubKey = try P256.Signing.PublicKey(x963Representation: material.publicKeyX963)
        let ecdsaSig = try P256.Signing.ECDSASignature(rawRepresentation: rawSig)
        guard pubKey.isValidSignature(ecdsaSig, for: signedData) else {
            throw OpenSSHError.signatureVerificationFailed
        }

        return VerifiedSignatureInfo(
            publicKeyMaterial: material,
            namespace: namespace,
            hashAlgorithm: hashAlg
        )
    }
}
