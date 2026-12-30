//===----------------------------------------------------------------------===//
//
/* Isolated candidate for the existing SwiftNIO SSH fork.
 * SPDX-License-Identifier: Apache-2.0
 */
//===----------------------------------------------------------------------===//

#if os(macOS)
@preconcurrency import Crypto
import Foundation
import NIOCore
import Security

/// Failure codes are deliberately fixed. Do not forward CFError descriptions.
internal enum SecKeyUserAuthError: Error, Equatable {
    case notHardwarePrivateP256
    case invalidPublicKey
    case publicKeyMismatch
    case invalidService
    case hostKeyUseForbidden
    case signatureFailed
    case invalidSignature
}

/// No Keychain API, key generation, private representation, or generic signing
/// callback. The caller owns the opaque reference, its authorization context,
/// and its lifetime. Immutable reference/public identity; the lock serializes
/// signing through this wrapper. This remains a synchronous library call, so
/// production event-loop/authorization/cancellation qualification is separate.
internal final class SecKeyUserAuthP256: @unchecked Sendable {
    private let key: SecKey
    let publicKey: NIOSSHPublicKey
    private let signingLock = NSLock()

    init(key: SecKey, expectedPublicKey: NIOSSHPublicKey) throws {
        guard let attrs = SecKeyCopyAttributes(key) as? [String: Any],
              attrs[kSecAttrTokenID as String] as? String == (kSecAttrTokenIDSecureEnclave as String),
              attrs[kSecAttrKeyClass as String] as? String == (kSecAttrKeyClassPrivate as String),
              attrs[kSecAttrKeyType as String] as? String == (kSecAttrKeyTypeECSECPrimeRandom as String),
              attrs[kSecAttrKeySizeInBits as String] as? Int == 256,
              SecKeyIsAlgorithmSupported(key, .sign, .ecdsaSignatureMessageX962SHA256)
        else { throw SecKeyUserAuthError.notHardwarePrivateP256 }
        guard let publicReference = SecKeyCopyPublicKey(key),
              let publicAttrs = SecKeyCopyAttributes(publicReference) as? [String: Any],
              publicAttrs[kSecAttrKeyClass as String] as? String == (kSecAttrKeyClassPublic as String),
              let publicRepresentation = SecKeyCopyExternalRepresentation(publicReference, nil)
        else { throw SecKeyUserAuthError.invalidPublicKey }
        let point = publicRepresentation as Data
        guard point.count == 65, point.first == 0x04,
              let parsed = try? P256.Signing.PublicKey(x963Representation: point)
        else { throw SecKeyUserAuthError.invalidPublicKey }
        let actual = NIOSSHPublicKey(backingKey: .ecdsaP256(parsed))
        guard actual == expectedPublicKey else { throw SecKeyUserAuthError.publicKeyMismatch }
        self.key = key
        self.publicKey = actual
    }

    static func validate(_ payload: UserAuthSignablePayload, publicKey: NIOSSHPublicKey) throws {
        guard payload.publicKey == publicKey else { throw SecKeyUserAuthError.publicKeyMismatch }
        guard payload.serviceName == "ssh-connection" else { throw SecKeyUserAuthError.invalidService }
    }

    // Shared pure conversion/verification path. The fixture tests exercise this
    // exact method using only a fixed public point and synthetic public signature.
    static func decodeAndVerify(_ der: Data, payload: UserAuthSignablePayload,
                                publicKey: NIOSSHPublicKey) throws -> NIOSSHSignature {
        try validate(payload, publicKey: publicKey)
        guard case .ecdsaP256 = publicKey.backingKey,
              let parsed = try? P256.Signing.ECDSASignature(derRepresentation: der)
        else { throw SecKeyUserAuthError.invalidSignature }
        let signature = NIOSSHSignature(backingSignature: .ecdsaP256(parsed))
        guard publicKey.isValidSignature(signature, for: payload)
        else { throw SecKeyUserAuthError.invalidSignature }
        return signature
    }

    func sign(_ payload: UserAuthSignablePayload) throws -> NIOSSHSignature {
        try Self.validate(payload, publicKey: publicKey)
        signingLock.lock()
        defer { signingLock.unlock() }
        // SHA-256 message semantics: the typed SSH payload is not prehashed.
        let bytes = Data(payload.bytes.readableBytesView)
        guard let der = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, bytes as CFData, nil)
        else { throw SecKeyUserAuthError.signatureFailed }
        return try Self.decodeAndVerify(der as Data, payload: payload, publicKey: publicKey)
    }
}
#endif
