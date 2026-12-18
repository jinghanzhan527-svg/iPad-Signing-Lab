import Foundation
import Security

struct ProbeResult: Sendable {
    let signatureBytes: Int
    let originalAccepted: Bool
    let tamperedRejected: Bool
    let otherKeyRejected: Bool
    var passed: Bool { signatureBytes > 0 && originalAccepted && tamperedRejected && otherKeyRejected }
}

// This signs only a fixed test message with an ephemeral, locally generated key.
// It is NOT an Apple developer certificate, application code signature, or provisioning profile.
enum SigningProbe {
    enum ProbeError: Error, LocalizedError {
        case key, publicKey, unsupported, sign
        var errorDescription: String? {
            switch self {
            case .key: return "無法產生測試金鑰。"
            case .publicKey: return "無法取得測試公開金鑰。"
            case .unsupported: return "此裝置不支援要求的測試演算法。"
            case .sign: return "測試簽章產生失敗。"
            }
        }
    }

    private static func makeKey() throws -> SecKey {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: 2048,
            kSecPrivateKeyAttrs as String: [kSecAttrIsPermanent as String: false]
        ]
        // Do not persist/export the key or log Security framework error details.
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, nil) else {
            throw ProbeError.key
        }
        return key
    }

    static func run() throws -> ProbeResult {
        let message = Data("SigningLab v0.0.1 public test message".utf8)
        var tampered = message
        tampered.append(0x21)
        let key = try makeKey()
        let other = try makeKey()
        guard let publicKey = SecKeyCopyPublicKey(key),
              let otherPublicKey = SecKeyCopyPublicKey(other) else {
            throw ProbeError.publicKey
        }
        let algorithm: SecKeyAlgorithm = .rsaSignatureMessagePKCS1v15SHA256
        guard SecKeyIsAlgorithmSupported(key, .sign, algorithm),
              SecKeyIsAlgorithmSupported(publicKey, .verify, algorithm),
              SecKeyIsAlgorithmSupported(otherPublicKey, .verify, algorithm) else {
            throw ProbeError.unsupported
        }
        guard let signature = SecKeyCreateSignature(key, algorithm, message as CFData, nil) else {
            throw ProbeError.sign
        }
        return ProbeResult(
            signatureBytes: CFDataGetLength(signature),
            originalAccepted: SecKeyVerifySignature(publicKey, algorithm, message as CFData, signature, nil),
            tamperedRejected: !SecKeyVerifySignature(publicKey, algorithm, tampered as CFData, signature, nil),
            otherKeyRejected: !SecKeyVerifySignature(otherPublicKey, algorithm, message as CFData, signature, nil)
        )
    }
}
