import CryptoKit
import DeviceCheck
import Flutter
import LocalAuthentication
import Security
import UIKit

/// iOS side of pramaan_flutter.
///
/// The signing key is a P-256 key created inside the Secure Enclave with
/// `.biometryCurrentSet`: every signature needs Face ID / Touch ID, and the
/// key becomes unusable if biometric enrolment changes. App Attest vouches
/// for the app instance and binds the signing key by hashing its SPKI into
/// clientDataHash (see pramaan_core `appAttestClientDataHash`).
///
/// The host app needs NSFaceIDUsageDescription in Info.plist and the App
/// Attest entitlement (com.apple.developer.devicecheck.appattest-environment).
public class PramaanPlugin: NSObject, FlutterPlugin {
  static let channelName = "com.breaktroughf1.pramaan/keys"

  public static func register(with registrar: FlutterPluginRegistrar) {
    let channel = FlutterMethodChannel(name: channelName, binaryMessenger: registrar.messenger())
    registrar.addMethodCallDelegate(PramaanPlugin(), channel: channel)
  }

  public func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    let args = call.arguments as? [String: Any] ?? [:]
    switch call.method {
    case "capabilities":
      let ctx = LAContext()
      var err: NSError?
      let bio = ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err)
      result([
        "platform": "ios",
        "hardwareKeys": SecureEnclave.isAvailable,
        "appAttest": DCAppAttestService.shared.isSupported,
        "biometricReady": bio,
      ])
    case "createKey":
      guard let alias = args["alias"] as? String,
            let challenge = (args["challenge"] as? FlutterStandardTypedData)?.data
      else { return result(FlutterError(code: "BAD_ARGS", message: "alias and challenge required", details: nil)) }
      createKey(alias: alias, challenge: challenge, result: result)
    case "sign":
      guard let alias = args["alias"] as? String,
            let payload = (args["payload"] as? FlutterStandardTypedData)?.data,
            let title = args["title"] as? String,
            let subtitle = args["subtitle"] as? String
      else { return result(FlutterError(code: "BAD_ARGS", message: "alias, payload, title, subtitle required", details: nil)) }
      sign(alias: alias, payload: payload, reason: "\(title): \(subtitle)", result: result)
    case "hasKey":
      result(loadKey(alias: args["alias"] as? String ?? "", context: nil) != nil)
    case "deleteKey":
      deleteKey(alias: args["alias"] as? String ?? "")
      result(nil)
    default:
      result(FlutterMethodNotImplemented)
    }
  }

  private func tag(_ alias: String) -> Data { Data("com.breaktroughf1.pramaan.\(alias)".utf8) }

  private func deleteKey(alias: String) {
    let q: [String: Any] = [kSecClass as String: kSecClassKey, kSecAttrApplicationTag as String: tag(alias)]
    SecItemDelete(q as CFDictionary)
  }

  private func loadKey(alias: String, context: LAContext?) -> SecKey? {
    var q: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrApplicationTag as String: tag(alias),
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecReturnRef as String: true,
    ]
    if let context = context { q[kSecUseAuthenticationContext as String] = context }
    var item: CFTypeRef?
    guard SecItemCopyMatching(q as CFDictionary, &item) == errSecSuccess, let key = item else { return nil }
    return (key as! SecKey) // swiftlint:disable:this force_cast
  }

  /// DER SubjectPublicKeyInfo for an uncompressed P-256 point.
  private func spki(_ point: Data) -> Data {
    let header: [UInt8] = [0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
                           0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00]
    return Data(header) + point
  }

  private func createKey(alias: String, challenge: Data, result: @escaping FlutterResult) {
    deleteKey(alias: alias)
    var cfErr: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(
      nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet], &cfErr)
    else { return result(FlutterError(code: "KEYSTORE_ERROR", message: "access control: \(String(describing: cfErr))", details: nil)) }
    let attrs: [String: Any] = [
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeySizeInBits as String: 256,
      kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
      kSecPrivateKeyAttrs as String: [
        kSecAttrIsPermanent as String: true,
        kSecAttrApplicationTag as String: tag(alias),
        kSecAttrAccessControl as String: access,
      ],
    ]
    guard let priv = SecKeyCreateRandomKey(attrs as CFDictionary, &cfErr),
          let pub = SecKeyCopyPublicKey(priv),
          let raw = SecKeyCopyExternalRepresentation(pub, &cfErr) as Data?
    else {
      return result(FlutterError(code: "KEYSTORE_ERROR",
                                 message: "Secure Enclave key: \(String(describing: cfErr?.takeRetainedValue()))", details: nil))
    }
    let publicKey = spki(raw)
    let service = DCAppAttestService.shared
    guard service.isSupported else {
      // Simulator or unsupported device: the server must explicitly allow
      // unattested keys for this to bind.
      return result(["format": "none", "publicKey": FlutterStandardTypedData(bytes: publicKey)])
    }
    var hashInput = Data("pramaan-appattest-v1".utf8)
    hashInput.append(challenge)
    hashInput.append(publicKey)
    let clientDataHash = Data(SHA256.hash(data: hashInput))
    service.generateKey { keyId, err in
      guard let keyId = keyId, err == nil else {
        return result(FlutterError(code: "APP_ATTEST", message: "generateKey: \(String(describing: err))", details: nil))
      }
      service.attestKey(keyId, clientDataHash: clientDataHash) { attestation, err in
        guard let attestation = attestation, err == nil, let keyIdData = Data(base64Encoded: keyId) else {
          return result(FlutterError(code: "APP_ATTEST", message: "attestKey: \(String(describing: err))", details: nil))
        }
        result([
          "format": "apple-appattest",
          "publicKey": FlutterStandardTypedData(bytes: publicKey),
          "attestationObject": FlutterStandardTypedData(bytes: attestation),
          "keyId": FlutterStandardTypedData(bytes: keyIdData),
        ])
      }
    }
  }

  private func sign(alias: String, payload: Data, reason: String, result: @escaping FlutterResult) {
    let context = LAContext()
    context.localizedReason = reason
    context.localizedCancelTitle = "Cancel"
    DispatchQueue.global(qos: .userInitiated).async {
      guard let key = self.loadKey(alias: alias, context: context) else {
        // With .biometryCurrentSet the key is removed from use when Face ID /
        // Touch ID enrolment changes.
        return DispatchQueue.main.async {
          result(FlutterError(code: "KEY_INVALIDATED", message: "No usable key; bind the device again", details: nil))
        }
      }
      var cfErr: Unmanaged<CFError>?
      let sig = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, payload as CFData, &cfErr) as Data?
      DispatchQueue.main.async {
        if let sig = sig {
          return result(FlutterStandardTypedData(bytes: sig)) // DER-encoded
        }
        let err = cfErr?.takeRetainedValue() as Error?
        let code: String
        switch (err as NSError?)?.code {
        case Int(errSecUserCanceled), LAError.userCancel.rawValue, LAError.appCancel.rawValue, LAError.systemCancel.rawValue:
          code = "CANCELLED"
        case LAError.biometryLockout.rawValue:
          code = "LOCKOUT"
        case LAError.biometryNotEnrolled.rawValue, LAError.biometryNotAvailable.rawValue:
          code = "NO_BIOMETRIC"
        default:
          code = "AUTH_ERROR"
        }
        result(FlutterError(code: code, message: err?.localizedDescription, details: nil))
      }
    }
  }
}
