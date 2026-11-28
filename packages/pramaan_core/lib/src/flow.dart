import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import 'b64.dart';
import 'transaction.dart';

/// Attestation evidence produced when a device key is created.
class DeviceKeyAttestation {
  /// Creates attestation evidence.
  const DeviceKeyAttestation({
    required this.format,
    required this.publicKey,
    this.certChain = const [],
    this.attestationObject,
    this.keyId,
  });

  /// "android-key", "apple-appattest" or "none".
  final String format;

  /// SubjectPublicKeyInfo (DER) of the signing key.
  final Uint8List publicKey;

  /// Android: attestation certificate chain, leaf first.
  final List<Uint8List> certChain;

  /// iOS: App Attest attestation object.
  final Uint8List? attestationObject;

  /// iOS: App Attest key identifier.
  final Uint8List? keyId;

  /// JSON body for `POST /v1/users/{user}/devices`.
  Map<String, Object?> toJson(
          {required String challengeId, required String label}) =>
      {
        'challengeId': challengeId,
        'label': label,
        'format': format,
        'publicKey': b64uEncode(publicKey),
        if (certChain.isNotEmpty)
          'certChain': [for (final c in certChain) b64uEncode(c)],
        if (attestationObject != null)
          'attestationObject': b64uEncode(attestationObject!),
        if (keyId != null) 'keyId': b64uEncode(keyId!),
      };
}

/// Hardware-backed key storage, implemented by `pramaan_flutter` with the
/// Android Keystore (StrongBox/TEE) and the iOS Secure Enclave.
abstract interface class DeviceKeyStore {
  /// Creates a P-256 signing key bound to this device that requires user
  /// authentication (biometric or device credential) for every signature,
  /// and returns attestation evidence over [challenge].
  Future<DeviceKeyAttestation> createKey(String alias, Uint8List challenge);

  /// Signs [payload] (ECDSA P-256 with SHA-256, DER-encoded) after showing a
  /// system authentication prompt with [promptTitle] / [promptSubtitle].
  Future<Uint8List> sign(String alias, Uint8List payload,
      {required String promptTitle, required String promptSubtitle});

  /// Whether a key exists under [alias].
  Future<bool> hasKey(String alias);

  /// Deletes the key under [alias].
  Future<void> deleteKey(String alias);
}

/// The app's own backend, which authenticates the user's session and relays
/// these calls to the Pramaan verifier. The app never talks to Pramaan
/// directly.
abstract interface class PramaanBackend {
  /// Returns `{challengeId, challenge}` for device binding.
  Future<({String challengeId, Uint8List challenge})> deviceChallenge();

  /// Submits the registration body; returns the device ID.
  Future<String> registerDevice(Map<String, Object?> body);

  /// Fetches the canonical payload text for a pending transaction.
  Future<String> transactionPayload(String transactionId);

  /// Submits the verify body; returns whether the payment was approved and
  /// the server's reasons.
  Future<({bool approved, List<String> reasons})> verify(
      String transactionId, Map<String, Object?> body);
}

/// iOS binds the Secure Enclave signing key into the App Attest
/// attestation: clientDataHash = SHA-256("pramaan-appattest-v1" || challenge
/// || spki). Must match the server byte for byte.
Uint8List appAttestClientDataHash(Uint8List challenge, Uint8List spki) {
  final b = BytesBuilder()
    ..add(utf8.encode('pramaan-appattest-v1'))
    ..add(challenge)
    ..add(spki);
  return Uint8List.fromList(sha256.convert(b.toBytes()).bytes);
}

/// Something the UI should show before the user approves.
class ApprovalRequest {
  ApprovalRequest._(this.transaction, this._payload);

  /// The parsed, validated transaction.
  final PramaanTransaction transaction;
  final Uint8List _payload;

  /// Amount for display.
  String get amount => transaction.displayAmount;

  /// Payee for display.
  String get payee => transaction.payee;

  /// Payee identifier for display.
  String get payeeId => transaction.payeeId;

  /// Purpose for display.
  String get purpose => transaction.purpose;
}

/// Thrown when a flow cannot continue.
class PramaanException implements Exception {
  /// Creates an exception.
  const PramaanException(this.message);

  /// What went wrong.
  final String message;

  @override
  String toString() => 'PramaanException: $message';
}

/// Orchestrates device binding and payment approval.
class PramaanClient {
  /// Creates a client for [userId] whose device key lives under [keyAlias].
  PramaanClient({
    required this.backend,
    required this.keys,
    required this.userId,
    this.keyAlias = 'pramaan.device',
    DateTime Function()? clock,
  }) : _clock = clock ?? DateTime.now;

  /// Transport to the app backend.
  final PramaanBackend backend;

  /// Hardware key storage.
  final DeviceKeyStore keys;

  /// The signed-in user.
  final String userId;

  /// Key alias in the platform keystore.
  final String keyAlias;
  final DateTime Function() _clock;

  /// The bound device ID; persist it and restore it on app start.
  String? deviceId;

  /// Binds this device: creates an attested hardware key and registers it.
  /// Any previous key under the alias is replaced.
  Future<String> bindDevice({required String label}) async {
    final ch = await backend.deviceChallenge();
    if (await keys.hasKey(keyAlias)) await keys.deleteKey(keyAlias);
    final att = await keys.createKey(keyAlias, ch.challenge);
    final id = await backend
        .registerDevice(att.toJson(challengeId: ch.challengeId, label: label));
    deviceId = id;
    return id;
  }

  /// Fetches and validates a transaction for display. Refuses payloads for
  /// another user, expired payloads and anything not in canonical form.
  Future<ApprovalRequest> prepare(String transactionId) async {
    final text = await backend.transactionPayload(transactionId);
    final bytes = Uint8List.fromList(utf8.encode(text));
    final PramaanTransaction t;
    try {
      t = PramaanTransaction.parse(bytes);
    } on PayloadException catch (e) {
      throw PramaanException('server sent an invalid payload: ${e.message}');
    }
    if (t.id != transactionId) {
      throw const PramaanException('payload is for a different transaction');
    }
    if (t.user != userId) {
      throw const PramaanException('payload is for a different user');
    }
    if (t.isExpired(_clock())) {
      throw const PramaanException('transaction has expired');
    }
    return ApprovalRequest._(t, bytes);
  }

  /// Signs the displayed payload after the system prompt and submits it,
  /// optionally with an MPIN or in-app TOTP code.
  Future<({bool approved, List<String> reasons})> approve(
    ApprovalRequest request, {
    String? pin,
    String? totp,
    String promptTitle = 'Approve payment',
  }) async {
    final id = deviceId;
    if (id == null) throw const PramaanException('device is not bound');
    final t = request.transaction;
    final sig = await keys.sign(keyAlias, request._payload,
        promptTitle: promptTitle,
        promptSubtitle: '${t.displayAmount} to ${t.payee}');
    return backend.verify(t.id, {
      'deviceId': id,
      'deviceSignature': b64uEncode(sig),
      if (pin != null) 'pin': pin,
      if (totp != null) 'totp': totp,
    });
  }
}
