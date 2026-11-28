/// Hardware-backed device keys for Pramaan on Android and iOS.
library;

import 'package:flutter/services.dart';
import 'package:pramaan_core/pramaan_core.dart';

export 'package:pramaan_core/pramaan_core.dart';

/// Why a key operation failed.
enum PramaanKeyError {
  /// The user dismissed the prompt.
  cancelled,

  /// Too many failed biometric attempts.
  lockout,

  /// No strong biometric is enrolled or the hardware is unavailable.
  noBiometric,

  /// Biometric enrolment changed (or the key was removed); bind again.
  keyInvalidated,

  /// No key exists under the alias.
  noKey,

  /// App Attest failed (iOS).
  appAttest,

  /// The host activity is not a FlutterFragmentActivity (Android).
  noActivity,

  /// Anything else.
  other,
}

/// Thrown by [PramaanDeviceKeys].
class PramaanKeyException implements Exception {
  /// Creates an exception.
  const PramaanKeyException(this.error, this.message);

  /// Error category.
  final PramaanKeyError error;

  /// Platform message.
  final String message;

  @override
  String toString() => 'PramaanKeyException(${error.name}): $message';
}

/// What the device supports.
class PramaanCapabilities {
  const PramaanCapabilities._(this.raw);

  /// Raw platform map.
  final Map<String, Object?> raw;

  /// "android" or "ios".
  String get platform => raw['platform'] as String? ?? 'unknown';

  /// Keys can be created in secure hardware.
  bool get hardwareKeys => raw['hardwareKeys'] == true;

  /// Android StrongBox is present.
  bool get strongBox => raw['strongBox'] == true;

  /// A strong biometric is enrolled and usable.
  bool get biometricReady => raw['biometricReady'] == true;
}

/// [DeviceKeyStore] backed by the Android Keystore and iOS Secure Enclave.
class PramaanDeviceKeys implements DeviceKeyStore {
  /// Creates the store. With [allowDeviceCredential] (Android 11+), the
  /// device PIN/pattern may be used instead of a biometric; the server then
  /// counts the factor as knowledge-or-inherence rather than inherence.
  PramaanDeviceKeys(
      {this.allowDeviceCredential = false, MethodChannel? channel})
      : _channel = channel ?? const MethodChannel(channelName);

  /// Method channel name shared with the native code.
  static const channelName = 'com.breaktroughf1.pramaan/keys';

  /// Whether the device credential may replace the biometric.
  final bool allowDeviceCredential;
  final MethodChannel _channel;

  Future<T> _call<T>(String method, Map<String, Object?> args) async {
    try {
      final r = await _channel.invokeMethod<T>(method, args);
      if (r == null && null is! T) {
        throw PramaanKeyException(
            PramaanKeyError.other, '$method returned null');
      }
      return r as T;
    } on PlatformException catch (e) {
      throw PramaanKeyException(_map(e.code), e.message ?? e.code);
    }
  }

  static PramaanKeyError _map(String code) => switch (code) {
        'CANCELLED' => PramaanKeyError.cancelled,
        'LOCKOUT' => PramaanKeyError.lockout,
        'NO_BIOMETRIC' => PramaanKeyError.noBiometric,
        'KEY_INVALIDATED' => PramaanKeyError.keyInvalidated,
        'NO_KEY' => PramaanKeyError.noKey,
        'APP_ATTEST' => PramaanKeyError.appAttest,
        'NO_ACTIVITY' => PramaanKeyError.noActivity,
        _ => PramaanKeyError.other,
      };

  /// Reports platform capabilities.
  Future<PramaanCapabilities> capabilities() async {
    final m = await _call<Map<Object?, Object?>>('capabilities', const {});
    return PramaanCapabilities._(m.cast<String, Object?>());
  }

  @override
  Future<DeviceKeyAttestation> createKey(
      String alias, Uint8List challenge) async {
    final m = (await _call<Map<Object?, Object?>>('createKey', {
      'alias': alias,
      'challenge': challenge,
      'allowDeviceCredential': allowDeviceCredential,
    }))
        .cast<String, Object?>();
    final chain = (m['certChain'] as List<Object?>?)?.cast<Uint8List>() ??
        const <Uint8List>[];
    return DeviceKeyAttestation(
      format: m['format']! as String,
      publicKey: m['publicKey']! as Uint8List,
      certChain: chain,
      attestationObject: m['attestationObject'] as Uint8List?,
      keyId: m['keyId'] as Uint8List?,
    );
  }

  @override
  Future<Uint8List> sign(String alias, Uint8List payload,
          {required String promptTitle, required String promptSubtitle}) =>
      _call<Uint8List>('sign', {
        'alias': alias,
        'payload': payload,
        'title': promptTitle,
        'subtitle': promptSubtitle,
        'allowDeviceCredential': allowDeviceCredential,
      });

  @override
  Future<bool> hasKey(String alias) => _call<bool>('hasKey', {'alias': alias});

  @override
  Future<void> deleteKey(String alias) =>
      _call<void>('deleteKey', {'alias': alias});
}
