import 'dart:typed_data';

import 'package:crypto/crypto.dart';

/// RFC 6238 time-based one-time password generator, for apps that act as
/// their own software token (in-app OTP).
class Totp {
  /// Creates a generator.
  Totp(this.secret,
      {this.algorithm = 'SHA1', this.digits = 6, this.period = 30}) {
    if (digits != 6 && digits != 8) {
      throw ArgumentError('digits must be 6 or 8');
    }
    if (period < 15 || period > 120) {
      throw ArgumentError('period must be 15-120');
    }
  }

  /// Shared secret.
  final List<int> secret;

  /// SHA1, SHA256 or SHA512.
  final String algorithm;

  /// Code length.
  final int digits;

  /// Step in seconds.
  final int period;

  Hash get _hash => switch (algorithm.toUpperCase()) {
        'SHA1' => sha1,
        'SHA256' => sha256,
        'SHA512' => sha512,
        _ => throw ArgumentError('unsupported algorithm $algorithm'),
      };

  /// Code for an explicit counter.
  String codeForCounter(int counter) {
    final msg = ByteData(8)..setUint64(0, counter);
    final sum = Hmac(_hash, secret).convert(msg.buffer.asUint8List()).bytes;
    final off = sum.last & 0x0f;
    final bin = ((sum[off] & 0x7f) << 24) |
        (sum[off + 1] << 16) |
        (sum[off + 2] << 8) |
        sum[off + 3];
    var mod = 1;
    for (var i = 0; i < digits; i++) {
      mod *= 10;
    }
    return (bin % mod).toString().padLeft(digits, '0');
  }

  /// Code at [time] (default: now).
  String now([DateTime? time]) => codeForCounter(
      (time ?? DateTime.now()).millisecondsSinceEpoch ~/ 1000 ~/ period);

  /// Seconds until the current code changes.
  int secondsRemaining([DateTime? time]) =>
      period -
      ((time ?? DateTime.now()).millisecondsSinceEpoch ~/ 1000) % period;
}

/// Decodes an RFC 4648 base32 secret as found in otpauth:// URIs.
Uint8List base32Decode(String s) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  final clean = s.toUpperCase().replaceAll('=', '').replaceAll(' ', '');
  final out = <int>[];
  var buffer = 0, bits = 0;
  for (final c in clean.codeUnits) {
    final v = alphabet.indexOf(String.fromCharCode(c));
    if (v < 0) throw const FormatException('invalid base32');
    buffer = (buffer << 5) | v;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.add((buffer >> bits) & 0xff);
    }
  }
  return Uint8List.fromList(out);
}
