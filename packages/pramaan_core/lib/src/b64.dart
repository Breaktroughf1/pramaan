import 'dart:convert';
import 'dart:typed_data';

final _b64u = RegExp(r'^[A-Za-z0-9_-]*$');

/// Encodes [bytes] as unpadded base64url, the wire format of every binary
/// field in the Pramaan API.
String b64uEncode(List<int> bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');

/// Strictly decodes unpadded base64url. Throws [FormatException] for padded
/// or otherwise malformed input.
Uint8List b64uDecode(String s) {
  if (!_b64u.hasMatch(s) || s.length % 4 == 1) {
    throw const FormatException('expected unpadded base64url');
  }
  final padded = s.padRight(s.length + (4 - s.length % 4) % 4, '=');
  return base64Url.decode(padded);
}
