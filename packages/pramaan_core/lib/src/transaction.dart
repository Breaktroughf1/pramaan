import 'dart:convert';
import 'dart:typed_data';

import 'b64.dart';

/// First line of every payload.
const String payloadMagic = 'PRAMAAN-TXN-1';

/// Maximum characters in payee, payee ID and purpose.
const int maxText = 140;

/// Maximum amount in minor units (10^12).
const int maxAmount = 1000000000000;

/// Thrown when a payload or transaction is invalid.
class PayloadException implements Exception {
  /// Creates an exception with [message].
  const PayloadException(this.message);

  /// What is wrong.
  final String message;

  @override
  String toString() => 'PayloadException: $message';
}

final _id = RegExp(r'^[A-Za-z0-9_.:-]{1,64}$');
final _currency = RegExp(r'^[A-Z]{3}$');
const _fields = [
  'id', 'nonce', 'user', 'amount', 'currency', 'payee', 'payee_id', //
  'purpose', 'issued', 'expires',
];

bool _isSpace(int r) =>
    (r >= 0x09 && r <= 0x0d) ||
    r == 0x20 ||
    r == 0x85 ||
    r == 0xa0 ||
    r == 0x1680 ||
    (r >= 0x2000 && r <= 0x200a) ||
    r == 0x2028 ||
    r == 0x2029 ||
    r == 0x202f ||
    r == 0x205f ||
    r == 0x3000;

/// Returns why [s] is unsafe to display and sign, or null if it is fine.
///
/// Mirrors the Go server: control characters, bidirectional overrides and
/// zero-width characters are rejected, never escaped, so what the user sees
/// is exactly what the device signs.
String? checkText(String s) {
  final runes = s.runes.toList();
  if (runes.length > maxText) return 'longer than $maxText characters';
  if (runes.isNotEmpty && (_isSpace(runes.first) || _isSpace(runes.last))) {
    return 'leading or trailing whitespace';
  }
  for (final r in runes) {
    if (r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0)) {
      return 'control character U+${r.toRadixString(16).padLeft(4, '0')}';
    }
    if ((r >= 0x200b && r <= 0x200f) ||
        (r >= 0x202a && r <= 0x202e) ||
        (r >= 0x2060 && r <= 0x2069) ||
        r == 0xfeff ||
        r == 0x061c ||
        r == 0x00ad ||
        (r >= 0xe0000 && r <= 0xe007f) ||
        (r >= 0xfff9 && r <= 0xfffb)) {
      return 'invisible or bidirectional control character '
          'U+${r.toRadixString(16).padLeft(4, '0')}';
    }
  }
  return null;
}

/// A payment awaiting the user's approval. Construct it only by [parse]ing
/// the payload received from the server, so the device signs exactly the
/// bytes it displays.
class PramaanTransaction {
  /// Creates and validates a transaction.
  PramaanTransaction({
    required this.id,
    required this.nonce,
    required this.user,
    required this.amount,
    required this.currency,
    required this.payee,
    required this.payeeId,
    required this.purpose,
    required this.issued,
    required this.expires,
  }) {
    final err = _validate();
    if (err != null) throw PayloadException(err);
  }

  /// Transaction ID.
  final String id;

  /// Server nonce, base64url.
  final String nonce;

  /// User ID.
  final String user;

  /// Amount in minor units (paise).
  final int amount;

  /// ISO 4217 currency code.
  final String currency;

  /// Payee display name.
  final String payee;

  /// Payee VPA or masked account.
  final String payeeId;

  /// Purpose text.
  final String purpose;

  /// Issue time, Unix seconds.
  final int issued;

  /// Expiry time, Unix seconds.
  final int expires;

  String? _validate() {
    if (!_id.hasMatch(id)) return 'id must be 1-64 chars of [A-Za-z0-9_.:-]';
    if (!_id.hasMatch(user)) {
      return 'user must be 1-64 chars of [A-Za-z0-9_.:-]';
    }
    try {
      if (b64uDecode(nonce).length < 16) return 'nonce is too short';
    } on FormatException {
      return 'nonce must be unpadded base64url';
    }
    if (amount <= 0 || amount > maxAmount) {
      return 'amount must be a positive integer in minor units';
    }
    if (!_currency.hasMatch(currency)) return 'currency must be ISO 4217';
    for (final (name, v) in [
      ('payee', payee),
      ('payee_id', payeeId),
      ('purpose', purpose),
    ]) {
      final e = checkText(v);
      if (e != null) return '$name: $e';
    }
    if (payee.trim().isEmpty) return 'payee is required';
    if (issued <= 0 || expires <= issued) {
      return 'expires must be after issued';
    }
    return null;
  }

  Map<String, String> get _values => {
        'id': id,
        'nonce': nonce,
        'user': user,
        'amount': '$amount',
        'currency': currency,
        'payee': payee,
        'payee_id': payeeId,
        'purpose': purpose,
        'issued': '$issued',
        'expires': '$expires',
      };

  /// The exact bytes the device key signs.
  Uint8List canonical() {
    final b = StringBuffer('$payloadMagic\n');
    final v = _values;
    for (final k in _fields) {
      b.write('$k=${v[k]}\n');
    }
    return Uint8List.fromList(utf8.encode(b.toString()));
  }

  /// Parses a canonical payload, rejecting any deviation from canonical form.
  static PramaanTransaction parse(List<int> bytes) {
    final String s;
    try {
      s = utf8.decode(bytes);
    } on FormatException {
      throw const PayloadException('payload is not valid UTF-8');
    }
    if (!s.endsWith('\n')) {
      throw const PayloadException('payload must end with a newline');
    }
    final lines = s.substring(0, s.length - 1).split('\n');
    if (lines.length != _fields.length + 1 || lines.first != payloadMagic) {
      throw const PayloadException('not a $payloadMagic payload');
    }
    final v = <String, String>{};
    for (var i = 0; i < _fields.length; i++) {
      final line = lines[i + 1];
      final eq = line.indexOf('=');
      if (eq < 0 || line.substring(0, eq) != _fields[i]) {
        throw PayloadException('line ${i + 2} must be "${_fields[i]}=…"');
      }
      v[_fields[i]] = line.substring(eq + 1);
    }
    int canonicalInt(String name) {
      final raw = v[name]!;
      final n = int.tryParse(raw);
      if (n == null || '$n' != raw) {
        throw PayloadException('$name is not a canonical integer');
      }
      return n;
    }

    final t = PramaanTransaction(
      id: v['id']!,
      nonce: v['nonce']!,
      user: v['user']!,
      amount: canonicalInt('amount'),
      currency: v['currency']!,
      payee: v['payee']!,
      payeeId: v['payee_id']!,
      purpose: v['purpose']!,
      issued: canonicalInt('issued'),
      expires: canonicalInt('expires'),
    );
    final again = t.canonical();
    if (again.length != bytes.length) {
      throw const PayloadException('payload is not in canonical form');
    }
    for (var i = 0; i < again.length; i++) {
      if (again[i] != bytes[i]) {
        throw const PayloadException('payload is not in canonical form');
      }
    }
    return t;
  }

  /// Amount formatted for display, e.g. ₹12,34,567.89.
  String get displayAmount => formatAmount(amount, currency);

  /// Expiry as a [DateTime].
  DateTime get expiresAt =>
      DateTime.fromMillisecondsSinceEpoch(expires * 1000, isUtc: true);

  /// Whether the payload has expired at [now].
  bool isExpired([DateTime? now]) =>
      (now ?? DateTime.now()).toUtc().isAfter(expiresAt);
}

/// Formats minor units: Indian grouping for INR (₹12,34,567.89), groups of
/// three with the currency code otherwise.
String formatAmount(int amount, String currency) {
  final neg = amount < 0;
  final abs = amount.abs();
  var digits = '${abs ~/ 100}';
  final frac = (abs % 100).toString().padLeft(2, '0');
  final groups = <String>[];
  if (currency == 'INR' && digits.length > 3) {
    var head = digits.substring(0, digits.length - 3);
    final tail = digits.substring(digits.length - 3);
    while (head.length > 2) {
      groups.insert(0, head.substring(head.length - 2));
      head = head.substring(0, head.length - 2);
    }
    groups
      ..insert(0, head)
      ..add(tail);
  } else {
    while (digits.length > 3) {
      groups.insert(0, digits.substring(digits.length - 3));
      digits = digits.substring(0, digits.length - 3);
    }
    groups.insert(0, digits);
  }
  final num = '${neg ? '-' : ''}${groups.join(',')}.$frac';
  return currency == 'INR' ? '₹$num' : '$currency $num';
}
