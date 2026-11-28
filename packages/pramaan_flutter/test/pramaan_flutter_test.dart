import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:pramaan_flutter/pramaan_flutter.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel(PramaanDeviceKeys.channelName);
  final calls = <MethodCall>[];

  void mock(Future<Object?> Function(MethodCall) handler) {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) {
      calls.add(call);
      return handler(call);
    });
  }

  setUp(calls.clear);

  test('createKey passes the challenge and maps the attestation', () async {
    mock((call) async => {
          'format': 'android-key',
          'publicKey': Uint8List.fromList([0x30, 0x59]),
          'certChain': [
            Uint8List.fromList([1]),
            Uint8List.fromList([2])
          ],
        });
    final keys = PramaanDeviceKeys();
    final att =
        await keys.createKey('pramaan.device', Uint8List.fromList([7, 7]));
    expect(att.format, 'android-key');
    expect(att.certChain, hasLength(2));
    final args = calls.single.arguments as Map<Object?, Object?>;
    expect(args['challenge'], [7, 7]);
    expect(args['allowDeviceCredential'], false);
    final body = att.toJson(challengeId: 'chl_1', label: 'Pixel');
    expect(body['certChain'], ['AQ', 'Ag']);
  });

  test('sign returns the DER signature and passes the prompt text', () async {
    mock((call) async => Uint8List.fromList([0x30, 0x45]));
    final sig = await PramaanDeviceKeys().sign('a', Uint8List.fromList([1]),
        promptTitle: 'Approve payment', promptSubtitle: '₹12,500.00 to Sharma');
    expect(sig, [0x30, 0x45]);
    final args = calls.single.arguments as Map<Object?, Object?>;
    expect(args['subtitle'], '₹12,500.00 to Sharma');
  });

  test('platform errors become typed exceptions', () async {
    for (final (code, want) in [
      ('CANCELLED', PramaanKeyError.cancelled),
      ('LOCKOUT', PramaanKeyError.lockout),
      ('KEY_INVALIDATED', PramaanKeyError.keyInvalidated),
      ('WEIRD', PramaanKeyError.other),
    ]) {
      mock((call) async => throw PlatformException(code: code, message: 'x'));
      await expectLater(
          PramaanDeviceKeys()
              .sign('a', Uint8List(1), promptTitle: 't', promptSubtitle: 's'),
          throwsA(isA<PramaanKeyException>()
              .having((e) => e.error, 'error', want)));
    }
  });

  test('capabilities', () async {
    mock((call) async => {
          'platform': 'android',
          'hardwareKeys': true,
          'strongBox': true,
          'biometricReady': false
        });
    final c = await PramaanDeviceKeys().capabilities();
    expect(c.platform, 'android');
    expect(c.strongBox, isTrue);
    expect(c.biometricReady, isFalse);
  });
}
