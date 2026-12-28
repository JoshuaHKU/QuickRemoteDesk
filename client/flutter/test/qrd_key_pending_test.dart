import 'package:flutter/material.dart';
import 'package:flutter_hbb/common/hbbs/hbbs.dart';
import 'package:flutter_hbb/common/widgets/dialog.dart';
import 'package:flutter_hbb/common/widgets/qrd_key_pending.dart';
import 'package:flutter_hbb/generated_bridge.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:flutter_test/flutter_test.dart';

/// The host process: what it says, and what it was told.
class _FakeBind implements RustdeskImpl {
  String state = '';
  final told = <String>[];

  /// What the server says to a release.
  String release = 'ok';
  int released = 0;

  @override
  Future<String> mainGetCommon({required String key, dynamic hint}) async {
    if (key != 'qrd-key-release') return state;
    released++;
    if (release == 'ok') state = '';
    return release;
  }

  @override
  Future<void> mainSetCommon(
      {required String key, required String value, dynamic hint}) async {
    told.add('$key $value');
    state = '';
  }

  @override
  String mainGetLoginDeviceInfo({dynamic hint}) => '{}';

  @override
  String translate(
          {required String name, required String locale, dynamic hint}) =>
      '$name {}';

  @override
  dynamic noSuchMethod(Invocation i) => super.noSuchMethod(i);
}

void main() {
  test('what the host process says', () {
    for (final s in ['', 'x', '[]', '{}', '{"key":1}']) {
      expect(QrdKeyPending.parse(s), isNull, reason: s);
    }
    expect(QrdKeyPending.parse('{"key":"AB CD","min":7}'),
        const QrdKeyPending('AB CD', 7));
    expect(QrdKeyPending.parse('{"key":"AB CD"}')?.minutes, isNull);
  });

  test('the sign-in asks for a code only while a key is pending', () {
    platformFFI.ffiBind = _FakeBind();
    expect(LoginRequest().toJson().containsKey('qrd_code'), isFalse);
    expect(LoginRequest(qrdCode: true).toJson()['qrd_code'], isTrue);
  });

  testWidgets('a code or a recovery code', (t) async {
    platformFFI.ffiBind = _FakeBind();
    for (final recovery in [false, true]) {
      final code = TextEditingController();
      var sent = 0;
      final field = Dialog2FaField(
          controller: code, recovery: recovery, readyCallback: () => sent++);
      await t.pumpWidget(MaterialApp(home: Scaffold(body: field)));
      await t.pump(const Duration(milliseconds: 100));
      Future<bool> typed(String s) async {
        await t.enterText(find.byType(TextField), s);
        await t.pump();
        return field.isReady;
      }

      expect(await typed('12345'), isFalse);
      expect(sent, 0);
      expect(await typed('123456'), isTrue);
      expect(sent, 1);
      expect(await typed('ABCD-EFGH-IJKL-MNO'), isFalse);
      expect(await typed('ABCD-EFGH-IJKL-MNOP'), recovery);
      expect(sent, 1, reason: 'a recovery code is sent by the button only');
      await t.pumpWidget(const SizedBox());
    }
  });

  testWidgets('shown only while a key is pending', (t) async {
    final bind = _FakeBind();
    platformFFI.ffiBind = bind;
    await t.pumpWidget(
        const MaterialApp(home: Scaffold(body: QrdKeyPendingBanner())));
    await t.pump();
    expect(find.byType(OutlinedButton), findsNothing);
    bind.state = '{"key":"AB CD","min":7}';
    await t.pump(const Duration(seconds: 10));
    await t.pump();
    expect(find.textContaining('AB CD'), findsOneWidget);
    expect(find.textContaining('qrd_key_auto 7'), findsOneWidget);
    await t.tap(find.textContaining('qrd_key_new_id'));
    await t.pump();
    await t.pump();
    expect(bind.told, ['qrd-key-pending new-id']);
    expect(find.byType(OutlinedButton), findsNothing);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('released with the account', (t) async {
    final bind = _FakeBind()..state = '{"key":"AB CD","min":7}';
    platformFFI.ffiBind = bind;
    var bound = 0;
    await t.pumpWidget(MaterialApp(
        home: Scaffold(body: QrdKeyPendingBanner(onReleased: () => bound++))));
    await t.pump();
    // The key of the button is a part of the others.
    final button = find.text('qrd_key_release {}');
    for (final e in {
      'admin_only': 'qrd_key_release_admin_only',
      'sign_in_again': 'qrd_key_release_sign_in_again',
      'expired': 'qrd_key_release_expired',
      'offline': 'qrd_key_release_offline',
      'not_available': 'qrd_key_release_not_available',
      '': 'qrd_key_release_not_available',
      'something new': 'qrd_key_release_not_available',
    }.entries) {
      bind.release = e.key;
      await t.tap(button);
      await t.pump();
      await t.pump();
      expect(find.textContaining(e.value), findsOneWidget, reason: e.key);
      expect(bound, 0);
      expect(button, findsOneWidget);
    }
    bind.release = 'ok';
    await t.tap(button);
    await t.pump();
    await t.pump();
    expect(bound, 1);
    expect(bind.released, 8);
    expect(button, findsNothing);
    // Neither a new ID nor more time was asked for.
    expect(bind.told, isEmpty);
    await t.pumpWidget(const SizedBox());
  });
}
