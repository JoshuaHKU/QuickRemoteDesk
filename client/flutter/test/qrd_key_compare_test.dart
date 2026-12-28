import 'package:flutter/material.dart' hide Dialog;
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/generated_bridge.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:uuid/uuid.dart';

/// The session: which answers it was given.
class _FakeBind implements RustdeskImpl {
  final told = <String>[];

  @override
  Future<void> sessionSetCommon(
      {required UuidValue sessionId,
      required String key,
      required String value,
      dynamic hint}) async {
    told.add('$key $value');
  }

  @override
  String translate(
          {required String name, required String locale, dynamic hint}) =>
      name;

  @override
  dynamic noSuchMethod(Invocation i) => super.noSuchMethod(i);
}

void main() {
  testWidgets('the key is only remembered if the user says so', (t) async {
    final fake = _FakeBind();
    platformFFI.ffiBind = fake;
    final dm = OverlayDialogManager();
    final key = OverlayKeyState();
    dm.setOverlayState(key);
    await t.pumpWidget(MaterialApp(
        home: Overlay(key: key.key, initialEntries: [
      OverlayEntry(builder: (_) => const Material(child: SizedBox.expand()))
    ])));

    Future<void> ask(String link, {bool check = false}) async {
      msgBox(UuidValue(const Uuid().v4()), 'qrd-identity-nocancel', 'title',
          'text', link, dm);
      await t.pump();
      await t.pump(const Duration(milliseconds: 1));
      final box = find.byType(Checkbox);
      expect(box, link.isEmpty ? findsNothing : findsOneWidget);
      if (link.isNotEmpty) {
        expect(find.text(link), findsOneWidget);
        expect(t.widget<Checkbox>(box).value, isFalse);
      }
      if (check) {
        await t.tap(box);
        await t.pump();
        expect(t.widget<Checkbox>(box).value, isTrue);
      }
      await t.tap(find.text('qrd_key_continue'));
      await t.pump();
    }

    await ask('ab12 cd34', check: true);
    // Unchecked again for the next question.
    await ask('ab12 cd34');
    // Nothing to compare.
    await ask('');
    expect(fake.told, [
      'qrd-identity-answer checked',
      'qrd-identity-answer Y',
      'qrd-identity-answer Y',
    ]);
  });
}
