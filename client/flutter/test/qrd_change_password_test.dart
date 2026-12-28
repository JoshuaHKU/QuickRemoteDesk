// The change-password dialog when it is closed before the answer is there, and what it leaves behind.
//
// 改密对话框在答复到达之前被关掉的情形，以及它关掉后留下什么。
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/common/widgets/dialog.dart';
import 'package:flutter_hbb/common/widgets/qrd_change_password.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:flutter_test/flutter_test.dart';

import 'qrd_fake_ffi.dart';

class _Bind extends QrdFakeBind {
  /// The answer of the server, when the test gives it.
  late Completer<String> answer;
  var asked = 0;

  @override
  dynamic noSuchMethod(Invocation i) {
    switch (i.memberName) {
      case #mainGetOption:
        return Future.value(i.namedArguments[#key] == 'key' ? 'k' : '');
      case #mainQrdLogin:
        asked++;
        return answer.future;
    }
    return super.noSuchMethod(i);
  }
}

void main() {
  late _Bind bind;

  setUpAll(qrdFakeGlobalFFI);

  setUp(() => platformFFI.ffiBind = bind = _Bind());

  /// Shows the dialog, fills it in; the controllers of its fields.
  Future<List<TextEditingController>> open(WidgetTester t) async {
    // Made in the zone of the test, so that its time moves it on.
    // 在测试自己的 zone 里建，才会随测试的时钟走。
    bind.answer = Completer<String>();
    final key = OverlayKeyState();
    gFFI.dialogManager.setOverlayState(key);
    await t.pumpWidget(MaterialApp(
        home: Overlay(key: key.key, initialEntries: [
      OverlayEntry(builder: (_) => const Scaffold(body: SizedBox.expand()))
    ])));
    showChangePasswordDialog();
    await t.pump(const Duration(milliseconds: 100));
    final fields = find.byType(TextField);
    expect(fields, findsNWidgets(3));
    await t.enterText(fields.at(0), 'old password');
    await t.enterText(fields.at(1), 'new password');
    await t.enterText(fields.at(2), 'new password');
    return [for (final f in t.widgetList<TextField>(fields)) f.controller!];
  }

  /// The dialog starts timers of no length with every build.
  Future<void> frames(WidgetTester t) async {
    for (var i = 0; i < 3; i++) {
      await t.pump(const Duration(milliseconds: 10));
    }
  }

  bool disposed(TextEditingController c) {
    try {
      c.addListener(() {});
      return false;
    } on FlutterError {
      return true;
    }
  }

  testWidgets('a refusal stays in the form', (t) async {
    final fields = await open(t);
    await t.tap(find.text('OK'));
    await frames(t);
    expect(bind.asked, 1);
    bind.answer.complete('{"error": "Current password is wrong"}');
    await frames(t);
    expect(find.text('qrd_pw_err_wrong'), findsOneWidget);
    expect(fields.any(disposed), isFalse, reason: 'still in use');
    gFFI.dialogManager.dismissAll();
    await frames(t);
    expect(fields.every(disposed), isTrue);
  });

  testWidgets('a refusal after Cancel touches nothing', (t) async {
    final fields = await open(t);
    await t.tap(find.text('OK'));
    await frames(t);
    expect(bind.asked, 1);
    await t.tap(find.text('Cancel'));
    await frames(t);
    expect(find.byType(TextField), findsNothing);
    bind.answer.complete('{"error": "Current password is wrong"}');
    await frames(t);
    // A setState of the closed dialog would come here.
    expect(t.takeException(), isNull);
    expect(fields.every(disposed), isTrue);
  });

  testWidgets('also when something else took the dialog away', (t) async {
    final fields = await open(t);
    await t.tap(find.text('OK'));
    await frames(t);
    gFFI.dialogManager.dismissAll();
    await frames(t);
    bind.answer.complete('{"error": "Current password is wrong"}');
    await frames(t);
    expect(t.takeException(), isNull);
    expect(fields.every(disposed), isTrue);
  });

  testWidgets("Android's secure keyboard: every field asks for the focus again",
      (t) async {
    await open(t);
    final fields = t.widgetList<PasswordWidget>(find.byType(PasswordWidget));
    expect([for (final f in fields) f.reRequestFocus], [true, true, true]);
    gFFI.dialogManager.dismissAll();
    await frames(t);
  });
}
