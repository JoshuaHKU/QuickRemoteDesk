// Several ports of one tunnel session share the dialogs of its window. While
// one port waits for the user to accept a device, nothing another port says may
// take the question away: that port would wait forever.
//
// 同一隧道会话的几个端口共用窗口里的对话框。一个端口在等用户确认设备时，别的端口的消息不能把询问
// 盖掉，否则那个端口会一直等下去。
import 'package:flutter/material.dart' hide Dialog;
import 'package:flutter_hbb/common.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  late OverlayDialogManager dm;

  Future<void> start(WidgetTester t) async {
    dm = OverlayDialogManager();
    final key = OverlayKeyState();
    dm.setOverlayState(key);
    await t.pumpWidget(MaterialApp(
        home: Overlay(key: key.key, initialEntries: [
      OverlayEntry(builder: (_) => const SizedBox.expand())
    ])));
  }

  // As `msgBox` does with the box of a message.
  void show(String text, {bool question = false}) {
    if (dm.qrdHold(() => show(text, question: question),
        tag: question ? text : null)) {
      return;
    }
    dm.dismissAll();
    if (question) dm.qrdAsk(text);
    dm.show((_, __, ___) => CustomAlertDialog(content: Text(text)), tag: text);
  }

  Future<List<String>> open(WidgetTester t) async {
    await t.pump();
    // The dialog takes the focus with a timer.
    await t.pump(const Duration(milliseconds: 1));
    return t.widgetList<Text>(find.byType(Text)).map((w) => w.data!).toList();
  }

  testWidgets('messages wait behind a question', (t) async {
    await start(t);
    show('changed?', question: true);
    show('error 1');
    show('changed?', question: true);
    show('not encrypted?', question: true);
    show('error 2');
    dm.qrdDismissOthers();
    expect(await open(t), ['changed?']);
    dm.qrdAnswered(true);
    expect(await open(t), ['not encrypted?']);
    dm.qrdAnswered(true);
    expect(await open(t), ['error 2']);
    show('error 3');
    expect(await open(t), ['error 3']);
    dm.dismissAll();
    expect(await open(t), isEmpty);
  });

  testWidgets('after a no, or when all is closed, nothing comes back',
      (t) async {
    await start(t);
    show('changed?', question: true);
    show('error');
    dm.qrdAnswered(false);
    expect(await open(t), isEmpty);

    show('changed?', question: true);
    show('error');
    dm.dismissAll();
    show('later');
    expect(await open(t), ['later']);
    dm.qrdDismissOthers();
    expect(await open(t), isEmpty);
  });

  test('which boxes are questions', () {
    for (final type in [
      'qrd-identity-nocancel',
      'insecure-connection-nocancel-hasclose',
      'insecure-connection-qrd-lan-fp',
    ]) {
      expect(qrdIsQuestion(type), isTrue);
    }
    for (final type in ['error', 'input-password', 're-input-password']) {
      expect(qrdIsQuestion(type), isFalse);
    }
  });
}
