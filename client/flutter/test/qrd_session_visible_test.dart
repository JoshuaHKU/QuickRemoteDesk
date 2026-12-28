import 'package:flutter/material.dart';
import 'package:flutter_hbb/common/qrd_session_visible.dart';
import 'package:flutter_hbb/common/qrd_window_lifecycle.dart';
import 'package:flutter_hbb/common/widgets/qrd_picture_hint.dart';
import 'package:flutter_hbb/generated_bridge.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:get/get.dart';

const _seen = QrdWindowFacts(visible: true, active: false);
const _covered = QrdWindowFacts(visible: false, active: false);

/// Texts stay keys.
class _FakeBind implements RustdeskImpl {
  @override
  dynamic noSuchMethod(Invocation i) => i.memberName == #translate
      ? i.namedArguments[#name]
      : super.noSuchMethod(i);
}

void main() {
  setUp(() => platformFFI.ffiBind = _FakeBind());

  bool see(
          {bool otherTab = false,
          bool pointer = false,
          bool mac = false,
          QrdWindowFacts? facts,
          bool gone = false}) =>
      qrdSessionVisible(
          otherTab: otherTab,
          pointerInside: pointer,
          isMacOS: mac,
          facts: facts,
          windowGone: gone);

  test('another tab in front hides the page everywhere', () {
    expect(see(otherTab: true), false);
    expect(see(otherTab: true, pointer: true), false);
    expect(see(otherTab: true, mac: true, facts: _seen), false);
  });

  test('macOS says it itself', () {
    expect(see(mac: true, facts: _seen, gone: true), true);
    expect(see(mac: true, facts: _covered), false);
    // No answer: in doubt it is seen.
    expect(see(mac: true, gone: true), true);
    // It missed the change.
    expect(see(mac: true, facts: _covered, pointer: true), true);
  });

  test('elsewhere the window events decide', () {
    expect(see(), true);
    expect(see(gone: true), false);
    expect(see(gone: true, pointer: true), true);
  });

  test('window events', () {
    var gone = false;
    void on(String e, bool then) {
      gone = qrdWindowGone(gone, e);
      expect(gone, then, reason: e);
    }

    // What Windows sends when minimizing, then maximized again from there.
    for (final e in ['blur', 'resize', 'move']) {
      on(e, false);
    }
    on('minimize', true);
    for (final e in ['resized', 'moved', 'blur', 'whatever']) {
      on(e, true);
    }
    on('maximize', false);
    for (final e in ['restore', 'focus', 'show', 'enter-full-screen']) {
      on('hide', true);
      on(e, false);
    }
  });

  testWidgets('the hint waits a second and goes with the picture',
      (tester) async {
    final picture = kQrdPictureLive.obs;
    await tester
        .pumpWidget(MaterialApp(home: QrdPictureHint(picture: picture)));
    final text = find.byType(Text);
    picture.value = kQrdPicturePaused;
    await tester.pump(const Duration(seconds: 9));
    expect(text, findsNothing);
    picture.value = kQrdPictureResuming;
    await tester.pump(const Duration(milliseconds: 900));
    expect(text, findsNothing);
    await tester.pump(const Duration(milliseconds: 200));
    expect(text, findsOneWidget);
    picture.value = kQrdPictureLive;
    await tester.pump();
    await tester.pump();
    expect(text, findsNothing);
    // Quick enough: never shown.
    picture.value = kQrdPictureResuming;
    await tester.pump(const Duration(milliseconds: 500));
    picture.value = kQrdPictureLive;
    await tester.pump(const Duration(seconds: 2));
    expect(text, findsNothing);
  });
}
