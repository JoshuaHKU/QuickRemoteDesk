import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_hbb/common/qrd_window_lifecycle.dart';
import 'package:flutter_test/flutter_test.dart';

const _shown = QrdWindowFacts(visible: true, active: true);
const _behind = QrdWindowFacts(visible: true, active: false);
const _gone = QrdWindowFacts(visible: false, active: true);

void main() {
  AppLifecycleState? fix(AppLifecycleState? s, QrdWindowFacts f,
          {bool corrected = false}) =>
      qrdCorrectedLifecycle(current: s, corrected: corrected, facts: f);

  test('a window that can be seen is never hidden', () {
    expect(fix(AppLifecycleState.hidden, _shown), AppLifecycleState.resumed);
    expect(fix(AppLifecycleState.hidden, _behind), AppLifecycleState.inactive);
  });

  test('a window that cannot be seen stays hidden', () {
    expect(fix(AppLifecycleState.hidden, _gone), null);
    expect(fix(AppLifecycleState.hidden, _gone, corrected: true), null);
  });

  test('we say hidden only after having overruled the engine', () {
    for (final s in [AppLifecycleState.resumed, AppLifecycleState.inactive]) {
      expect(fix(s, _gone), null);
      expect(fix(s, _gone, corrected: true), AppLifecycleState.hidden);
      expect(fix(s, _shown, corrected: true), null);
    }
    expect(fix(null, _gone, corrected: true), null);
    expect(fix(AppLifecycleState.detached, _shown), null);
  });

  test('only below resumed does Flutter take the focus itself', () {
    expect(qrdFocusSuspended(null), false);
    expect(qrdFocusSuspended(AppLifecycleState.resumed), false);
    expect(qrdFocusSuspended(AppLifecycleState.inactive), true);
    expect(qrdFocusSuspended(AppLifecycleState.hidden), true);
  });

  test('facts that are not readable are ignored', () {
    expect(QrdWindowFacts.parse(null), null);
    expect(QrdWindowFacts.parse({'visible': 1, 'active': true}), null);
    expect(QrdWindowFacts.parse({'visible': true, 'active': false})!.visible,
        true);
  });

  testWidgets('frames come back, and stop again when the window is gone',
      (tester) async {
    debugDefaultTargetPlatformOverride = TargetPlatform.macOS;
    const channel = MethodChannel('qrd/window_visibility');
    final messenger = tester.binding.defaultBinaryMessenger;
    var visible = true;
    messenger.setMockMethodCallHandler(
        channel, (_) async => {'visible': visible, 'active': true});
    QrdWindowLifecycle.install();
    Future<void> engineSays(AppLifecycleState s) async {
      await messenger.handlePlatformMessage(SystemChannels.lifecycle.name,
          SystemChannels.lifecycle.codec.encodeMessage(s.toString()), (_) {});
      await tester.idle();
    }

    await engineSays(AppLifecycleState.hidden);
    expect(tester.binding.lifecycleState, AppLifecycleState.resumed);
    expect(tester.binding.framesEnabled, true);

    visible = false;
    await messenger.handlePlatformMessage(
        channel.name,
        channel.codec.encodeMethodCall(
            const MethodCall('changed', {'visible': false, 'active': true})),
        (_) {});
    await tester.idle();
    expect(tester.binding.framesEnabled, false);

    await engineSays(AppLifecycleState.resumed);
    debugDefaultTargetPlatformOverride = null;
  });
}
