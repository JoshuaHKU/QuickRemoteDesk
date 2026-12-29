// Doc 29d [20]: the prompt window cannot be closed while a connection is live.
import 'package:flutter_hbb/models/qrd_cm_close.dart';
import 'package:flutter_test/flutter_test.dart';

import 'cm_demo.dart' as cm_demo;

void main() {
  test('the CM window with a live connection collapses instead of closing', () {
    expect(qrdCmCloseAction(isCm: true, hasActiveConnections: true),
        QrdCmCloseAction.collapse);
  });

  test('the CM window with no live connection quits', () {
    expect(qrdCmCloseAction(isCm: true, hasActiveConnections: false),
        QrdCmCloseAction.quit);
  });

  test('an on-demand window may close while the icon tells about it', () {
    QrdCmCloseAction f({bool icon = true, bool waits = false}) =>
        qrdCmCloseAction(
            isCm: true,
            hasActiveConnections: true,
            split: true,
            iconVisible: icon,
            needsAnswer: waits);
    expect(f(), QrdCmCloseAction.quit);
    expect(f(icon: false), QrdCmCloseAction.collapse);
    expect(f(waits: true), QrdCmCloseAction.collapse);
    // In a single process closing would end the connections.
    expect(
        qrdCmCloseAction(
            isCm: true, hasActiveConnections: true, iconVisible: true),
        QrdCmCloseAction.collapse);
  });

  test('what is left of a window that makes way (doc 99 §2)', () {
    // What counts as "visible" on each platform is tested in Rust.
    for (final (tray, waits, gone) in [
      ('visible', false, true),
      ('visible', true, false),
      ('alive', false, false),
      ('alive', true, false),
      ('', false, false),
      ('', true, false),
    ]) {
      expect(qrdCmLeavesNoBar(tray: tray, needsAnswer: waits), gone,
          reason: '"$tray", somebody waits: $waits');
    }
  });

  test('the window says where the icon is only when it is about to go', () {
    bool f(
            {bool timer = true,
            bool chat = false,
            String tray = 'visible',
            bool tucked = true,
            bool waits = false}) =>
        qrdCmTellsWhereIconIs(
            timerRuns: timer,
            chatOpen: chat,
            tray: tray,
            tucked: tucked,
            needsAnswer: waits);
    expect(f(), isTrue);
    expect(f(timer: false), isFalse, reason: 'a click keeps the window');
    expect(f(chat: true), isFalse, reason: 'an open chat keeps it');
    expect(f(waits: true), isFalse, reason: 'so does a request');
    expect(f(tucked: false), isFalse, reason: 'the icon is in sight');
    expect(f(tray: 'alive'), isFalse, reason: 'the bar stays');
    expect(f(tray: ''), isFalse, reason: 'there is no icon');
  });

  test('only the own account may use the switches from afar', () {
    expect(qrdOnlyOwnDevices(['same_account', 'same_account']), isTrue);
    expect(qrdOnlyOwnDevices(['same_account', 'password']), isFalse);
    expect(qrdOnlyOwnDevices(['']), isFalse);
    expect(qrdOnlyOwnDevices([]), isFalse);
  });

  test('other windows quit whatever the connections', () {
    expect(qrdCmCloseAction(isCm: false, hasActiveConnections: true),
        QrdCmCloseAction.quit);
    expect(qrdCmCloseAction(isCm: false, hasActiveConnections: false),
        QrdCmCloseAction.quit);
  });

  test('a connection is live until its client is disconnected', () {
    expect(qrdAnyActive(const []), isFalse);
    expect(qrdAnyActive(const [true, true]), isFalse);
    expect(qrdAnyActive(const [true, false]), isTrue);
  });

  test('live connections from real Client objects', () {
    final clients = cm_demo.testClients;
    expect(qrdAnyActive(clients.map((c) => c.disconnected)),
        clients.any((c) => !c.disconnected));
    for (final c in clients) {
      c.disconnected = true;
    }
    expect(qrdAnyActive(clients.map((c) => c.disconnected)), isFalse);
    expect(
        qrdCmCloseAction(
            isCm: true,
            hasActiveConnections:
                qrdAnyActive(clients.map((c) => c.disconnected))),
        QrdCmCloseAction.quit);
  });
}
