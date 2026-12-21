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
