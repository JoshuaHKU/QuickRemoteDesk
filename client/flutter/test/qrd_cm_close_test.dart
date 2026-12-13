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
