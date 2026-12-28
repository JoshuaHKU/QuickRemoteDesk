import 'package:flutter/material.dart';
import 'package:flutter_hbb/common/widgets/qrd_websocket_notice.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('hidden unless it is on or asked for', () {
    QrdWebSocketRow row(String hide, bool on, {bool isWeb = false}) =>
        qrdWebSocketRow(isWeb: isWeb, hideOption: hide, on: on);
    expect(row('', false), QrdWebSocketRow.hidden);
    expect(row('', true), QrdWebSocketRow.notice);
    expect(row('N', false), QrdWebSocketRow.toggle);
    expect(row('N', true), QrdWebSocketRow.toggle);
    expect(row('Y', true), QrdWebSocketRow.hidden);
    expect(row('N', true, isWeb: true), QrdWebSocketRow.hidden);
  });

  testWidgets('one click turns it off, unless locked', (tester) async {
    var clicks = 0;
    Future<void> show(VoidCallback? onTurnOff) => tester.pumpWidget(MaterialApp(
        home: Scaffold(
            body: QrdWebSocketNotice(
                text: 'WebSocket mode is on. ' * 6,
                buttonText: 'Disable',
                onTurnOff: onTurnOff))));
    await show(() => clicks++);
    expect(find.textContaining('WebSocket mode is on.'), findsOneWidget);
    await tester.tap(find.text('Disable'));
    expect(clicks, 1);
    await show(null);
    await tester.tap(find.text('Disable'));
    expect(clicks, 1);
  });
}
