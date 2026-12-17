import 'package:flutter/widgets.dart';
import 'package:flutter_hbb/common/widgets/qrd_agent.dart';
import 'package:flutter_hbb/models/qrd_cm_activity.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('qrd agent session state', () {
    expect(QrdAgentState.parse(null).state, '');
    expect(QrdAgentState.parse('{"state":""}').state, '');
    final s = QrdAgentState.parse('{"state":"active","program":"/x","pid":7,'
        '"actions":3,"old_host":true,"log":[{"age":1,"text":"type 4"}]}');
    expect((s.state, s.pid, s.actions, s.oldHost), ('active', 7, 3, true));
    expect(s.log, [(1, 'type 4')]);
  });

  test('qrd agent clients', () {
    expect(QrdAgentClients.parse('x').clients, isEmpty);
    final v = QrdAgentClients.parse('{"active":1,"clients":[{"id":5,'
        '"program":"/a","pid":2,"asking":true,"allowed":false,'
        '"can_remember":true,"remembered":false}]}');
    expect(v.active, 1);
    final c = v.clients.single;
    expect((c.id, c.asking, c.allowed, c.canRemember), (5, true, false, true));
  });

  testWidgets('qrd agent buttons wait a moment', (t) async {
    await t.pumpWidget(QrdAgentDelay(
        builder: (r) => Text('$r', textDirection: TextDirection.ltr)));
    expect(find.text('false'), findsOneWidget);
    await t.pump(const Duration(milliseconds: 900));
    expect(find.text('false'), findsOneWidget);
    await t.pump(const Duration(milliseconds: 200));
    expect(find.text('true'), findsOneWidget);
  });

  test('qrd cm mark outlives a late tick', () {
    final a = QrdCmActivity();
    final t = DateTime(2026, 12, 15);
    a.mark(kQrdActAgent | kQrdActMouse, t);
    final later = t.add(const Duration(milliseconds: 2900));
    expect(a.isActive(kQrdActMouse, later), isFalse);
    expect(a.isActive(kQrdActAgent, later), isTrue);
    expect(
        a.isActive(kQrdActAgent, t.add(const Duration(seconds: 4))), isFalse);
  });
}
