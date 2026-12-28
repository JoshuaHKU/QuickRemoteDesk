import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_hbb/common/qrd_window_lifecycle.dart';
import 'package:flutter_hbb/common/widgets/qrd_agent.dart';
import 'package:flutter_hbb/desktop/widgets/tabbar_widget.dart';
import 'package:flutter_hbb/models/qrd_cm_activity.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:get/get.dart';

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

  test('qrd agent session question names its client', () {
    expect(QrdAgentState.parse('{"state":"asking","client":9}').client, 9);
    expect(QrdAgentState.parse('{"state":"asking"}').client, 0);
  });

  test('qrd agent questions wait for the entry password', () {
    final asked = <int>{};
    final v = QrdAgentClients.parse('{"active":0,"clients":['
        '{"id":1,"asking":true},{"id":2,"asking":false}]}');
    // Locked: nothing is shown, nothing is marked as asked.
    var (gone, fresh) = qrdAgentToAsk(asked, v, locked: true);
    expect([...gone, ...fresh, ...asked], isEmpty);
    // Unlocked: asked now, and only once.
    (gone, fresh) = qrdAgentToAsk(asked, v, locked: false);
    expect(fresh.map((c) => c.id), [1]);
    expect(asked, {1});
    (gone, fresh) = qrdAgentToAsk(asked, v, locked: false);
    expect([...gone, ...fresh], isEmpty);
    // Answered or gone: its question goes away.
    (gone, fresh) = qrdAgentToAsk(
        asked, QrdAgentClients.parse('{"clients":[]}'),
        locked: false);
    expect(gone, {1});
    expect([...fresh, ...asked], isEmpty);
  });

  test('qrd agent notice of an unseen question', () {
    final pointed = <String>{};
    final v = QrdAgentClients.parse('{"clients":[],"unseen":['
        '{"session":"s1","client":4,"peer":"111"}]}');
    var (gone, fresh) = qrdAgentToPoint(pointed, v, locked: true);
    expect([...gone, ...fresh, ...pointed], isEmpty);
    (gone, fresh) = qrdAgentToPoint(pointed, v, locked: false);
    expect(fresh.single.peer, '111');
    (gone, fresh) = qrdAgentToPoint(pointed, v, locked: false);
    expect([...gone, ...fresh], isEmpty);
    // Seen or answered in the session window: the notice goes away.
    (gone, fresh) = qrdAgentToPoint(
        pointed, QrdAgentClients.parse('{"clients":[]}'),
        locked: false);
    expect(gone, {'s1-4'});
    expect([...fresh, ...pointed], isEmpty);
  });

  testWidgets('qrd agent buttons wait again when the window comes back',
      (t) async {
    addTearDown(() =>
        t.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed));
    void go(AppLifecycleState s) => t.binding.handleAppLifecycleStateChanged(s);
    go(AppLifecycleState.resumed);
    var seen = 0;
    await t.pumpWidget(QrdAgentDelay(
        onSeen: () => seen++,
        builder: (r) => Text('$r', textDirection: TextDirection.ltr)));
    await t.pump(const Duration(milliseconds: 1100));
    expect(find.text('true'), findsOneWidget);
    expect(seen, 1);
    // Another window in front: still on screen, still good.
    go(AppLifecycleState.inactive);
    await t.pump();
    expect(find.text('true'), findsOneWidget);
    // The click that brings it back cannot be an answer.
    go(AppLifecycleState.resumed);
    await t.pump(const Duration(milliseconds: 500));
    expect(find.text('false'), findsOneWidget);
    // Minimized: the time does not run.
    go(AppLifecycleState.inactive);
    go(AppLifecycleState.hidden);
    await t.pump(const Duration(seconds: 5));
    go(AppLifecycleState.inactive);
    await t.pump(const Duration(milliseconds: 900));
    expect(find.text('false'), findsOneWidget);
    expect(seen, 1);
    go(AppLifecycleState.resumed);
    await t.pump(const Duration(milliseconds: 1100));
    expect(find.text('true'), findsOneWidget);
    expect(seen, 2);
  });

  testWidgets('qrd agent buttons wait when our own window was in front',
      (t) async {
    debugDefaultTargetPlatformOverride = TargetPlatform.macOS;
    // The engine says so all the time.
    t.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    const channel = MethodChannel('qrd/window_visibility');
    final messenger = t.binding.defaultBinaryMessenger;
    var facts = {'visible': false, 'active': true, 'key': false};
    messenger.setMockMethodCallHandler(channel, (_) async => facts);
    Future<void> window(bool visible, bool key) async {
      facts = {'visible': visible, 'active': true, 'key': key};
      await messenger.handlePlatformMessage(channel.name,
          channel.codec.encodeMethodCall(MethodCall('changed', facts)), (_) {});
      await t.pump();
    }

    QrdWindowLifecycle.install();
    await window(false, false);
    var seen = 0;
    await t.pumpWidget(QrdAgentDelay(
        onSeen: () => seen++,
        builder: (r) => Text('$r', textDirection: TextDirection.ltr)));
    // Behind the main window: never ready, however long.
    for (var i = 0; i < 10; i++) {
      await t.pump(const Duration(milliseconds: 470));
      expect(find.text('false'), findsOneWidget);
    }
    // Brought to the front: not at once, but after a second.
    await window(true, true);
    expect(find.text('false'), findsOneWidget);
    await t.pump(const Duration(milliseconds: 900));
    expect(find.text('false'), findsOneWidget);
    expect(seen, 0);
    await t.pump(const Duration(milliseconds: 200));
    await t.pump();
    expect(find.text('true'), findsOneWidget);
    expect(seen, 1);
    // Partly covered by another window of ours: still good, until the click
    // that brings it back.
    await window(true, false);
    expect(find.text('true'), findsOneWidget);
    await window(true, true);
    expect(find.text('false'), findsOneWidget);
    await t.pump(const Duration(milliseconds: 1100));
    await t.pump();
    expect(find.text('true'), findsOneWidget);
    await t.pumpWidget(const SizedBox());
    messenger.setMockMethodCallHandler(channel, null);
    QrdWindowLifecycle.facts.value = null;
    debugDefaultTargetPlatformOverride = null;
  });

  testWidgets('qrd agent buttons wait while another tab shows', (t) async {
    final tabs = DesktopTabState().obs;
    TabInfo tab(String id) =>
        TabInfo(key: id, label: id, page: const SizedBox());
    void show(int n) => tabs.update((v) => v!.selected = n);
    tabs.value.tabs.addAll([tab('a'), tab('b')]);
    // Two questions within a second: b's takes the window from a's.
    final current = QrdCurrentTab(tabs, 'a');
    var seen = 0;
    await t.pumpWidget(QrdAgentDelay(
        current: current,
        onSeen: () => seen++,
        builder: (r) => Text('$r', textDirection: TextDirection.ltr)));
    await t.pump(const Duration(milliseconds: 700));
    show(1);
    await t.pump(const Duration(seconds: 5));
    expect((find.text('false').evaluate().length, seen), (1, 0));
    // Back: the full second again.
    show(0);
    await t.pump(const Duration(milliseconds: 900));
    expect((find.text('false').evaluate().length, seen), (1, 0));
    await t.pump(const Duration(milliseconds: 200));
    await t.pump();
    expect((find.text('true').evaluate().length, seen), (1, 1));
    // Something else about the tabs changed: still good.
    show(0);
    await t.pump();
    expect(find.text('true'), findsOneWidget);
    // Away and back.
    show(1);
    await t.pump();
    expect(find.text('false'), findsOneWidget);
    await t.pumpWidget(const SizedBox());
    current.dispose();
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
