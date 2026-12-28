// The home page: recent connections, "last visited" and the permission card
// (doc 75b §4.1).
import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/common/formatter/id_formatter.dart';
import 'package:flutter_hbb/common/qrd_window_lifecycle.dart';
import 'package:flutter_hbb/common/qrd_window_seen.dart';
import 'package:flutter_hbb/common/widgets/qrd_mac_permissions.dart';
import 'package:flutter_hbb/common/widgets/qrd_power.dart';
import 'package:flutter_hbb/desktop/pages/home/home_view.dart';
import 'package:flutter_hbb/desktop/pages/home/last_visit.dart';
import 'package:flutter_hbb/desktop/pages/home/my_devices_view.dart';
import 'package:flutter_hbb/desktop/pages/home/nav_rail.dart';
import 'package:flutter_hbb/models/peer_model.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:flutter_hbb/models/server_peers_model.dart';
import 'package:flutter_test/flutter_test.dart';

import 'qrd_fake_ffi.dart';

const _texts = {
  'qrd_online_ago': 'online {ago}',
  'qrd_last_visit': 'last: {who}, {what}, {when}',
  'qrd_yesterday_at': 'yesterday {t}',
  'qrd_dur_min': '{m} min',
  'qrd_dur_hm': '{h} h {m} min',
  'qrd_say_wake': 'wake {name}',
  'qrd_say_connect': 'connect to {name}',
  'qrd_say_more': 'more for {name}',
};

class _FakeBind extends QrdFakeBind {
  _FakeBind() : super(_texts);

  /// Requests for access records, and the latest answer, held back.
  final asked = <String>[];
  Completer<String>? answer;

  @override
  Future<String> common(String key) {
    if (!key.contains('/api/qrd/audit')) return super.common(key);
    asked.add(key);
    return (answer = Completer<String>()).future;
  }
}

Map<String, dynamic> _visit(
        {String who = 'Office PC',
        String? authAt = '2026-01-02T10:00:03Z',
        String? end = '2026-01-02T10:42:00Z',
        bool live = false,
        int type = 0}) =>
    {
      'start': '2026-01-02T10:00:00Z',
      'auth_at': authAt,
      'end': end,
      'live': live,
      'peer_id': '100000001',
      'peer_name': who,
      'type': type,
      'ip': '192.0.2.7',
      'auth': 'password',
    };

void main() {
  late _FakeBind bind;

  setUpAll(qrdFakeGlobalFFI);

  setUp(() {
    platformFFI.ffiBind = bind = _FakeBind();
    gFFI.userModel.userName.value = '';
    qrdNav.value = QrdNav.home;
  });

  Future<void> show(WidgetTester t, Widget child, {double width = 700}) =>
      t.pumpWidget(MaterialApp(
          home: Scaffold(
              body: Center(child: SizedBox(width: width, child: child)))));

  group('recent connections', () {
    final peer = Peer.fromJson(
        {'id': '100000002', 'hostname': 'laptop', 'platform': 'Windows'});
    ServerPeer own({bool wakeable = false}) => ServerPeer(
        id: '100000002',
        // As old as the list is: the answer of the page itself counts.
        online: true,
        ip: '',
        lastRegMs: 3 * 3600 * 1000,
        hostname: 'laptop',
        platform: 'Windows',
        macs: const ['02:00:00:00:00:01'],
        wakeable: wakeable);

    Future<void> row(WidgetTester t, bool? online, {ServerPeer? own}) {
      gFFI.userModel.userName.value = own == null ? '' : 'me';
      return show(t, QrdRecentRow(peer: peer, online: online, own: own));
    }

    void says(String button, String state) {
      expect(find.widgetWithText(OutlinedButton, button), findsOneWidget);
      expect(find.byType(OutlinedButton), findsOneWidget);
      expect(find.byType(QrdDeviceMenuButton), findsOneWidget);
      expect(find.textContaining(state, findRichText: true), findsOneWidget);
    }

    testWidgets('online', (t) async {
      await row(t, true, own: own(wakeable: true));
      says('Connect', 'Online');
    });
    testWidgets('offline, own and can be woken', (t) async {
      await row(t, false, own: own(wakeable: true));
      says('qrd_wake', 'online ${qrdAgo(3 * 3600 * 1000)}');
    });
    testWidgets('offline, own, cannot be woken', (t) async {
      await row(t, false, own: own());
      says('Connect', 'online ${qrdAgo(3 * 3600 * 1000)}');
    });
    testWidgets('unknown is not offline', (t) async {
      await row(t, null, own: own(wakeable: true));
      says('Connect', 'qrd_status_unknown');
    });
    testWidgets('signed out, or the device of somebody else', (t) async {
      await row(t, false);
      says('Connect', 'Offline');
    });
    testWidgets('the menu goes by the state shown here', (t) async {
      ServerPeer inMenu() =>
          t.widget<QrdDeviceMenuButton>(find.byType(QrdDeviceMenuButton)).peer;
      for (final (online, then) in [
        (true, true),
        (false, false),
        (null, true)
      ]) {
        await row(t, online, own: own());
        expect(inMenu().online, then);
        expect(
            t.widget<QrdDeviceMenuButton>(find.byType(QrdDeviceMenuButton)).own,
            true);
      }
      await row(t, true);
      expect(inMenu().displayName, 'laptop');
      expect(
          t.widget<QrdDeviceMenuButton>(find.byType(QrdDeviceMenuButton)).own,
          false);
    });
    testWidgets('a restart from its menu is seen and cancelled here',
        (t) async {
      void power(List<Map<String, dynamic>> states) =>
          qrdPower.take(jsonEncode(states));
      await row(t, true, own: own());
      final connect = FocusScope.of(
          t.element(find.widgetWithText(OutlinedButton, 'Connect')));
      final before = connect.focusedChild;
      power([
        {
          'id': '100000002',
          'restart': true,
          'phase': 'counting',
          'can_cancel': true,
          'accepted_at': 1767225600000,
          'until': 1767225630000
        }
      ]);
      await t.pump();
      expect(t.takeException(), null);
      expect(find.widgetWithText(TextButton, 'Cancel'), findsOneWidget);
      says('Connect', 'Online');
      // It does not take the keyboard away.
      expect(connect.focusedChild, before);
      // Another device's row, or that of somebody else's device, says nothing.
      await row(t, true);
      expect(find.byType(TextButton), findsNothing);
      power([]);
    });
    testWidgets('the screen reader hears which device', (t) async {
      final handle = t.ensureSemantics();
      await row(t, false, own: own(wakeable: true));
      expect(find.bySemanticsLabel('wake laptop'), findsOneWidget);
      expect(find.bySemanticsLabel('more for laptop'), findsOneWidget);
      await row(t, true);
      expect(find.bySemanticsLabel('connect to laptop'), findsOneWidget);
      handle.dispose();
    });
  });

  group('the last visit', () {
    test('only one that got in and is over', () {
      final v = qrdLastVisitOf([
        _visit(who: 'tried', authAt: null),
        _visit(who: 'here now', live: true, end: null),
        _visit(),
        _visit(who: 'older'),
      ])!;
      expect(v.who, 'Office PC');
      expect(v.length, const Duration(minutes: 42));
      expect(qrdLastVisitOf([_visit(authAt: null)]), null);
      expect(qrdLastVisitOf([]), null);
      expect(qrdLastVisitOf('nonsense'), null);
      expect(qrdLastVisitOf(['x', {}]), null);
    });
    test('without a name the ID, without an end no length', () {
      final v = qrdLastVisitOf([_visit(who: '', end: null)])!;
      expect(v.who, formatID('100000001'));
      expect(v.length, null);
      // The address of another server is not shown.
      final far = _visit(who: '')..['peer_id'] = '100000001@192.0.2.9:41116';
      expect(qrdLastVisitOf([far])!.who, formatID('100000001'));
    });
    test('in words', () {
      final start = DateTime(2026, 3, 1, 21, 10);
      String text(DateTime now, {int type = 0, String who = 'PC', int? min}) =>
          qrdLastVisitText(
              QrdLastVisit(
                  who: who,
                  type: type,
                  start: start,
                  length: min == null ? null : Duration(minutes: min)),
              now);
      expect(text(DateTime(2026, 3, 1, 23), min: 42),
          'last: PC, qrd_visit_remote 42 min, 21:10');
      expect(text(DateTime(2026, 3, 2, 0, 5), min: 62),
          'last: PC, qrd_visit_remote 1 h 2 min, yesterday 21:10');
      expect(text(DateTime(2026, 3, 9), type: 1),
          'last: PC, Transfer file, 03-01 21:10');
      expect(
          text(DateTime(2027), type: 1), 'last: PC, Transfer file, 2026-03-01');
      // A name cannot fill in the other places.
      expect(text(DateTime(2026, 3, 9), who: '{when}{what}', type: 4),
          'last: {when}{what}, Terminal, 03-01 21:10');
    });

    late ValueNotifier<bool> seen;
    late ValueNotifier<int> idChanged;
    var id = '';
    setUp(() {
      seen = ValueNotifier(true);
      idChanged = ValueNotifier(0);
      id = '100000009';
    });
    Widget line() =>
        QrdLastVisitLine(selfId: () => id, idChanged: idChanged, seen: seen);
    Finder shown() => find.textContaining('last: Office PC');
    Future<void> answer(WidgetTester t) async {
      bind.answer!.complete(jsonEncode({
        'status': 200,
        'body': {
          'items': [_visit()]
        }
      }));
      await t.pump();
      await t.pump();
    }

    testWidgets('nobody signed in: neither a line nor a question', (t) async {
      await show(t, line());
      await t.pump(const Duration(minutes: 11));
      expect(bind.asked, isEmpty);
      expect(find.byType(Text), findsNothing);
    });
    testWidgets('signed in: a line without the address', (t) async {
      gFFI.userModel.userName.value = 'me';
      await show(t, line());
      expect(bind.asked.single, contains('device=100000009'));
      await answer(t);
      expect(shown(), findsOneWidget);
      expect(find.textContaining('192.0.2.7'), findsNothing);
      // Signing out takes it away at once.
      gFFI.userModel.userName.value = '';
      await t.pump();
      expect(shown(), findsNothing);
    });
    testWidgets('an answer for the account before is dropped', (t) async {
      gFFI.userModel.userName.value = 'me';
      await show(t, line());
      final late = bind.answer!;
      gFFI.userModel.userName.value = 'other';
      await t.pump();
      expect(bind.asked.length, 2);
      late.complete(jsonEncode({
        'status': 200,
        'body': {
          'items': [_visit()]
        }
      }));
      await t.pump();
      expect(shown(), findsNothing);
    });
    testWidgets('it asks once the ID is there', (t) async {
      gFFI.userModel.userName.value = 'me';
      id = '';
      await show(t, line());
      await t.pump(const Duration(seconds: 1));
      expect(bind.asked, isEmpty);
      id = '100000009';
      idChanged.value++;
      expect(bind.asked.single, contains('device=100000009'));
    });
    testWidgets('it does not ask while the window is out of sight', (t) async {
      gFFI.userModel.userName.value = 'me';
      seen.value = false;
      await show(t, line());
      await t.pump(const Duration(minutes: 11));
      expect(bind.asked, isEmpty);
      seen.value = true;
      expect(bind.asked.length, 1);
    });
    testWidgets('it does not ask on every visit of the page', (t) async {
      gFFI.userModel.userName.value = 'me';
      await show(t, line());
      await answer(t);
      for (final n in [QrdNav.devices, QrdNav.home, QrdNav.lan, QrdNav.home]) {
        qrdNav.value = n;
        await t.pump();
      }
      expect(bind.asked.length, 1);
    });
  });

  testWidgets('a window out of sight is not seen', (t) async {
    final mac = QrdWindowSeen(mac: true);
    for (final v in [false, true]) {
      QrdWindowLifecycle.facts.value =
          QrdWindowFacts(visible: v, active: false);
      expect(mac.value, v);
    }
    mac.dispose();
    QrdWindowLifecycle.facts.value = null;

    final seen = QrdWindowSeen(mac: false);
    expect(seen.value, true);
    for (final (away, back) in [('minimize', 'restore'), ('hide', 'show')]) {
      seen.onWindowEvent(away);
      seen.onWindowEvent('blur');
      expect(seen.value, false);
      seen.onWindowEvent(back);
      expect(seen.value, true);
    }
    seen.dispose();
  });

  group('the permission card', () {
    late int missing, looks, done;
    late bool visible;
    late ValueNotifier<int> wake;

    Future<void> card(WidgetTester t) {
      missing = 2;
      looks = done = 0;
      visible = true;
      wake = ValueNotifier(0);
      return show(
          t,
          QrdMacPermissionCard(
            missing: () {
              looks++;
              return missing;
            },
            shown: () => visible,
            wake: wake,
            onComplete: () => done++,
            card: (_) => const Text('card'),
          ));
    }

    testWidgets('goes two seconds after the last one is granted', (t) async {
      await card(t);
      expect(find.text('card'), findsOneWidget);
      missing = 1;
      await t.pump(kQrdPermissionEvery);
      expect(find.text('card'), findsOneWidget);
      missing = 0;
      await t.pump(kQrdPermissionEvery);
      expect(find.text('card'), findsNothing);
      expect(done, 1);
      // Nothing left to look for.
      final n = looks;
      await t.pump(const Duration(minutes: 1));
      expect(looks, n);
    });
    testWidgets('stops while the page is away, and looks at once when back',
        (t) async {
      await card(t);
      visible = false;
      wake.value++;
      final n = looks;
      await t.pump(const Duration(minutes: 1));
      expect(looks, n);
      missing = 0;
      visible = true;
      wake.value++;
      await t.pump();
      expect(find.text('card'), findsNothing);
      expect(looks, n + 1);
    });
    testWidgets('stops with the page', (t) async {
      await card(t);
      await t.pumpWidget(const SizedBox.shrink());
      final n = looks;
      await t.pump(const Duration(minutes: 1));
      expect(looks, n);
    });
  });
}
