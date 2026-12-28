// Restart and shutdown of other devices: states, steps, both views, dialog.
import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common/qrd/qrd_power.dart';
import 'package:flutter_hbb/common/widgets/qrd_power_dialog.dart';
import 'package:flutter_hbb/common/widgets/qrd_power_progress.dart';
import 'package:flutter_hbb/consts.dart';
import 'package:flutter_hbb/desktop/pages/qrd_power_notice.dart';
import 'package:flutter_test/flutter_test.dart';

const t0 = 1767225600000;

/// The longest texts there are, for the room they take.
String tr(String key) => switch (key) {
      'qrd_power_accepted_in' => 'Accepted, in {} s',
      'qrd_power_gave_up' => 'Not back online after 10 minutes',
      'qrd_power_offline' => 'Offline, waiting for it to come back',
      'qrd_power_blind' =>
        "Cannot get the status; check this computer's network",
      'qrd_power_refused' => 'Not allowed: {}',
      'qrd_power_failed' => 'Failed: {}',
      'qrd_power_hidden_restart' => '{} restarting',
      _ => key,
    };

Map<String, dynamic> state(String id, String phase,
        {bool restart = true, Map<String, dynamic> more = const {}}) =>
    {
      'id': id,
      'restart': restart,
      'phase': phase,
      'accepted_at': t0,
      ...more,
    };

class Fake {
  final sent = <Map<String, dynamic>>[];
  int now = t0 + 72000;
  String last = '[]';
  late final QrdPowerModel model = QrdPowerModel(
      read: () async => last,
      send: (s) => sent.add(jsonDecode(s)),
      now: () => DateTime.fromMillisecondsSinceEpoch(now));

  void take(List<Map<String, dynamic>> states) =>
      model.take(last = jsonEncode(states));
}

Widget page(Widget child, double width) => MaterialApp(
    home: Scaffold(
        body: Align(
            alignment: Alignment.topLeft,
            child: SizedBox(width: width, child: child))));

/// Every state there is.
final all = <Map<String, dynamic>>[
  for (final restart in [true, false]) ...[
    state('1', 'counting',
        restart: restart, more: {'until': t0 + 80000, 'can_cancel': true}),
    for (final cancel in ['asked', 'unconfirmed', 'too_late'])
      state('1', 'running', restart: restart, more: {'cancel': cancel}),
    state('1', 'running',
        restart: restart, more: {'unknown': true, 'can_cancel': true}),
    state('1', 'running', restart: restart),
    state('1', 'running', restart: restart, more: {'unknown': true}),
    state('1', 'running', restart: restart, more: {'blind': true}),
    state('1', 'gave_up', restart: restart, more: {'ended_at': t0 + 600000}),
    state('1', 'cancelled', restart: restart, more: {'ended_at': t0 + 5000}),
    state('1', 'failed',
        restart: restart, more: {'error': 'system', 'ended_at': t0 + 5000}),
    state('1', 'refused',
        restart: restart, more: {'error': 'in_progress', 'ended_at': t0 + 5}),
  ],
  state('1', 'offline', more: {'offline_at': t0 + 31000}),
  state('1', 'offline', more: {'offline_at': t0 + 31000, 'blind': true}),
  state('1', 'back', more: {'offline_at': t0 + 31000, 'ended_at': t0 + 70000}),
  state('1', 'back', more: {'ended_at': t0 + 70000}),
  state('1', 'back_unsure',
      more: {'offline_at': t0 + 31000, 'ended_at': t0 + 70000}),
  state('1', 'off',
      restart: false, more: {'offline_at': t0 + 31000, 'ended_at': t0 + 31000}),
];

void main() {
  group('states', () {
    test('every phase of Rust is known', () {
      for (final s in all) {
        expect(QrdPowerState.fromJson(s), isNotNull, reason: '$s');
      }
      expect(QrdPowerState.fromJson(state('1', 'new_one')), isNull);
      expect(QrdPowerPhase.offline.isEnd, isFalse);
      expect(QrdPowerPhase.back.isEnd, isTrue);
    });
    test('what cannot be seen is never called offline or shut down', () {
      for (final restart in [true, false]) {
        final s = QrdPowerState.fromJson(
            state('1', 'running', restart: restart, more: {'blind': true}))!;
        expect(s.sentence((k) => k), 'qrd_power_blind');
        expect(s.stepsDone, 1);
      }
      final s = QrdPowerState.fromJson(
          state('1', 'running', more: {'unknown': true}))!;
      expect(s.stepsDone, 0);
    });
    test('what was found out here is not put on the device', () {
      String sentence(String error, bool here) =>
          QrdPowerState.fromJson(state('1', 'refused',
                  more: {'error': error, 'error_here': here}))!
              .sentence(tr);
      for (final error in ['key_changed', 'stale_boot', 'not_same_account']) {
        expect(sentence(error, true), 'qrd_power_err_$error');
        expect(sentence(error, false), 'Not allowed: qrd_power_err_$error');
      }
    });
    test('the menu says that the device must be updated', () {
      item(int build, bool inProgress) => qrdPowerItem('Restart',
          build: build, inProgress: inProgress, t: (k) => k);
      expect(item(81, false),
          (text: 'Restart (qrd_power_err_too_old)', enabled: false));
      expect(item(82, false), (text: 'Restart', enabled: true));
      expect(item(0, false), (text: 'Restart', enabled: true));
      expect(item(82, true), (text: 'Restart', enabled: false));
    });
    test('steps, times and errors', () {
      final s = QrdPowerState.fromJson(
          state('1', 'counting', more: {'until': t0 + 30000}))!;
      expect(s.text(tr, t0 + 500), 'Accepted, in 30 s');
      expect(s.text(tr, t0 + 40000), 'Accepted, in 0 s');
      // No seconds for the screen reader.
      expect(s.sentence(tr), 'qrd_power_accepted');
      expect(qrdPowerClock(const Duration(seconds: 72)), '1:12');
      expect(qrdPowerError('two_factor', (k) => k), 'qrd_power_err_two_factor');
      expect(qrdPowerError('Your ID is blocked by the peer', (k) => k),
          'Your ID is blocked by the peer');
      expect([0, 81, 82].map(qrdPowerTooOld), [false, true, false]);
    });
  });

  group('model', () {
    test('several devices do not touch each other', () {
      final f = Fake();
      f.take([state('1', 'running'), state('2', 'counting')]);
      f.model.cancel('2');
      expect(f.sent.last, {'id': '2', 'cmd': 'cancel'});
      f.model.dismiss('2');
      expect(f.model.shown('1')?.phase, QrdPowerPhase.running);
      expect(f.model.shown('2'), isNull);
      f.model.dispose();
    });
    test('before it is accepted the page shows nothing', () {
      final f = Fake();
      f.take([
        {...state('1', 'asking'), 'accepted_at': 0}
      ]);
      expect(f.model.shown('1'), isNull);
      expect(f.model.of('1'), isNotNull);
      f.model.dispose();
    });
    test('a device that is followed keeps its place', () {
      final f = Fake();
      f.model.query('1', restart: true, online: true);
      expect(f.model.onlineForOrder('1', false), false);
      f.take([
        state('1', 'offline', more: {'offline_at': t0})
      ]);
      expect(f.model.onlineForOrder('1', false), true);
      expect(f.model.onlineForOrder('2', false), false);
      f.model.dismiss('1');
      expect(f.model.onlineForOrder('1', false), false);
      f.model.dispose();
    });
    test('a completed one goes after ten minutes, the others stay', () {
      final f = Fake();
      const done = {'ended_at': t0};
      final list = [
        state('1', 'back', more: done),
        state('2', 'gave_up', more: done),
        state('3', 'failed', more: done),
        state('4', 'back_unsure', more: done),
      ];
      f.take(list);
      expect(f.model.all.length, 4);
      f.now = t0 + 11 * 60000;
      f.take(list);
      expect(f.model.all.map((s) => s.id), ['2', '3', '4']);
      expect(f.sent.single, {'id': '1', 'cmd': 'dismiss'});
      f.model.dispose();
    });
    test('trouble and offline are told once', () {
      final f = Fake();
      final told = <String>[];
      f.model.onTrouble = (s) => told.add('trouble ${s.phase.name}');
      f.model.onOffline = (s) => told.add('offline');
      f.take([state('1', 'offline')]);
      f.take([
        state('1', 'offline', more: {'blind': true})
      ]);
      f.take([state('1', 'gave_up')]);
      f.take([
        state('1', 'gave_up', more: {'ended_at': 1})
      ]);
      expect(told, ['offline', 'trouble gaveUp']);
      // A cancel that did not work out, in the same phase.
      told.clear();
      f.model.onTrouble = (s) => told.add(s.cancel.name);
      for (final c in ['no', 'asked', 'unconfirmed', 'unconfirmed']) {
        f.take([
          state('2', 'running', more: {'cancel': c})
        ]);
      }
      expect(told, ['unconfirmed']);
      f.model.dispose();
    });
    test('"cancelled" is only said when the device said so', () {
      String said(String phase, String cancel, {bool restart = true}) =>
          QrdPowerState.fromJson(state('1', phase,
                  restart: restart,
                  more: {'cancel': cancel, 'until': t0 + 9000}))!
              .text((k) => k, t0);
      expect(said('counting', 'asked'), 'qrd_power_cancelling');
      expect(said('running', 'asked'), 'qrd_power_cancelling');
      expect(said('running', 'unconfirmed'), 'qrd_power_cancel_unconfirmed');
      expect(said('running', 'unconfirmed', restart: false),
          'qrd_power_cancel_unconfirmed_off');
      expect(said('running', 'too_late'), 'qrd_power_cancel_too_late');
      expect(said('offline', 'too_late'), 'qrd_power_offline');
      expect(said('cancelled', 'no'), 'qrd_power_cancelled');
    });
    testWidgets('a failure that stays is not asked about all the time',
        (tester) async {
      var reads = 0;
      var phase = 'running';
      final model = QrdPowerModel(
          read: () async {
            reads++;
            return jsonEncode([state('1', phase)]);
          },
          send: (_) {});
      model.query('1', restart: true, online: true);
      await tester.pump(const Duration(seconds: 5));
      expect(reads, greaterThan(8));
      phase = 'failed';
      await tester.pump(const Duration(seconds: 1));
      reads = 0;
      await tester.pump(const Duration(seconds: 20));
      expect(reads, 4);
      // "Shut down" is taken back when it is seen online.
      phase = 'running';
      await tester.pump(const Duration(seconds: 5));
      expect(model.shown('1')?.phase, QrdPowerPhase.running);
      model.dispose();
    });
    test('a second request waits for the first', () {
      final f = Fake();
      f.take([state('1', 'running')]);
      f.model.query('1', restart: false, online: true);
      expect(f.sent, isEmpty);
      f.model.dispose();
    });
  });

  group('progress', () {
    for (final card in [true, false]) {
      // A list in the narrowest window, a card in its narrowest column.
      for (final width in card ? [240.0, 400.0] : [420.0, 900.0]) {
        testWidgets('every state fits, card: $card, $width', (tester) async {
          for (final s in all) {
            final f = Fake()..take([s]);
            await tester.pumpWidget(page(
                QrdPowerProgress(
                    key: UniqueKey(),
                    model: f.model,
                    id: '1',
                    card: card,
                    tr: tr),
                width));
            expect(tester.takeException(), isNull, reason: '$s');
            expect(find.byType(Icon), findsWidgets);
            final parsed = QrdPowerState.fromJson(s)!;
            final button = switch (parsed.phase) {
              _ when s['can_cancel'] == true || s['cancel'] == 'asked' =>
                'Cancel',
              QrdPowerPhase.gaveUp => 'qrd_power_again',
              _ when parsed.phase.isEnd => 'Close',
              _ => 'qrd_power_stop_watching',
            };
            expect(find.text(button), findsOneWidget, reason: '$s');
            f.model.dispose();
          }
        });
      }
    }

    testWidgets('eight devices at once in the narrowest list', (tester) async {
      final f = Fake()
        ..take([
          for (var i = 0; i < 8; i++) {...all[i], 'id': '$i'}
        ]);
      await tester.pumpWidget(page(
          SingleChildScrollView(
              child: Column(children: [
            for (var i = 0; i < 8; i++)
              QrdPowerProgress(model: f.model, id: '$i', card: false, tr: tr)
          ])),
          420));
      expect(tester.takeException(), isNull);
      f.model.dispose();
    });

    testWidgets('the buttons do what they say', (tester) async {
      final f = Fake()..take([state('1', 'gave_up')]);
      await tester.pumpWidget(page(
          QrdPowerProgress(model: f.model, id: '1', card: false, tr: tr), 900));
      await tester.tap(find.text('qrd_power_again'));
      expect(f.sent.last, {'id': '1', 'cmd': 'again'});
      await tester.tap(find.byIcon(Icons.close));
      await tester.pump();
      expect(f.sent.last, {'id': '1', 'cmd': 'dismiss'});
      expect(find.byType(Icon), findsNothing);
      f.model.dispose();
    });

    testWidgets('hidden by the search, the header says so', (tester) async {
      final f = Fake()..take([state('1', 'running'), state('2', 'back')]);
      var tapped = false;
      Widget header(bool visible) => page(
          QrdPowerHidden(
              model: f.model,
              isVisible: (_) => visible,
              onTap: () => tapped = true,
              tr: tr),
          600);
      await tester.pumpWidget(header(true));
      expect(find.byType(Text), findsNothing);
      await tester.pumpWidget(header(false));
      await tester.tap(find.text('1 restarting'));
      expect(tapped, isTrue);
      f.model.dispose();
    });

    testWidgets('it can be cancelled when nothing is known of it',
        (tester) async {
      final f = Fake()
        ..take([
          state('1', 'running', more: {'unknown': true, 'can_cancel': true})
        ]);
      await tester.pumpWidget(page(
          QrdPowerProgress(model: f.model, id: '1', card: false, tr: tr), 900));
      await tester.tap(find.text('Cancel'));
      expect(f.sent.single, {'id': '1', 'cmd': 'cancel'});
      // Asked for already: nothing to click, and it does not say "cancelled".
      f.take([
        state('1', 'running', more: {'cancel': 'asked'})
      ]);
      await tester.pump();
      expect(find.text('qrd_power_cancelling'), findsOneWidget);
      expect(
          tester.widget<TextButton>(find.byType(TextButton)).onPressed, isNull);
      f.model.dispose();
    });
  });

  group('dialog', () {
    Map<String, dynamic> asking(Map<String, dynamic> info,
            {bool restart = true, String error = ''}) =>
        {
          ...state('1', 'asking', restart: restart),
          'accepted_at': 0,
          'error': error,
          'info': {
            'sessions': 0,
            'idle_secs': 4000,
            'logged_in': true,
            'disk_encrypted': false,
            'safe_restart': false,
            'can_wake': null,
            ...info
          }
        };

    Future<(Fake, List<bool>)> open(WidgetTester tester,
        {bool restart = true,
        String platform = 'Windows',
        Listenable? closing}) async {
      final f = Fake();
      final closed = <bool>[];
      await tester.pumpWidget(page(
          QrdPowerDialog(
              model: f.model,
              id: '1',
              name: 'Study',
              platform: platform,
              restart: restart,
              wakePath: true,
              closing: closing,
              close: () => closed.add(true),
              tr: (k) => k),
          800));
      expect(find.text('qrd_power_asking'), findsOneWidget);
      return (f, closed);
    }

    bool enabled(WidgetTester tester, String text) =>
        tester
            .widget<ElevatedButton>(find.widgetWithText(ElevatedButton, text))
            .onPressed !=
        null;

    testWidgets('a restart takes one click', (tester) async {
      final (f, closed) = await open(tester);
      expect(enabled(tester, 'qrd_power_restart'), isFalse);
      f.take([asking({})]);
      await tester.pump();
      expect(find.text('qrd_power_unsaved'), findsOneWidget);
      await tester
          .tap(find.widgetWithText(ElevatedButton, 'qrd_power_restart'));
      expect(f.sent.last['cmd'], 'order');
      expect(f.sent.last['force'], false);
      expect(f.sent.last['password'], '');
      f.take([state('1', 'counting')]);
      await tester.pump();
      expect(closed, [true]);
      f.model.dispose();
    });

    testWidgets('a shutdown takes two, three seconds apart', (tester) async {
      final (f, _) = await open(tester, restart: false);
      f.take([asking({}, restart: false)]);
      await tester.pump();
      await tester
          .tap(find.widgetWithText(ElevatedButton, 'qrd_power_shutdown'));
      await tester.pump();
      expect(f.sent, isEmpty);
      expect(enabled(tester, 'qrd_power_shutdown_anyway'), isFalse);
      await tester.pump(const Duration(milliseconds: 2900));
      expect(enabled(tester, 'qrd_power_shutdown_anyway'), isFalse);
      await tester.pump(const Duration(milliseconds: 200));
      await tester.tap(
          find.widgetWithText(ElevatedButton, 'qrd_power_shutdown_anyway'));
      expect(f.sent.single['cmd'], 'order');
      f.model.dispose();
    });

    testWidgets('Enter on a shutdown does not shut down', (tester) async {
      final (f, closed) = await open(tester, restart: false);
      f.take([asking({}, restart: false)]);
      await tester.pump();
      final cancel = find.widgetWithText(OutlinedButton, 'Cancel');
      expect(tester.widget<OutlinedButton>(cancel).autofocus, isTrue);
      await tester.tap(cancel);
      expect(closed, [true]);
      expect(f.sent.single, {'id': '1', 'cmd': 'dismiss'});
      f.model.dispose();
    });

    testWidgets('in use: asked again, then forced', (tester) async {
      final (f, _) = await open(tester);
      f.take([
        asking({'idle_secs': 10, 'sessions': 1})
      ]);
      await tester.pump();
      expect(find.text('qrd_power_in_use'), findsOneWidget);
      expect(find.text('qrd_power_in_session'), findsOneWidget);
      await tester
          .tap(find.widgetWithText(ElevatedButton, 'qrd_power_restart'));
      f.take([
        asking({'idle_secs': 10}, error: 'busy_user')
      ]);
      await tester.pump();
      await tester
          .tap(find.widgetWithText(ElevatedButton, 'qrd_power_restart_anyway'));
      expect(f.sent.map((s) => s['force']), [false, true]);
      f.model.dispose();
    });

    testWidgets('FileVault: safe by default, with the login data',
        (tester) async {
      final (f, _) = await open(tester, platform: kPeerPlatformMacOS);
      f.take([
        asking({'disk_encrypted': true, 'safe_restart': true})
      ]);
      await tester.pump();
      final yes = find.widgetWithText(ElevatedButton, 'qrd_power_restart');
      await tester.tap(yes);
      await tester.pump();
      expect(f.sent, isEmpty);
      expect(find.text('qrd_restart_empty_password'), findsOneWidget);
      await tester.enterText(find.byType(TextField).first, 'user');
      await tester.enterText(find.byType(TextField).last, 'secret');
      await tester.ensureVisible(yes);
      await tester.tap(yes);
      expect(f.sent.single['password'], 'secret');
      f.model.dispose();
    });

    testWidgets('whatever ends it before the answer takes it back',
        (tester) async {
      for (final how in ['button', 'window', 'page']) {
        for (final sent in [false, true]) {
          final window = ValueNotifier(0);
          await tester.pumpWidget(const SizedBox());
          final (f, closed) = await open(tester, closing: window);
          f.take([asking({})]);
          await tester.pump();
          if (sent) {
            await tester
                .tap(find.widgetWithText(ElevatedButton, 'qrd_power_restart'));
            await tester.pump();
          }
          switch (how) {
            case 'button':
              await tester.tap(find.widgetWithText(OutlinedButton, 'Cancel'));
            case 'window':
              window.value++;
              // Closed twice, as when it is hidden and then quits.
              window.value++;
          }
          await tester.pumpWidget(const SizedBox());
          expect(f.sent.map((s) => s['cmd']), [if (sent) 'order', 'dismiss'],
              reason: how);
          expect(closed.length, how == 'page' ? 0 : 1);
          f.model.dispose();
        }
      }
    });

    testWidgets('a device that cannot tell who is there', (tester) async {
      final (f, _) = await open(tester);
      f.take([
        asking({'idle_secs': null})
      ]);
      await tester.pump();
      expect(find.text('qrd_power_maybe_in_use'), findsOneWidget);
      f.model.dispose();
    });

    testWidgets('a changed key is said as it is', (tester) async {
      final (f, _) = await open(tester);
      f.take([
        {
          ...state('1', 'refused'),
          'accepted_at': 0,
          'error': 'key_changed',
          'error_here': true
        }
      ]);
      await tester.pump();
      expect(find.text('qrd_power_err_key_changed'), findsOneWidget);
      expect(find.textContaining('Not allowed'), findsNothing);
      f.model.dispose();
    });

    testWidgets('refused before anything was asked', (tester) async {
      final (f, _) = await open(tester);
      f.take([
        {
          ...state('1', 'refused'),
          'accepted_at': 0,
          'error': 'too_old',
          'error_here': true
        }
      ]);
      await tester.pump();
      expect(find.byType(ElevatedButton), findsNothing);
      expect(find.text('Close'), findsOneWidget);
      f.model.dispose();
    });

    test('what is said about starting it again is no promise', () {
      String key(String p, bool? can, bool path) =>
          qrdPowerWakeKey(platform: p, canWake: can, wakePath: path);
      expect(key(kPeerPlatformMacOS, true, true), 'qrd_power_wake_mac');
      expect(key('Windows', true, true), 'qrd_power_wake_maybe');
      expect(key('Windows', true, false), 'qrd_power_wake_no');
      expect(key('Linux', null, true), 'qrd_power_wake_no');
    });
  });

  group('at the computer itself', () {
    test('the notice', () {
      expect(QrdPowerNotice.parse(''), isNull);
      expect(QrdPowerNotice.parse('{'), isNull);
      final n = QrdPowerNotice.parse(
          '{"restart":true,"name":"","id":"100200300","until_ms":$t0}')!;
      expect(n.device, '100200300');
      final at = DateTime.fromMillisecondsSinceEpoch(t0 - 1500);
      expect(n.secondsLeft(at), 2);
      expect(n.secondsLeft(at.add(const Duration(minutes: 1))), 0);
    });
    test('the switch', () {
      expect(QrdPowerSwitch.parse(''), isNull);
      final s = QrdPowerSwitch.parse(
          '{"on":false,"supported":true,"error":"remote_session"}')!;
      expect((s.on, s.supported), (false, true));
      expect(s.errorKey, 'qrd_power_switch_in_session');
    });
    group('the open settings page', () {
      String answer(bool on, [String error = '']) =>
          jsonEncode({'on': on, 'supported': true, 'error': error});
      test('follows a change made elsewhere', () async {
        var stored = false;
        final asked = <String>[];
        final m = QrdPowerSwitchModel((to) async {
          asked.add(to);
          return to == ':?' ? (stored ? 'Y' : 'N') : answer(stored);
        });
        await m.look();
        expect(m.state!.on, false);
        stored = true;
        await m.look();
        expect(m.state!.on, true);
        await m.look();
        expect(asked, ['', ':?', '', ':?']);
        m.dispose();
      });
      test('never puts an older answer over the click', () async {
        final old = Completer<String>();
        final m = QrdPowerSwitchModel(
            (to) => to == '' ? old.future : Future.value(answer(true)));
        final looking = m.look();
        await m.set(true);
        expect(m.state!.on, true);
        old.complete(answer(false));
        await looking;
        expect(m.state!.on, true);
        m.dispose();
      });
      test('keeps the reason of a change that failed', () async {
        final m = QrdPowerSwitchModel((to) async => switch (to) {
              ':?' => 'N',
              ':Y' => answer(false, 'remote_session'),
              _ => answer(false),
            });
        await m.look();
        await m.set(true);
        await m.look();
        expect(m.state!.errorKey, 'qrd_power_switch_in_session');
        m.dispose();
      });
      test('an answer after the page was closed', () async {
        final late = Completer<String>();
        final m = QrdPowerSwitchModel((_) => late.future);
        final looking = m.look();
        m.dispose();
        late.complete(answer(true));
        await looking;
      });
    });
  });
}
