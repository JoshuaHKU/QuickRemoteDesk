import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/common/qrd/qrd_api.dart';
import 'package:flutter_hbb/common/widgets/qrd_connect_failed.dart';
import 'package:flutter_hbb/common/widgets/qrd_features.dart';
import 'package:flutter_hbb/generated_bridge.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:flutter_hbb/models/server_peers_model.dart';
import 'package:flutter_test/flutter_test.dart';

ServerPeer _peer(String id,
        {bool online = false,
        bool wakeable = false,
        String ip = '',
        List<String> macs = const ['02:00:00:00:00:01'],
        List<String> subnets = const []}) =>
    ServerPeer(
        id: id,
        online: online,
        ip: ip,
        lastRegMs: 1,
        hostname: 'host-$id',
        platform: 'Windows',
        macs: macs,
        subnets: subnets,
        wakeable: wakeable);

/// Texts stay keys, but for the title's place for the name.
class _FakeBind implements RustdeskImpl {
  var alias = '';
  var roster = '{"error":"not logged in"}';
  var routes = '0';
  var token = '';

  /// Holds back the answer to sending the packet.
  Completer<String>? sending;

  @override
  dynamic noSuchMethod(Invocation i) {
    final a = i.namedArguments;
    switch (i.memberName) {
      case #translate:
        return a[#name] == 'qrd_cf_title' ? 'Cannot reach "{name}"' : a[#name];
      case #mainGetLocalOption:
        return a[#key] == 'access_token' ? token : '';
      case #mainGetPeerOptionSync:
        return alias;
      case #mainGetCommon:
        final k = a[#key] as String;
        if (k == 'server-peers') return Future.value(roster);
        if (k.startsWith('qrd-wake-local:')) {
          return k.contains('"dry":false') && sending != null
              ? sending!.future
              : Future.value(routes);
        }
    }
    return super.noSuchMethod(i);
  }
}

void main() {
  test('the words of the protocol', () {
    // Doc 70 §3.3, and what older servers and the client itself say.
    expect(
        qrdConnectFailOf(
            'The device did not answer. It may be asleep or offline.'),
        QrdConnectFail.silent);
    expect(
        qrdConnectFailOf(
            'The device is registered but did not answer. It may be busy; '
            'if this goes on, treat it as offline.'),
        QrdConnectFail.registered);
    expect(
        qrdConnectFailOf('Remote desktop is offline'), QrdConnectFail.offline);
    expect(qrdConnectFailOf('Failed to connect via rendezvous server'),
        QrdConnectFail.server);
    for (final t in ['', 'Key mismatch', 'ID does not exist', 'offline']) {
      expect(qrdConnectFailOf(t), null, reason: t);
    }
    // As it comes from Rust: `qrd_words_the_session_window_gets` in client.rs
    // says that this one gets the suffix and the others above do not.
    expect(
        qrdConnectFailOf(
            'Failed to connect via rendezvous server: Please try later'),
        QrdConnectFail.server);
    expect(
        qrdDeviceAway(
            'Failed to connect via rendezvous server: Please try later'),
        false);
    for (final t in [
      'Failed to connect via relay server: x: Please try later',
      'Failed to make direct connection to remote desktop: Please try later',
      'Failed to connect via rendezvous server: x',
      ': Please try later',
    ]) {
      expect(qrdConnectFailOf(t), null, reason: t);
    }
    expect(
        [kQrdNoAnswerSilent, kQrdNoAnswerRegistered, kQrdOffline]
            .every(qrdDeviceAway),
        true);
    expect(qrdDeviceAway(kQrdNoServer), false);
    // A session that was connected retries for a while: this computer may have
    // just woken up. Then the dialog.
    const noServer = '$kQrdNoServer$kQrdTryLater';
    expect(qrdMayPass(noServer), true);
    expect(qrdMayPass(kQrdNoAnswerSilent), true);
    expect(qrdMayPass('Key mismatch'), false);
    expect(
        [true, false].map((retry) => qrdFailRoute(qrdConnectFailOf(noServer),
            unlocking: false,
            shown: false,
            starting: false,
            retry: retry,
            once: false)),
        [QrdFailRoute.box, QrdFailRoute.dialog]);
    expect(qrdDeviceAway('Key mismatch'), false);
  });

  test('the offer of the LAN says why in the language of the user', () {
    String tr(String s) => s == kQrdNoAnswerSilent ? 'keine {Antwort}' : s;
    expect(qrdLanOfferText('qrd_lan_offer_text {$kQrdNoAnswerSilent}', tr),
        'qrd_lan_offer_text {keine Antwort}');
    expect(qrdLanOfferText('qrd_lan_offer_text {Timeout}', tr),
        'qrd_lan_offer_text {Timeout}');
    expect(qrdLanOfferText('no braces', tr), 'no braces');
  });

  test('reason, next step and button', () {
    (String, String, bool) v(QrdConnectFail f, bool wake) {
      final v = qrdConnectFailView(f, canWake: wake);
      return (v.why, v.next, v.wake);
    }

    expect(v(QrdConnectFail.silent, true),
        ('qrd_cf_silent', 'qrd_cf_silent_wake', true));
    expect(v(QrdConnectFail.silent, false),
        ('qrd_cf_silent', 'qrd_cf_check', false));
    expect(v(QrdConnectFail.offline, true),
        ('qrd_cf_offline', 'qrd_cf_offline_wake', true));
    expect(v(QrdConnectFail.offline, false),
        ('qrd_cf_offline', 'qrd_cf_check', false));
    for (final wake in [true, false]) {
      expect(v(QrdConnectFail.registered, wake),
          ('qrd_cf_registered', 'qrd_cf_registered_next', false));
      expect(v(QrdConnectFail.server, wake),
          ('qrd_cf_server', 'qrd_cf_server_next', false));
    }
  });

  test('what a failed connection leads to', () {
    QrdFailRoute r(QrdConnectFail? f,
            {bool unlocking = false,
            bool shown = false,
            bool starting = false,
            bool retry = false,
            bool once = false}) =>
        qrdFailRoute(f,
            unlocking: unlocking,
            shown: shown,
            starting: starting,
            retry: retry,
            once: once);
    for (final f in QrdConnectFail.values) {
      expect(r(f), QrdFailRoute.dialog);
      expect(r(f, retry: true), QrdFailRoute.box);
      // A session that was connected before would retry by itself.
      expect(r(f, retry: true, starting: true), QrdFailRoute.starting);
      expect(r(f, starting: true), QrdFailRoute.starting);
      expect(r(f, retry: true, once: true), QrdFailRoute.dialog);
      for (final b in [true, false]) {
        expect(r(f, unlocking: true, starting: b, retry: b, once: b),
            QrdFailRoute.none);
      }
    }
    // Other words: the ordinary box, also for the one attempt after a wake.
    for (final retry in [true, false]) {
      expect(r(null, retry: retry, once: true), QrdFailRoute.box);
      expect(r(null, retry: retry, starting: true), QrdFailRoute.box);
    }
    // A late failure, whatever its words, leaves alone what is on the screen.
    for (final f in [null, ...QrdConnectFail.values]) {
      for (final retry in [true, false]) {
        expect(r(f, unlocking: true, retry: retry), QrdFailRoute.none);
        expect(r(f, shown: true, retry: retry), QrdFailRoute.none);
      }
    }
  });

  test('after the unlock box', () {
    bool up(
            {bool online = false,
            bool closed = false,
            bool tunnel = false,
            String? state = 'disconnected'}) =>
        qrdUnlockGivenUp(
            online: online, closed: closed, tunnel: tunnel, connState: state);
    expect(up(), true);
    expect(up(state: 'connecting'), true);
    expect(up(state: null), true);
    expect(up(state: 'connected'), false);
    expect(up(online: true), false);
    expect(up(closed: true), false);
    expect(up(tunnel: true), false);
  });

  test('who may be woken', () {
    const net = ['192.0.2.7/24'];
    bool may(QrdConnectFail f, ServerPeer? p,
            {List<ServerPeer> others = const [],
            int routes = 0,
            bool signedIn = true}) =>
        qrdMayWake(f,
            signedIn: signedIn,
            peer: p,
            roster: [if (p != null) p, ...others],
            localRoutes: routes);

    final offline = _peer('1', wakeable: true);
    expect(may(QrdConnectFail.offline, offline), true);
    expect(may(QrdConnectFail.silent, offline), true);
    expect(may(QrdConnectFail.registered, offline, routes: 1), false);
    expect(may(QrdConnectFail.server, offline, routes: 1), false);
    // Not signed in: only from here.
    expect(may(QrdConnectFail.offline, null, signedIn: false), false);
    expect(may(QrdConnectFail.offline, offline, signedIn: false), false);
    expect(may(QrdConnectFail.offline, null, routes: 1, signedIn: false), true);
    // Not a device of the account: never.
    expect(may(QrdConnectFail.offline, null, routes: 1), false);
    expect(may(QrdConnectFail.silent, null, routes: 1), false);
    expect(may(QrdConnectFail.offline, _peer('1')), false);
    expect(may(QrdConnectFail.offline, _peer('1'), routes: 1), true);

    // Just fell asleep: still listed as online, and not as wakeable.
    final asleep = _peer('1', online: true, ip: '198.51.100.1', subnets: net);
    final near = _peer('2', online: true, subnets: ['192.0.2.9/24']);
    expect(may(QrdConnectFail.silent, asleep), false);
    expect(may(QrdConnectFail.silent, asleep, others: [near]), true);
    expect(may(QrdConnectFail.offline, asleep, others: [near]), false);
    expect(
        may(QrdConnectFail.silent, asleep,
            others: [_peer('2', online: true, ip: '198.51.100.1')]),
        true);
    for (final other in [
      _peer('2', subnets: net), // offline itself
      _peer('2', online: true, subnets: ['192.0.3.9/24']),
      _peer('2', online: true, subnets: ['192.0.2.9/16', 'x', '1.2.3.999/8']),
      _peer('2', online: true),
    ]) {
      expect(may(QrdConnectFail.silent, asleep, others: [other]), false);
    }
    // Nothing to send to.
    final bare = _peer('1', online: true, macs: [], subnets: net);
    expect(may(QrdConnectFail.silent, bare, others: [near]), false);
  });

  test('asking the server to wake', () {
    bool here(int sent, ServerPeer? p, bool session) =>
        qrdWakeOnlyHere(sent: sent, peer: p, forSession: session);
    final asleep = _peer('1', online: true);
    // The roster is behind: the server decides.
    expect(here(1, asleep, true), false);
    expect(here(1, null, true), true);
    expect(here(0, null, true), false);
    // From the device list, as before.
    expect(here(1, asleep, false), true);
    expect(here(1, null, false), false);
    expect(here(1, _peer('1', wakeable: true), false), false);

    const online = QrdResult<dynamic>.failure('already_online');
    expect(qrdWakeErrorKey(online, forSession: true), 'qrd_cf_soon');
    expect(qrdWakeErrorKey(online, forSession: false), online.errorKey);
    const none = QrdResult<dynamic>.failure('no_proxy');
    expect(qrdWakeErrorKey(none, forSession: true), none.errorKey);
  });

  test('names from another device', () {
    expect(qrdFailName(['', ' \n', 'Office'], '1'), 'Office');
    expect(qrdFailName(['Of\nfice\u0007 \u202eexe'], '1'), 'Of fice exe');
    expect(qrdFailName(['\u202e\u0000'], '123'), '123');
    const unseen = '\u00ad\u061c\u180e\u3164\u115f\uffa0\u2800\u{e0041}';
    for (final c in unseen.runes.map(String.fromCharCode)) {
      expect(qrdFailName([c, ' $c$c'], '123'), '123', reason: '${c.runes}');
      expect(qrdFailName(['Of${c}fice'], '1'), 'Office');
    }
    expect(qrdFailName(['Büro 办公室 😀'], '1'), 'Büro 办公室 😀');
    final long = qrdFailName(['x' * 500], '1');
    expect(long.length, 41);
    expect(qrdFailName(['办公室' * 100], '1').length, 41);
  });

  group('dialog', () {
    late _FakeBind bind;
    final dm = OverlayDialogManager();
    final calls = <String>[];

    var open = false;

    Future<void> show(WidgetTester t, QrdConnectFail f) async {
      open = true;
      calls.clear();
      final key = OverlayKeyState();
      dm.setOverlayState(key);
      await t.pumpWidget(MaterialApp(
          home: Overlay(key: key.key, initialEntries: [
        OverlayEntry(builder: (_) => const SizedBox.expand())
      ])));
      showQrdConnectFailed(
          fail: f,
          id: '1',
          dialogManager: dm,
          onRetry: () => calls.add('retry'),
          onClose: () => calls.add('close'),
          onOnline: () => calls.add('online'),
          onSentHere: () => calls.add('here')).whenComplete(() => open = false);
      await t.pump(const Duration(milliseconds: 1));
      await t.pump(const Duration(milliseconds: 1));
    }

    setUp(() => platformFFI.ffiBind = bind = _FakeBind());

    testWidgets('no wake button for what cannot be woken', (t) async {
      await show(t, QrdConnectFail.silent);
      expect(find.text('Cannot reach "1"'), findsOneWidget);
      expect(find.text('qrd_cf_silent'), findsOneWidget);
      expect(find.text('qrd_cf_check'), findsOneWidget);
      expect(find.text('qrd_cf_wake'), findsNothing);
      await t.tap(find.text('Retry'));
      await t.tap(find.text('Close'));
      expect(calls, ['retry', 'close']);
      expect(open, true);
      dm.dismissAll();
      await t.pump(const Duration(milliseconds: 1));
      expect(open, false);
    });

    testWidgets('nothing opens on top of what replaced the dialog', (t) async {
      bind.routes = '1';
      final sending = bind.sending = Completer();
      await show(t, QrdConnectFail.offline);
      await t.tap(find.text('qrd_cf_wake'));
      await t.pump();
      // As the box to unlock the disk does.
      dm.dismissAll();
      dm.show((_, __, ___) => const CustomAlertDialog(content: Text('unlock')));
      sending.complete('1');
      await t.pump(const Duration(milliseconds: 1));
      await t.pump(const Duration(milliseconds: 1));
      expect(find.text('unlock'), findsOneWidget);
      expect(calls, isEmpty);
      dm.dismissAll();
      await t.pump(const Duration(milliseconds: 1));
    });

    testWidgets('named by the account, woken from here', (t) async {
      bind.routes = '1';
      await show(t, QrdConnectFail.offline);
      expect(find.text('qrd_cf_offline_wake'), findsOneWidget);
      expect(find.text('qrd_cf_wake'), findsOneWidget);
      dm.dismissAll();
      await t.pump(const Duration(milliseconds: 1));

      bind.token = 'x';
      // Not in the account: no button although it could be reached.
      bind.roster = '{"peers":[]}';
      await show(t, QrdConnectFail.offline);
      expect(find.text('qrd_cf_wake'), findsNothing);
      dm.dismissAll();
      await t.pump(const Duration(milliseconds: 1));

      bind.roster = '{"peers":[{"id":"1","hostname":"host-1","online":true}]}';
      await show(t, QrdConnectFail.registered);
      expect(find.text('Cannot reach "host-1"'), findsOneWidget);
      expect(find.text('qrd_cf_wake'), findsNothing);
      dm.dismissAll();
      await t.pump(const Duration(milliseconds: 1));
    });
  });
}
