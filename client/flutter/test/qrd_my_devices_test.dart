// My devices: search, order, primary actions, menu visibility and the
// "Other devices" filter.
import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/common/widgets/peers_view.dart';
import 'package:flutter_hbb/consts.dart';
import 'package:flutter_hbb/desktop/pages/home/my_devices_view.dart';
import 'package:flutter_hbb/desktop/pages/home/online_state.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:flutter_hbb/models/server_peers_model.dart';
import 'package:flutter_test/flutter_test.dart';

import 'qrd_fake_ffi.dart';

ServerPeer peer(String id,
        {bool online = false,
        String name = '',
        String host = '',
        String ip = '',
        String platform = 'Windows',
        String alias = '',
        List<String> macs = const [],
        bool wakeable = false}) =>
    ServerPeer(
        id: id,
        online: online,
        ip: ip,
        lastRegMs: 0,
        hostname: host,
        platform: platform,
        name: name,
        macs: macs,
        wakeable: wakeable,
        alias: alias);

void main() {
  group('roster JSON', () {
    test('parses wake fields, tolerates their absence', () {
      final p = ServerPeer.fromJson({
        'id': '123',
        'online': false,
        'macs': ['aa:bb:cc:dd:ee:ff'],
        'subnets': ['10.0.0.5/24'],
        'wakeable': true,
      });
      expect(p.macs, ['aa:bb:cc:dd:ee:ff']);
      expect(p.subnets, ['10.0.0.5/24']);
      expect(p.wakeable, true);
      final q = ServerPeer.fromJson({'id': '456'});
      expect(q.subnets, isEmpty);
      expect(q.wakeable, false);
      expect(q.lastRegMs, -1);
    });
  });

  group('search', () {
    final p = peer('123456789',
        name: 'Office PC', host: 'win-1', ip: '203.0.113.7', alias: '');
    test('empty query matches', () => expect(qrdDeviceMatches(p, '  '), true));
    test('name, case-insensitive',
        () => expect(qrdDeviceMatches(p, 'office'), true));
    test('hostname', () => expect(qrdDeviceMatches(p, 'WIN-1'), true));
    test('ID with spaces',
        () => expect(qrdDeviceMatches(p, '123 456 789'), true));
    test('IP', () => expect(qrdDeviceMatches(p, '203.0.113'), true));
    test('no match', () => expect(qrdDeviceMatches(p, 'mac'), false));
    test('alias wins the display name', () {
      final a = peer('1', name: 'x', alias: 'Living room');
      expect(a.displayName, 'Living room');
      expect(qrdDeviceMatches(a, 'living'), true);
      expect(peer('2', host: 'h').displayName, 'h');
      expect(peer('3').displayName, '3');
    });
  });

  test('order: online first, then name', () {
    final l = [
      peer('1', name: 'beta'),
      peer('2', name: 'Alpha', online: true),
      peer('3', name: 'alpha'),
      peer('4', name: 'gamma', online: true),
    ]..sort(qrdDeviceOrder);
    expect(l.map((p) => p.id).toList(), ['2', '4', '3', '1']);
  });

  group('primary actions', () {
    List<String> keys(ServerPeer p,
            {bool self = false,
            bool signedIn = true,
            bool compact = false,
            bool wakeFeature = true,
            bool canWake = false,
            bool records = true}) =>
        qrdPrimaryKeys(p,
            self: self,
            signedIn: signedIn,
            compact: compact,
            wakeFeature: wakeFeature,
            canWake: canWake,
            records: records);
    test('this device has none',
        () => expect(keys(peer('1', online: true), self: true), isEmpty));
    test('online', () {
      expect(keys(peer('1', online: true)),
          ['Connect', 'qrd_watch', 'qrd_send_files']);
      expect(keys(peer('1', online: true), compact: true), ['Connect']);
    });
    test(
        'offline and wakeable',
        () => expect(keys(peer('1'), canWake: true),
            ['qrd_wake', 'qrd_access_records']));
    test(
        'offline, not wakeable: label instead of the button',
        () => expect(
            keys(peer('1')), ['!qrd_not_wakeable', 'qrd_access_records']));
    test(
        'server without wake: neither',
        () => expect(
            keys(peer('1'), wakeFeature: false, records: false), isEmpty));
    test('signed out: nothing for offline devices',
        () => expect(keys(peer('1'), signedIn: false, canWake: true), isEmpty));
  });

  group('menu', () {
    List<String> keys(ServerPeer p,
            {bool self = false,
            bool signedIn = true,
            bool secondScreen = true,
            bool records = true,
            bool canUpgrade = false,
            bool canRestart = true,
            bool compact = false}) =>
        qrdMenuKeys(p,
            self: self,
            signedIn: signedIn,
            secondScreen: secondScreen,
            records: records,
            canUpgrade: canUpgrade,
            canRestart: canRestart,
            compact: compact);
    const tail = ['Rename', 'Add to Favorites', 'qrd_copy_id'];
    test('this device: rename only',
        () => expect(keys(peer('1'), self: true), ['qrd_rename_self']));
    test('online Mac, signed in, outdated', () {
      expect(
          keys(peer('1', online: true, platform: kPeerPlatformMacOS),
              canUpgrade: true),
          [
            'qrd_second_screen_menu',
            'View camera',
            'Terminal',
            'TCP tunneling',
            '-',
            'qrd_access_records',
            'qrd_upgrade_device_to',
            'qrd_restart_device',
            'qrd_power_shutdown',
            '-',
            ...tail
          ]);
    });
    test('a list row has no buttons to watch or send files, so the menu does',
        () {
      const two = ['qrd_watch', 'qrd_send_files'];
      final online = peer('1', online: true);
      expect(keys(online, compact: true), [...two, '-', ...keys(online)]);
      expect(keys(online).any(two.contains), false);
      final out = keys(online, compact: true, signedIn: false);
      expect(out.take(3), [...two, '-']);
      // Neither an offline device nor this one.
      expect(keys(peer('1'), compact: true), keys(peer('1')));
      expect(keys(peer('1'), compact: true).any(two.contains), false);
      expect(keys(online, self: true, compact: true), ['qrd_rename_self']);
    });
    test('of another account: restarted from a session, not shut down', () {
      final out = keys(peer('1', online: true), signedIn: false);
      expect(out.contains('qrd_restart_device'), true);
      expect(out.contains('qrd_power_shutdown'), false);
    });
    test('second screen only for Macs', () {
      expect(keys(peer('1', online: true)).contains('qrd_second_screen_menu'),
          false);
    });
    test('offline, signed in: no session entries, no upgrade or restart', () {
      expect(keys(peer('1'), canUpgrade: true),
          ['qrd_access_records', '-', ...tail]);
    });
    test('offline, signed out: only the local entries',
        () => expect(keys(peer('1'), signedIn: false), tail));
  });

  group('recent connections on the home page', () {
    final t0 = DateTime(2026);
    final soon = t0.add(const Duration(seconds: 40));
    bool? of(QrdOnlineAnswers a, String id, {DateTime? now, bool? roster}) =>
        a.of(id, now ?? soon, roster: roster);

    test('online, offline and unknown', () {
      final a = QrdOnlineAnswers()
        ..take({'onlines': '1', 'offlines': '2', 'failed': ''}, t0);
      expect(of(a, '1'), true);
      expect(of(a, '2'), false);
      expect(of(a, '3'), null);
      expect([true, false, null].map(qrdOnlineKey),
          ['Online', 'Offline', 'qrd_status_unknown']);
    });
    test('without the server "offline" means nothing', () {
      const failed = {'onlines': '', 'offlines': '1,2,3', 'failed': 'Y'};
      final a = QrdOnlineAnswers()..take(failed, t0);
      expect(of(a, '1'), null);
      expect(of(a, '1', roster: true), null);
      // What was known stays, until it is too old.
      a.take({'onlines': '1', 'offlines': '2'}, t0);
      a.take(failed, soon);
      expect(of(a, '1'), true);
      expect(of(a, '2'), false);
      expect(of(a, '1', now: t0.add(kQrdOnlineStale)), null);
      expect(of(a, '1', now: t0.add(kQrdOnlineStale), roster: true), null);
    });
    test('the account\'s list fills in', () {
      final a = QrdOnlineAnswers();
      expect(of(a, '1', roster: true), true);
      expect(of(a, '1', roster: false), false);
      a.take({'onlines': '', 'offlines': '1'}, t0);
      expect(of(a, '1', roster: true), false);
      a.take({}, t0);
      expect(of(a, ''), null);
    });
  });

  group('other devices filter (11 #7)', () {
    const own = ['111', '222'];
    bool other(String id, {String self = '999'}) =>
        qrdIsOtherDevice(id, selfId: self, ownIds: own);
    test('an address-book entry outside the account is shown',
        () => expect(other('333'), true));
    test('account devices are listed in My devices, not here', () {
      expect(other('111'), false);
      expect(other('222'), false);
    });
    test('this device is never shown', () => expect(other('999'), false));
    test('unknown own ID (not yet registered) hides nothing',
        () => expect(other('333', self: ''), true));
    test('signed out (empty roster): everything but this device', () {
      expect(qrdIsOtherDevice('111', selfId: '999', ownIds: const []), true);
      expect(qrdIsOtherDevice('999', selfId: '999', ownIds: const []), false);
    });
  });

  group('the list', () {
    setUpAll(qrdFakeGlobalFFI);

    final watch = find.byIcon(Icons.visibility);
    final send = find.byIcon(Icons.swap_vert);

    /// The page, with the list [width] wide.
    Future<void> show(WidgetTester t, double width,
        {Map<String, String> texts = const {}}) async {
      t.view.devicePixelRatio = 1;
      t.view.physicalSize = const Size(1600, 600);
      addTearDown(t.view.reset);
      platformFFI.ffiBind = QrdFakeBind({
        // The keys are too long for the head of the page.
        'qrd_devices_own': 'Own',
        'qrd_devices_other': 'Other',
        'qrd_say_watch': 'watch {name}',
        'qrd_say_connect': 'connect to {name}',
        ...texts
      })
        ..local[kOptQrdDevicesView] = 'list';
      gFFI.userModel.userName.value = 'me';
      gFFI.serverPeersModel.debugSetPeers([
        peer('100000001', name: 'pc', online: true),
        peer('100000002',
            name: 'nas', wakeable: true, macs: ['02:00:00:00:00:01']),
      ]);
      await t.pumpWidget(MaterialApp(
          home: Scaffold(
              body: Center(
                  child: SizedBox(
                      // The page's own margins.
                      width: width + 36,
                      child: const MyDevicesView())))));
      expect(t.takeException(), null);
    }

    bool compact(WidgetTester t) => t
        .widget<QrdDeviceMenuButton>(find.byType(QrdDeviceMenuButton).first)
        .compact;

    testWidgets('from 760 on a row has buttons to watch and send files',
        (t) async {
      expect(kQrdRowButtonsFrom, 760);
      await show(t, 760);
      // The online device only.
      expect(watch, findsOneWidget);
      expect(send, findsOneWidget);
      expect(compact(t), false);
      for (final b in [watch, send, find.byIcon(Icons.more_horiz).first]) {
        expect(
            t.getSize(find.ancestor(of: b, matching: find.byType(IconButton))),
            const Size(28, 28));
      }
      final tip = t.widget<Tooltip>(find.byTooltip('qrd_watch'));
      expect(tip.waitDuration, const Duration(milliseconds: 500));
    });

    testWidgets('below that they are in the menu', (t) async {
      await show(t, 759);
      expect(watch, findsNothing);
      expect(send, findsNothing);
      expect(compact(t), true);
      expect(find.widgetWithText(ElevatedButton, 'Connect'), findsOneWidget);
      expect(find.widgetWithText(ElevatedButton, 'qrd_wake'), findsOneWidget);
    });

    testWidgets('the width of the list counts, not that of the window',
        (t) async {
      // The window is 1600 wide all the time.
      await show(t, 700);
      expect(watch, findsNothing);
      await show(t, 900);
      expect(watch, findsOneWidget);
    });

    testWidgets('long words do not push the buttons out', (t) async {
      const long = 'Verbindung herstellen';
      for (final width in [560.0, 760.0]) {
        await show(t, width, texts: {'Connect': long, 'qrd_wake': long});
        final list = t.getRect(find.byType(MyDevicesView));
        final more = t.getRect(find.byType(QrdDeviceMenuButton).first);
        expect(more.right <= list.right, true);
      }
    });

    testWidgets('the screen reader hears which device', (t) async {
      final handle = t.ensureSemantics();
      await show(t, 900);
      expect(find.bySemanticsLabel('watch pc'), findsOneWidget);
      expect(find.bySemanticsLabel('connect to pc'), findsOneWidget);
      handle.dispose();
    });
  });
}
