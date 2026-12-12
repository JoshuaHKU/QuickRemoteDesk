// My devices: search, order, primary actions, menu visibility and the
// "Other devices" filter.
import 'package:flutter_hbb/common/widgets/peers_view.dart';
import 'package:flutter_hbb/consts.dart';
import 'package:flutter_hbb/desktop/pages/home/my_devices_view.dart';
import 'package:flutter_hbb/models/server_peers_model.dart';
import 'package:flutter_test/flutter_test.dart';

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
            bool canRestart = true}) =>
        qrdMenuKeys(p,
            self: self,
            signedIn: signedIn,
            secondScreen: secondScreen,
            records: records,
            canUpgrade: canUpgrade,
            canRestart: canRestart);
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
            '-',
            ...tail
          ]);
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
}
