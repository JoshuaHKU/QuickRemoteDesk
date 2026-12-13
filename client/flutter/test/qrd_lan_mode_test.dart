// LAN mode (doc 30, b50): which pages show, where the window opens, what a
// LAN card connects to, the b49 migration and the listener switch.
import 'package:flutter_hbb/common/widgets/qrd_lan.dart';
import 'package:flutter_hbb/desktop/pages/home/nav_rail.dart';
import 'package:flutter_hbb/models/peer_model.dart';
import 'package:flutter_hbb/models/peer_tab_model.dart';
import 'package:flutter_test/flutter_test.dart';

Peer lanPeer(Map<String, dynamic> extra) =>
    Peer.fromJson({'id': '123456789', 'hostname': 'pc', ...extra});

void main() {
  group('visibility and navigation', () {
    test('LAN mode drops My devices and always shows LAN', () {
      expect(qrdVisibleNavs(lanMode: true, lanPanel: false),
          [QrdNav.home, QrdNav.recent, QrdNav.favorites, QrdNav.lan]);
      expect(qrdVisibleNavs(lanMode: false, lanPanel: true), [
        QrdNav.home,
        QrdNav.devices,
        QrdNav.recent,
        QrdNav.favorites,
        QrdNav.lan
      ]);
      expect(qrdVisibleNavs(lanMode: false, lanPanel: false),
          isNot(contains(QrdNav.lan)));
    });
    test('default page', () {
      expect(qrdDefaultNavFor(lanMode: true, signedIn: true), QrdNav.lan);
      expect(qrdDefaultNavFor(lanMode: true, signedIn: false), QrdNav.lan);
      expect(qrdDefaultNavFor(lanMode: false, signedIn: true), QrdNav.devices);
      expect(qrdDefaultNavFor(lanMode: false, signedIn: false), QrdNav.home);
    });
    test('a page LAN mode hides falls back to LAN', () {
      expect(qrdNavInMode(QrdNav.devices, lanMode: true), QrdNav.lan);
      expect(qrdNavInMode(QrdNav.recent, lanMode: true), QrdNav.recent);
      expect(qrdNavInMode(QrdNav.devices, lanMode: false), QrdNav.devices);
    });
    test('server-only UI', () {
      expect(qrdShowServerUi(lanMode: true), isFalse);
      expect(qrdShowServerUi(lanMode: false), isTrue);
    });
  });

  group('LAN card target', () {
    final enc = lanPeer({
      'qrd_lan_target': '192.168.1.20:21121',
      'qrd_lan_cap': 'enc',
    });
    test('LAN mode connects a LAN card by address', () {
      expect(qrdLanConnectTarget(enc, PeerTabIndex.lan, lanMode: true),
          '192.168.1.20:21121');
    });
    test('server mode and other lists keep the ID', () {
      expect(qrdLanConnectTarget(enc, PeerTabIndex.lan, lanMode: false),
          '123456789');
      expect(qrdLanConnectTarget(enc, PeerTabIndex.recent, lanMode: true),
          '123456789');
    });
    test('no address known: the ID', () {
      expect(qrdLanConnectTarget(lanPeer({}), PeerTabIndex.lan, lanMode: true),
          '123456789');
    });
    test('added by hand: the address typed is the id', () {
      final m = Peer.fromJson({'id': '10.0.0.5', 'qrd_manual': 'Y'});
      expect(m.lanManual, isTrue);
      expect(
          qrdLanConnectTarget(m, PeerTabIndex.lan, lanMode: false), '10.0.0.5');
    });
    test('labels', () {
      expect(qrdLanCapLabel(enc), 'qrd_lan_cap_enc');
      expect(qrdLanCapLabel(lanPeer({'qrd_lan_cap': 'plain'})),
          'qrd_lan_cap_plain');
      expect(
          qrdLanCapLabel(
              lanPeer({'qrd_lan_cap': 'enc', 'qrd_lan_pinned': 'Y'})),
          'qrd_lan_pinned');
      expect(qrdLanCapLabel(lanPeer({})), '');
    });
    test('online from discovery; copy keeps the LAN fields', () {
      final p = lanPeer({'qrd_online': 'Y', 'qrd_lan_target': '10.0.0.9'});
      expect(p.online, isTrue);
      expect(lanPeer({}).online, isFalse);
      final c = Peer.copy(p);
      expect(c.lanTarget, '10.0.0.9');
      expect(c.online, isTrue);
    });
  });

  test('addresses accepted by "Add LAN device"', () {
    for (final ok in [
      '192.168.1.20',
      '192.168.1.20:21121',
      '10.0.0.1:1',
      'fd00::1',
      '2001:db8::1',
      '[2001:db8::1]:21121',
    ]) {
      expect(qrdIsLanAddress(ok), isTrue, reason: ok);
    }
    for (final bad in [
      '',
      'pc.local',
      '123456789',
      '256.1.1.1',
      '192.168.1',
      '192.168.1.20:0',
      '192.168.1.20:70000',
      '[2001:db8::1]',
      'fe80::1%en0',
    ]) {
      expect(qrdIsLanAddress(bad), isFalse, reason: bad);
    }
  });

  test('b49 "no server" migrates into LAN mode', () {
    expect(
        qrdNoServerMigration(
            noServer: 'Y', serverConfigured: false, lanMode: ''),
        (true, true));
    expect(
        qrdNoServerMigration(
            noServer: 'Y', serverConfigured: false, lanMode: 'Y'),
        (false, true));
    expect(
        qrdNoServerMigration(
            noServer: 'Y', serverConfigured: true, lanMode: ''),
        (false, true));
    expect(
        qrdNoServerMigration(
            noServer: '', serverConfigured: false, lanMode: ''),
        (false, false));
  });

  test('listener switch values per mode', () {
    expect(qrdLanListenValue(on: true, lanMode: true), '');
    expect(qrdLanListenValue(on: false, lanMode: true), 'N');
    expect(qrdLanListenValue(on: true, lanMode: false), 'Y');
    expect(qrdLanListenValue(on: false, lanMode: false), '');
  });

  test('pin list parsing tolerates garbage', () {
    expect(QrdLanPin.parse(''), isEmpty);
    expect(QrdLanPin.parse('{}'), isEmpty);
    final l = QrdLanPin.parse(
        '[{"fp":"ab","fingerprint":"ab","id":"1","name":"pc","addr":"10.0.0.2:21121"},{"id":"no fp"},3]');
    expect(l.length, 1);
    expect(l.first.addr, '10.0.0.2:21121');
  });
}
