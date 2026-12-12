import 'package:flutter_hbb/common/qrd_last_path.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('path type from connection_ready', () {
    expect(qrdPathOf(false, 'TCP'), 'relay');
    expect(qrdPathOf(true, 'LAN-UDP'), 'private');
    expect(qrdPathOf(true, 'LAN'), 'private');
    expect(qrdPathOf(true, 'UDP'), 'direct');
    expect(qrdPathOf(true, 'IPv6'), 'ipv6');
  });

  test('encode keeps newest 50 and round-trips', () {
    var all = <String, QrdLastPathEntry>{};
    for (var i = 0; i < 60; i++) {
      all = qrdLastPathParse(qrdLastPathEncode(
          all, 'id$i', QrdLastPathEntry('direct', i, 1000 + i)));
    }
    expect(all.length, 50);
    expect(all.containsKey('id59'), true);
    expect(all.containsKey('id9'), false);
    expect(all['id59']!.ms, 59);
  });

  test('bad input parses to empty', () {
    expect(qrdLastPathParse(''), isEmpty);
    expect(qrdLastPathParse('[1,2]'), isEmpty);
  });

  group('stream type after a path change (13 P1)', () {
    test('private and relay', () {
      expect(qrdStreamTypeFor('private', 'Relay'), 'LAN');
      expect(qrdStreamTypeFor('relay', 'LAN'), 'Relay');
    });
    test('direct keeps a direct type, else UDP', () {
      expect(qrdStreamTypeFor('direct', 'TCP'), 'TCP');
      expect(qrdStreamTypeFor('direct', 'IPv6'), 'IPv6');
      expect(qrdStreamTypeFor('direct', 'Relay'), 'UDP');
      expect(qrdStreamTypeFor('direct', 'LAN'), 'UDP');
      expect(qrdStreamTypeFor('direct', ''), 'UDP');
    });
    test('round trip through qrdPathOf', () {
      for (final p in ['private', 'relay', 'direct']) {
        expect(qrdPathOf(p != 'relay', qrdStreamTypeFor(p, 'Relay')), p);
      }
    });
  });
}
