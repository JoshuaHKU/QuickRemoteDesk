// "last path and latency" per device.
//
// When a session this device opened ends, remember how it was connected
// (direct / private network / relay) and its median latency, in the local
// option `qrd-last-path` (JSON: id -> [path, ms, unix secs]), newest 50 kept.
// "My devices" shows it as e.g. "last direct · 23 ms".

import 'dart:convert';

import 'package:flutter_hbb/models/platform_model.dart';

/// Local option holding the per-device history (see the file header).
const kOptQrdLastPath = 'qrd-last-path';
const _kKeep = 50;

/// How the last session to a device was connected: [path], median latency
/// [ms] and when it ended ([ts], unix seconds).
class QrdLastPathEntry {
  final String path; // direct | ipv6 | private | relay
  final int ms;
  final int ts;
  QrdLastPathEntry(this.path, this.ms, this.ts);
}

class _Live {
  String path = '';
  final List<int> delays = [];
}

final Map<String, _Live> _live = {};

/// `connection_ready`: direct = not relayed; LAN types are the private network.
/// The values name translation keys (`qrd_path_*`, `qrd_hint_path_*`): a new
/// one must be added to `dynamic_key_families` in client/src/lang.rs.
String qrdPathOf(bool direct, String streamType) {
  if (!direct) return 'relay';
  if (streamType == 'IPv6') return 'ipv6';
  return streamType.startsWith('LAN') ? 'private' : 'direct';
}

/// The stream type to show after the session moved to [path] (13 P1:
/// `qrd_path_changed`): `private` -> LAN, `relay` -> Relay; `direct` keeps
/// [current] when that already was a direct type, else UDP.
String qrdStreamTypeFor(String path, String current) {
  switch (path) {
    case 'private':
      return 'LAN';
    case 'relay':
      return 'Relay';
    default:
      final wasDirect = current.isNotEmpty &&
          !current.startsWith('LAN') &&
          !current.startsWith('Relay') &&
          current != 'WebSocket';
      return wasDirect ? current : 'UDP';
  }
}

/// Session to [id] connected: start collecting its path and latency.
void qrdLastPathConnected(String id, bool direct, String streamType) {
  if (id.isEmpty) return;
  final l = _live.putIfAbsent(id, () => _Live());
  l.path = qrdPathOf(direct, streamType);
  l.delays.clear();
}

/// A latency sample for [id] (ms as text); the last 600 are kept.
void qrdLastPathDelay(String id, String delay) {
  final l = _live[id];
  final ms = int.tryParse(delay.trim());
  if (l == null || ms == null || ms < 0) return;
  if (l.delays.length >= 600) l.delays.removeAt(0);
  l.delays.add(ms);
}

/// Median of [v] (the upper one for an even count); 0 when empty.
int _median(List<int> v) {
  if (v.isEmpty) return 0;
  final s = [...v]..sort();
  return s[s.length ~/ 2];
}

/// Parses the stored JSON; malformed input or entries are skipped.
Map<String, QrdLastPathEntry> qrdLastPathParse(String raw) {
  final out = <String, QrdLastPathEntry>{};
  try {
    final m = jsonDecode(raw);
    if (m is! Map) return out;
    m.forEach((k, v) {
      if (k is String && v is List && v.length >= 3) {
        out[k] = QrdLastPathEntry(
            v[0].toString(), (v[1] as num).toInt(), (v[2] as num).toInt());
      }
    });
  } catch (_) {}
  return out;
}

/// Insert `e` for `id` and keep the newest [_kKeep]; pure, for tests.
String qrdLastPathEncode(
    Map<String, QrdLastPathEntry> all, String id, QrdLastPathEntry e) {
  final m = Map<String, QrdLastPathEntry>.from(all)..[id] = e;
  final keys = m.keys.toList()..sort((a, b) => m[b]!.ts.compareTo(m[a]!.ts));
  final keep = keys.take(_kKeep);
  return jsonEncode({
    for (final k in keep) k: [m[k]!.path, m[k]!.ms, m[k]!.ts]
  });
}

/// All stored entries, by device ID.
Map<String, QrdLastPathEntry> qrdLastPathAll() =>
    qrdLastPathParse(bind.mainGetLocalOption(key: kOptQrdLastPath));

/// Session closed: store what we learned, if anything.
Future<void> qrdLastPathFinish(String id) async {
  final l = _live.remove(id);
  if (l == null || l.path.isEmpty) return;
  final e = QrdLastPathEntry(
      l.path, _median(l.delays), DateTime.now().millisecondsSinceEpoch ~/ 1000);
  await bind.mainSetLocalOption(
      key: kOptQrdLastPath, value: qrdLastPathEncode(qrdLastPathAll(), id, e));
}
