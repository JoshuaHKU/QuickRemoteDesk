import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/common/formatter/id_formatter.dart';
import 'package:flutter_hbb/models/ab_model.dart';
import 'package:flutter_hbb/models/peer_model.dart';
import 'package:get/get.dart';
import 'package:window_manager/window_manager.dart';
import 'package:flutter_hbb/models/model.dart';
import 'package:flutter_hbb/models/platform_model.dart';

/// LOCAL FORK: one device of the signed-in account, as listed by the
/// self-hosted ID server (the roster).
///
/// Replaces the upstream "Accessible devices" panel, a RustDesk Server Pro
/// feature backed by `/api/device-group/accessible`, which this server does
/// not have. The roster is asked of the ID server itself over the rendezvous
/// protocol (`mainGetCommon('server-peers')`); it needs the server's key and
/// an account login.
class ServerPeer {
  final String id;
  final bool online;
  final String ip;

  /// Milliseconds since the device last registered, or -1 when the server has
  /// not seen it since it started (known to exist, liveness unknown).
  final int lastRegMs;
  final String hostname;
  final String platform;

  /// Legacy build 110+: the name the device gave itself (Settings -> General), from
  /// legacy server 1.9.3+. Empty when unset or from an older server.
  final String name;

  /// The build the device last reported to the update check (0 = unknown)
  /// and the MACs it reported for remote wake, from the server roster.
  final int build;
  final List<String> macs;

  /// IPv4 subnets ("ip/prefix") of the NICs behind [macs], and whether
  /// the server can wake the device right now through a proxy device.
  final List<String> subnets;
  final bool wakeable;

  /// The name the user gave this device, or empty.
  ///
  /// **Not from the server.** An alias is a local, per-operator label -- the
  /// same machine may sensibly be "客厅 Mac" here and "build box" elsewhere --
  /// so the ID server neither stores nor needs it. Filled in by
  /// [ServerPeersModel._resolveAlias] after the roster arrives.
  String alias;

  ServerPeer({
    required this.id,
    required this.online,
    required this.ip,
    required this.lastRegMs,
    required this.hostname,
    required this.platform,
    this.name = '',
    this.build = 0,
    this.macs = const [],
    this.subnets = const [],
    this.wakeable = false,
    this.alias = '',
  });

  factory ServerPeer.fromJson(Map<String, dynamic> j) => ServerPeer(
        id: j['id'] as String? ?? '',
        online: j['online'] as bool? ?? false,
        ip: j['ip'] as String? ?? '',
        lastRegMs: (j['last_reg_ms'] as num?)?.toInt() ?? -1,
        hostname: j['hostname'] as String? ?? '',
        platform: j['platform'] as String? ?? '',
        name: j['name'] as String? ?? '',
        build: (j['build'] as num?)?.toInt() ?? 0,
        macs: ((j['macs'] as List?) ?? const []).whereType<String>().toList(),
        subnets:
            ((j['subnets'] as List?) ?? const []).whereType<String>().toList(),
        wakeable: j['wakeable'] as bool? ?? false,
      );

  /// As an address-book style [Peer] for lists that only know those (the
  /// connect box suggestions). The device's own name stands in for
  /// an alias when the user gave none.
  Peer toPeer() {
    final p = Peer(
      id: id,
      hash: '',
      password: '',
      username: '',
      hostname: hostname,
      platform: platform,
      alias: alias.isNotEmpty ? alias : name,
      tags: [],
      forceAlwaysRelay: false,
      rdpPort: '',
      rdpUsername: '',
      loginName: '',
      device_group_name: '',
      note: '',
    );
    p.online = online;
    return p;
  }

  /// Since legacy build 110: what the device calls itself: its chosen name, else its hostname.
  /// This is what address-book entries are filled with and follow.
  String get selfName => name.isNotEmpty ? name : hostname;

  /// What to show as the primary label.
  ///
  /// A name the user chose beats one the machine reports: renaming a device in
  /// 「最近访问过」 is an explicit statement about how they want to see it, and
  /// it would be odd for the same device to answer to two different names in two
  /// tabs. The hostname is the fallback, and the id the fallback of last resort
  /// (a device registered by a client too old to report a hostname).
  String get displayName {
    if (alias.isNotEmpty) return alias;
    if (selfName.isNotEmpty) return selfName;
    return id;
  }
}

/// build 37: the name the signed-in account's roster gives device [id] (what
/// the device calls itself), or '' when it is not one of the account's devices.
String qrdRosterName(String id) {
  for (final p in gFFI.serverPeersModel.peers) {
    if (p.id == id) return p.selfName;
  }
  return '';
}

/// build 37: a peer card's title outside 「我的设备」 (最近访问过、收藏、局域网):
/// the user's alias, else the device's own name from the account roster, and
/// the formatted id only when neither is known.
String qrdPeerTitle(Peer peer) {
  if (peer.alias.isNotEmpty) return peer.alias;
  final n = qrdRosterName(peer.id);
  return n.isNotEmpty ? n : formatID(peer.id);
}

/// Whether [qrdPeerTitle] shows a name rather than the id.
bool qrdPeerHasTitleName(Peer peer) =>
    peer.alias.isNotEmpty || qrdRosterName(peer.id).isNotEmpty;

/// The signed-in account's devices as listed by the server (the roster),
/// with loading and error state.
class ServerPeersModel with ChangeNotifier {
  WeakReference<FFI> parent;

  ServerPeersModel(this.parent);

  List<ServerPeer> _peers = [];
  bool _loading = false;
  String _error = '';

  List<ServerPeer> get peers => _peers;
  bool get loading => _loading;

  /// Same as [loading], observable, for the device panels' refresh spinner
  /// (it replaced the upstream GroupModel, which never loaded against this
  /// server).
  final RxBool loadingRx = false.obs;

  /// Non-empty when the last refresh failed. Distinguishing this from an empty
  /// list matters: "the server refused us" and "no other devices yet" look the
  /// same in the UI otherwise.
  String get error => _error;

  /// One roster pull (and address-book fill) at a time, quiet or not
  /// (since legacy build 111).
  ///
  /// Legacy build 110 guarded only the spinner pulls, so two quiet pulls could
  /// run side by side; one of them filled the address book while it was being
  /// re-read and rebuilt it from empty, dropping a machine's own entry. A pull
  /// asked for while one runs is folded into a single follow-up run instead
  /// of running alongside it.
  Future<void>? _inflight;
  bool _again = false;

  /// Bumped by [reset]; a pull that started under an earlier account drops
  /// its result instead of bringing the previous roster back.
  int _generation = 0;

  /// Sign-out: forget the previous account's roster at once, so peer cards
  /// ([qrdPeerTitle]) stop showing its device names.
  void reset() {
    _generation++;
    _peers = [];
    _error = '';
    _again = false;
    notifyListeners();
  }

  @visibleForTesting
  void debugSetPeers(List<ServerPeer> peers) {
    _peers = peers;
    notifyListeners();
  }

  /// Re-reads the roster from the ID server, then fills the address book.
  /// [quiet] skips the spinner. Returns the running pull when one is already
  /// in flight (and schedules one more run after it).
  Future<void> pull({bool quiet = false}) {
    if (!quiet && !_loading) {
      _loading = true;
      loadingRx.value = true;
      notifyListeners();
    }
    final running = _inflight;
    if (running != null) {
      _again = true;
      return running;
    }
    final f = () async {
      try {
        do {
          _again = false;
          await _pullOnce();
        } while (_again);
      } finally {
        _inflight = null;
      }
    }();
    _inflight = f;
    return f;
  }

  Future<void> _pullOnce() async {
    final generation = _generation;
    try {
      final raw = await bind.mainGetCommon(key: 'server-peers');
      if (generation != _generation) return;
      final decoded = jsonDecode(raw);
      if (decoded is Map && decoded['error'] != null) {
        _error = decoded['error'].toString();
        _peers = [];
      } else if (decoded is Map && decoded['peers'] is List) {
        _peers = (decoded['peers'] as List)
            .whereType<Map<String, dynamic>>()
            .map(ServerPeer.fromJson)
            .toList();
        // Resolve aliases **before** sorting -- the sort key is displayName, so
        // filling them in afterwards would leave the list ordered by names it no
        // longer shows.
        final fresh = _peers;
        for (final p in fresh) {
          p.alias = await _resolveAlias(p);
        }
        if (generation != _generation) {
          if (identical(_peers, fresh)) _peers = [];
          return;
        }
        // Online first, then by name, so the machines you can actually reach
        // are not buried under stale entries.
        _peers.sort((a, b) {
          if (a.online != b.online) return a.online ? -1 : 1;
          return a.displayName.compareTo(b.displayName);
        });
        _error = '';
      } else {
        _error = 'unexpected response';
        _peers = [];
      }
    } catch (e) {
      _error = e.toString();
      _peers = [];
    } finally {
      _loading = false;
      loadingRx.value = false;
      notifyListeners();
    }
    if (generation != _generation) return;
    try {
      await _syncToAddressBook();
    } catch (_) {}
  }

  /// LOCAL FORK: when the roster is refreshed (since legacy build 109).
  ///
  /// Before that the only trigger was the device panel's first build, so a
  /// machine whose user never opened that panel never learned of a device that
  /// joined the account later -- neither in that panel nor in the address book,
  /// which is filled from this roster. one device went two days without seeing a
  /// laptop bound in between. The triggers now are:
  ///
  ///   * startup and every sign-in ([UserModel.updateOtherModels]);
  ///   * opening "My devices" (`MyDevicesView`, the navigation rail) and
  ///     renaming a device there;
  ///   * every switch to the address book or device tab, and its refresh
  ///     button ([PeerTabPage]);
  ///   * every [_autoEvery] while the main window is visible ([ensureAutoRefresh]).
  ///
  /// Each is one short request to the ID server, rate-limited there per account.
  static const _autoEvery = Duration(minutes: 10);
  Timer? _autoTimer;

  /// Start the periodic refresh once; later calls are no-ops.
  void ensureAutoRefresh() {
    if (_autoTimer != null) return;
    _autoTimer = Timer.periodic(_autoEvery, (_) async {
      if (isDesktop) {
        try {
          if (!await windowManager.isVisible() ||
              await windowManager.isMinimized()) {
            return;
          }
        } catch (_) {
          // No window to ask about: refresh anyway, it is cheap.
        }
      }
      await refreshQuietly();
    });
  }

  /// Stop the periodic refresh (29d [19]). The app-wide instance lives for
  /// the whole process; this is for instances made elsewhere, e.g. in tests.
  @override
  void dispose() {
    _autoTimer?.cancel();
    _autoTimer = null;
    super.dispose();
  }

  /// Address book (current) and roster, without spinners or error toasts.
  Future<void> refreshQuietly() async {
    final ffi = parent.target;
    if (ffi != null && ffi.userModel.isLogin) {
      await ffi.abModel.pullAb(force: ForcePullAb.current, quiet: true);
    }
    await pull(quiet: true);
  }

  /// LOCAL FORK: put the account's devices into the address book if they are missing.
  ///
  /// The two lists answer different questions -- the roster is "what does
  /// the server say exists", the address book is "what have I saved" -- and a
  /// device you can reach but have never saved falls between them. This closes
  /// that gap on every roster refresh; see [ensureAutoRefresh] for when those
  /// happen.
  ///
  /// Deliberately quiet and best-effort:
  ///
  ///   * **Requires a login.** With no account there is no address book to add
  ///     to, and every add would fail.
  ///   * **Skips this machine.** Its own id is in the roster, and an entry for
  ///     yourself in your own address book is just noise.
  ///   * **Never surfaces an error.** This runs unasked on every refresh;
  ///     interrupting the user because one add failed would be worse than the
  ///     device simply not appearing. Note `addIdToCurrent` *returns* a message
  ///     for "already exists" rather than throwing -- that is the common case
  ///     and not a failure, which is why the return value is ignored.
  Future<void> _syncToAddressBook() async {
    final ffi = parent.target;
    if (ffi == null) return;
    if (!ffi.userModel.isLogin) return;
    if (ffi.abModel.currentName.value.isEmpty) return;
    String myId = '';
    try {
      myId = await bind.mainGetMyId();
    } catch (_) {
      // Not knowing our own id would mean adding ourselves; skip the whole pass
      // rather than pollute the address book.
      return;
    }
    // Since legacy build 111: write only to a legacy address book (the only kind QRDeskServer
    // serves) that this pass has just re-read successfully, never while a
    // read is in flight, and push it once.
    final ab = ffi.abModel.current;
    if (ab is! LegacyAb) return;
    for (var i = 0; i < 50 && ab.abPulling; i++) {
      await Future.delayed(const Duration(milliseconds: 200));
    }
    if (ab.abPulling) return;
    // The legacy address book is saved as one whole document, so writing a
    // stale or half-loaded copy would drop whatever else is in it. Re-read it
    // first and give up unless that read succeeded.
    ab.pullError.value = '';
    await ab.pullAb(quiet: true);
    if (!ab.initialized || ab.abPulling || ab.pullError.isNotEmpty) return;
    if (!identical(ffi.abModel.current, ab)) return;

    Peer? entry(String id) => ab.peers.firstWhereOrNull((e) => e.id == id);
    final adds = <Peer>[];
    final renames = <Peer, String>{};
    final remember = <String, String>{};
    for (final p in _peers) {
      if (p.id.isEmpty || p.id == myId) continue;
      final e = entry(p.id);
      if (e == null) {
        // Carry a name across too: a device added silently and shown as nine
        // digits is not much use: the device's own name, else hostname.
        final alias = p.alias.isNotEmpty ? p.alias : p.selfName;
        adds.add(Peer.fromJson({'id': p.id, 'alias': alias, 'tags': []}));
        if (p.alias.isEmpty) remember[p.id] = alias;
      } else if (p.selfName.isNotEmpty &&
          e.alias != p.selfName &&
          _isAutoAlias(p, e.alias)) {
        // An alias that was filled in automatically follows the name the
        // device now reports.
        renames[e] = p.selfName;
        remember[p.id] = p.selfName;
      }
    }
    if (adds.isEmpty && renames.isEmpty) return;
    if (ab.isFull()) return;
    final before = ab.peers.length;
    ab.peers.addAll(adds);
    renames.forEach((e, alias) => e.alias = alias);
    // Last check before the whole document goes out: it must still hold every
    // entry it held when read, plus the additions.
    if (ab.peers.length != before + adds.length) return;
    if (await ab.pushAb(toastIfFail: false, toastIfSucc: false)) {
      for (final kv in remember.entries) {
        await _rememberAutoAlias(kv.key, kv.value);
      }
    }
    ffi.abModel.currentAbPeers.refresh();
  }

  /// The user's name for a device, or '' if they never gave it one.
  ///
  /// Renaming in 「最近访问过」 writes both the local peer config
  /// (`mainSetPeerAlias`) and the address book (`abModel.changeAlias`), so the
  /// local config is checked first: it is the direct target of that rename and
  /// exists even with no account. The address book is the fallback, which picks
  /// up a device renamed on *another* machine and synced here.
  Future<String> _resolveAlias(ServerPeer p) async {
    final id = p.id;
    try {
      final local = await bind.mainGetPeerOption(id: id, key: 'alias');
      if (local.isNotEmpty) return local;
    } catch (_) {
      // No local config for this peer is normal: this list shows every device
      // on the server, including ones never connected to from here.
    }
    try {
      final ab = parent.target?.abModel.find(id)?.alias ?? '';
      // An alias that was filled in automatically is not a choice anyone
      // made -- let the device's own name show through.
      return _isAutoAlias(p, ab) ? '' : ab;
    } catch (_) {
      return '';
    }
  }

  /// Address-book aliases this machine filled in by itself, by device id,
  /// in LocalConfig `qrd-ab-auto-alias` (JSON). Lets an entry follow the
  /// device's name until someone types a different one.
  static const _kAutoAlias = 'qrd-ab-auto-alias';
  Map<String, String> _autoAliases() {
    try {
      final m = jsonDecode(bind.mainGetLocalOption(key: _kAutoAlias));
      if (m is Map) return m.map((k, v) => MapEntry('$k', '$v'));
    } catch (_) {}
    return {};
  }

  Future<void> _rememberAutoAlias(String id, String alias) async {
    final m = _autoAliases();
    if (m[id] == alias) return;
    m[id] = alias;
    await bind.mainSetLocalOption(key: _kAutoAlias, value: jsonEncode(m));
  }

  /// Empty, the hostname (what fills before legacy build 110 used), or the
  /// value this machine last filled in.
  bool _isAutoAlias(ServerPeer p, String alias) =>
      alias.isEmpty ||
      (p.hostname.isNotEmpty && alias == p.hostname) ||
      _autoAliases()[p.id] == alias;
}
