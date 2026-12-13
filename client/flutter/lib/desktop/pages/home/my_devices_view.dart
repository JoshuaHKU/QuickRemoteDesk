// "My devices".
//
// Two segments: this account's devices (the ID server's roster,
// ServerPeersModel) and other devices (the legacy address book minus the
// account's own devices). One refresh button, bound to the roster pull.

import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/common/qrd_last_path.dart';
import 'package:flutter_hbb/common/widgets/address_book.dart';
import 'package:flutter_hbb/common/widgets/dialog.dart';
import 'package:flutter_hbb/common/widgets/login.dart';
import 'package:flutter_hbb/common/widgets/peers_view.dart';
import 'package:flutter_hbb/common/formatter/id_formatter.dart';
import 'package:flutter_hbb/common/qrd/qrd_api.dart';
import 'package:flutter_hbb/common/qrd/qrd_serial_queue.dart';
import 'package:flutter_hbb/common/widgets/qrd_features.dart';
import 'package:flutter_hbb/consts.dart';
import 'package:flutter_hbb/desktop/widgets/material_mod_popup_menu.dart'
    as mod_menu;
import 'package:flutter_hbb/desktop/widgets/popup_menu.dart';
import 'package:flutter_hbb/models/ab_model.dart';
import 'package:flutter_hbb/models/peer_model.dart';
import 'package:flutter_hbb/models/peer_tab_model.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:flutter_hbb/models/server_peers_model.dart';
import 'package:get/get.dart';
import 'package:provider/provider.dart';

/// LocalConfig: `card` / `list`; empty = automatic (list above 6 devices).
const kOptQrdDevicesView = 'qrd-devices-view';
const _kAutoListAbove = 6;

/// Whether [id] is this device.
bool qrdIsSelf(String id) {
  final c = gFFI.serverModel.serverId;
  return c is IDTextEditingController && c.id.isNotEmpty && c.id == id;
}

/// "3 h ago" from milliseconds; empty when unknown.
String qrdAgo(int ms) {
  if (ms < 0) return '';
  final m = ms ~/ 60000;
  if (m < 60)
    return translate('qrd_ago_m').replaceAll('{n}', '${m < 1 ? 1 : m}');
  final h = m ~/ 60;
  if (h < 24) return translate('qrd_ago_h').replaceAll('{n}', '$h');
  return translate('qrd_ago_d').replaceAll('{n}', '${h ~/ 24}');
}

/// Display name of a platform string ("Mac OS" -> "macOS").
String qrdPlatformLabel(String p) => switch (p) {
      'Mac OS' => 'macOS',
      '' => '',
      _ => p,
    };

/// Icon for a platform string.
IconData qrdPlatformIcon(String platform) => switch (platform) {
      'Windows' => Icons.window,
      'Mac OS' => Icons.laptop_mac,
      'Linux' => Icons.computer,
      'Android' => Icons.phone_android,
      _ => Icons.devices_other,
    };

/// Matches name, ID (spaces ignored) or last IP.
bool qrdDeviceMatches(ServerPeer p, String q) {
  final s = q.trim().toLowerCase();
  if (s.isEmpty) return true;
  final idq = s.replaceAll(' ', '');
  return p.displayName.toLowerCase().contains(s) ||
      p.hostname.toLowerCase().contains(s) ||
      p.id.contains(idq) ||
      p.ip.contains(s);
}

/// Online first, then by name.
int qrdDeviceOrder(ServerPeer a, ServerPeer b) {
  if (a.online != b.online) return a.online ? -1 : 1;
  return a.displayName.toLowerCase().compareTo(b.displayName.toLowerCase());
}

/// The primary actions of a device card or row, as translation keys;
/// `!qrd_not_wakeable` stands for the "not wakeable" label. Pure, for tests.
List<String> qrdPrimaryKeys(
  ServerPeer p, {
  required bool self,
  required bool signedIn,
  required bool compact,
  required bool wakeFeature,
  required bool canWake,
  required bool records,
}) {
  if (self) return [];
  if (p.online) {
    return [
      'Connect',
      if (!compact) 'qrd_watch',
      if (!compact) 'qrd_send_files'
    ];
  }
  return [
    if (signedIn && canWake)
      'qrd_wake'
    else if (signedIn && wakeFeature)
      '!qrd_not_wakeable',
    if (!compact && signedIn && records) 'qrd_access_records',
  ];
}

/// The "⋯" menu of a device, as translation keys; `-` is a divider
/// and `qrd_upgrade_device_to` the upgrade entry. Pure, for tests.
List<String> qrdMenuKeys(
  ServerPeer p, {
  required bool self,
  required bool signedIn,
  required bool secondScreen,
  required bool records,
  required bool canUpgrade,
  required bool canRestart,
}) {
  if (self) return ['qrd_rename_self'];
  return [
    if (p.online) ...[
      if (secondScreen && p.platform == kPeerPlatformMacOS)
        'qrd_second_screen_menu',
      'View camera',
      'Terminal',
      'TCP tunneling',
      '-',
    ],
    if (signedIn && records) 'qrd_access_records',
    if (signedIn && p.online && canUpgrade) 'qrd_upgrade_device_to',
    if (p.online && canRestart) 'qrd_restart_device',
    if (signedIn || p.online) '-',
    'Rename',
    'Add to Favorites',
    'qrd_copy_id',
  ];
}

// ------------------------------------------------------------ version badge

class _Build {
  final int build;
  final int latest;
  final String latestVersion;
  final DateTime at;
  _Build(this.build, this.latest, this.latestVersion, this.at);
  bool get outdated => build > 0 && latest > build;
}

/// `/api/qrd/update/device` answers, cached 10 minutes. The requests run one
/// at a time (doc 29d [02]): each holds an frb worker until the server answers,
/// and session input needs those workers too.
class _Builds {
  static final Map<String, _Build> _cache = {};
  static final _queue = QrdSerialQueue();
  static final rev = 0.obs;

  static bool _fresh(_Build? b) =>
      b != null && DateTime.now().difference(b.at).inMinutes < 10;

  /// The cached answer for [id]; queues a fetch when it is missing or old.
  static _Build? of(String id) {
    final b = _cache[id];
    if (!_fresh(b)) _fetch(id);
    return b;
  }

  /// The cached answer only, for sorting: a comparator runs n log n times
  /// and must not start requests.
  static _Build? cached(String id) => _cache[id];

  static void _fetch(String id) {
    if (gFFI.userModel.userName.value.isEmpty) return;
    _queue.add(id, () async {
      // Answered while this one waited in the queue.
      if (_fresh(_cache[id])) return;
      final r = parseQrdAnswer(await qrdUserApi(
          'GET', '/api/qrd/update/device?id=${Uri.encodeQueryComponent(id)}'));
      final d = r.data;
      if (r.ok && d is Map) {
        final latest = d['latest'];
        _cache[id] = _Build(
          (d['build'] as num?)?.toInt() ?? 0,
          latest is Map ? (latest['build'] as num?)?.toInt() ?? 0 : 0,
          latest is Map ? '${latest['version'] ?? ''}' : '',
          DateTime.now(),
        );
        rev.value++;
      } else {
        _cache[id] = _Build(0, 0, '', DateTime.now());
      }
    });
  }
}

/// The device's build comes from the server roster (every device, signed
/// in or not); the update check adds the latest build for "can upgrade".
/// [fetch] false reads the cache only (sorting).
_Build? _buildOf(ServerPeer p, {bool fetch = true}) {
  final b = fetch ? _Builds.of(p.id) : _Builds.cached(p.id);
  if (p.build <= 0) return b;
  return _Build(
      p.build, b?.latest ?? 0, b?.latestVersion ?? '', b?.at ?? DateTime.now());
}

/// The MACs the device reported, as a tooltip on its name.
Widget _withMacs(ServerPeer p, Widget child) => p.macs.isEmpty
    ? child
    : Tooltip(message: 'MAC: ${p.macs.join(', ')}', child: child);

// ------------------------------------------------------------ the view

/// "My devices": the signed-in account's devices as cards or a list, with
/// search.
class MyDevicesView extends StatefulWidget {
  const MyDevicesView({Key? key}) : super(key: key);

  @override
  State<MyDevicesView> createState() => _MyDevicesViewState();
}

enum _Sort { name, id, platform, status, path, version }

class _MyDevicesViewState extends State<MyDevicesView> {
  final _search = TextEditingController();
  bool _other = false;
  String _view = bind.mainGetLocalOption(key: kOptQrdDevicesView);
  _Sort _sort = _Sort.status;
  bool _asc = true;
  Map<String, QrdLastPathEntry> _paths = {};
  Timer? _pathTimer;

  @override
  void initState() {
    super.initState();
    _paths = qrdLastPathAll();
    // Sessions end in other windows; re-read the record now and then.
    _pathTimer = Timer.periodic(const Duration(seconds: 15), (_) {
      if (mounted) setState(() => _paths = qrdLastPathAll());
    });
    WidgetsBinding.instance.addPostFrameCallback((_) {
      gFFI.serverPeersModel.pull(quiet: true);
      gFFI.serverPeersModel.ensureAutoRefresh();
    });
  }

  @override
  void dispose() {
    _pathTimer?.cancel();
    _search.dispose();
    super.dispose();
  }

  bool _isList(int n) =>
      _view == 'list' || (_view.isEmpty && n > _kAutoListAbove);

  @override
  Widget build(BuildContext context) {
    return ChangeNotifierProvider.value(
      value: gFFI.serverPeersModel,
      child: Consumer<ServerPeersModel>(builder: (context, model, _) {
        return Obx(() {
          _Builds.rev.value;
          gFFI.abModel.currentAbPeers.length;
          final own = model.peers
              .where((p) => qrdDeviceMatches(p, _search.text))
              .toList()
            ..sort(qrdDeviceOrder);
          final otherCount = gFFI.abModel.currentAbPeers
              .where((p) => qrdIsOtherDeviceNow(p.id))
              .length;
          return Padding(
            padding: const EdgeInsets.fromLTRB(20, 16, 16, 0),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                _header(context, model, model.peers.length, otherCount),
                const SizedBox(height: 12),
                Expanded(
                  child: _other
                      ? AddressBook(menuPadding: kDesktopMenuPadding)
                      : _ownBody(context, model, own),
                ),
              ],
            ),
          );
        });
      }),
    );
  }

  Widget _header(BuildContext context, ServerPeersModel model, int ownCount,
      int otherCount) {
    Widget seg(String label, bool on, VoidCallback tap) => InkWell(
          onTap: tap,
          child: Container(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
            color: on ? MyTheme.tint(context) : null,
            child: Text(label,
                style: TextStyle(
                    fontSize: 13,
                    color: on ? MyTheme.tintText(context) : null,
                    fontWeight: on ? FontWeight.w600 : FontWeight.normal)),
          ),
        );
    final showOther = !(bind.isDisableAb() || bind.isDisableAccount());
    return Row(children: [
      Container(
        decoration: BoxDecoration(
            border: Border.all(color: Theme.of(context).dividerColor),
            borderRadius: BorderRadius.circular(7)),
        clipBehavior: Clip.antiAlias,
        child: Row(mainAxisSize: MainAxisSize.min, children: [
          seg('${translate('qrd_devices_own')} $ownCount', !_other,
              () => setState(() => _other = false)),
          if (showOther)
            seg('${translate('qrd_devices_other')} $otherCount', _other, () {
              setState(() => _other = true);
              gFFI.abModel
                  .pullAb(force: ForcePullAb.listAndCurrent, quiet: true);
            }),
        ]),
      ),
      const SizedBox(width: 12),
      if (!_other)
        Expanded(
          child: SizedBox(
            height: 32,
            child: TextField(
              controller: _search,
              onChanged: (_) => setState(() {}),
              style: const TextStyle(fontSize: 13),
              decoration: InputDecoration(
                isDense: true,
                prefixIcon: const Icon(Icons.search, size: 18),
                hintText: translate('qrd_devices_search_hint'),
                contentPadding: const EdgeInsets.symmetric(vertical: 6),
                border:
                    OutlineInputBorder(borderRadius: BorderRadius.circular(7)),
              ),
            ),
          ),
        )
      else
        const Spacer(),
      if (!_other) ...[
        const SizedBox(width: 8),
        ToggleButtons(
          constraints: const BoxConstraints(minHeight: 30, minWidth: 36),
          borderRadius: BorderRadius.circular(7),
          isSelected: [!_isList(ownCount), _isList(ownCount)],
          onPressed: (i) {
            final v = i == 0 ? 'card' : 'list';
            bind.mainSetLocalOption(key: kOptQrdDevicesView, value: v);
            setState(() => _view = v);
          },
          children: [
            Tooltip(
                message: translate('qrd_view_cards'),
                child: const Icon(Icons.grid_view, size: 17)),
            Tooltip(
                message: translate('qrd_view_list'),
                child: const Icon(Icons.view_list, size: 17)),
          ],
        ),
      ],
      const SizedBox(width: 4),
      IconButton(
        tooltip: translate('qrd_refresh'),
        onPressed: model.loading
            ? null
            : () async {
                await model.pull();
                if (_other)
                  gFFI.abModel
                      .pullAb(force: ForcePullAb.listAndCurrent, quiet: false);
              },
        icon: model.loading
            ? const SizedBox(
                width: 16,
                height: 16,
                child: CircularProgressIndicator(strokeWidth: 2))
            : const Icon(Icons.refresh),
      ),
    ]);
  }

  Widget _ownBody(
      BuildContext context, ServerPeersModel model, List<ServerPeer> own) {
    if (model.error == 'login_required' ||
        gFFI.userModel.userName.value.isEmpty) {
      return _centered(
        Icons.lock_outline,
        translate('qrd_login_to_see_devices'),
        ElevatedButton(
          onPressed: () async {
            if (await loginDialog() == true) model.pull();
          },
          child: Text(translate('Login')),
        ),
      );
    }
    if (model.error.isNotEmpty) {
      return _centered(
        Icons.cloud_off,
        '${translate('Failed to list devices')}\n${model.error}',
        ElevatedButton(
            onPressed: () => model.pull(), child: Text(translate('Retry'))),
      );
    }
    if (model.loading && model.peers.isEmpty) {
      return const Center(child: CircularProgressIndicator());
    }
    if (own.isEmpty) {
      return Center(
          child: Text(translate(_search.text.isEmpty
              ? 'No other devices on this server'
              : 'qrd_devices_no_match')));
    }
    return _isList(model.peers.length)
        ? _table(context, own)
        : _cards(context, own);
  }

  Widget _centered(IconData icon, String text, Widget action) => Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(mainAxisSize: MainAxisSize.min, children: [
            Icon(icon, size: 40),
            const SizedBox(height: 12),
            Text(text, textAlign: TextAlign.center),
            const SizedBox(height: 12),
            action,
          ]),
        ),
      );

  Widget _cards(BuildContext context, List<ServerPeer> own) {
    final on = own.where((p) => p.online).toList();
    final off = own.where((p) => !p.online).toList();
    Widget group(String title, List<ServerPeer> list) {
      if (list.isEmpty) return const SizedBox.shrink();
      return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Text('${translate(title)} · ${list.length}',
                style: TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w600,
                    color: Theme.of(context).textTheme.bodySmall?.color))
            .marginOnly(top: 6, bottom: 8),
        LayoutBuilder(builder: (context, c) {
          final cols = (c.maxWidth / 300).floor().clamp(1, 4);
          final w = (c.maxWidth - (cols - 1) * 12) / cols;
          return Wrap(
            spacing: 12,
            runSpacing: 12,
            children: list
                .map((p) => SizedBox(
                    width: w,
                    child: QrdDeviceCard(peer: p, path: _paths[p.id])))
                .toList(),
          );
        }),
      ]);
    }

    return ListView(padding: const EdgeInsets.only(bottom: 16), children: [
      group('Online', on),
      const SizedBox(height: 8),
      group('Offline', off),
    ]);
  }

  // ---------------------------------------------------------------- table

  int _cmp(ServerPeer a, ServerPeer b) {
    int c;
    switch (_sort) {
      case _Sort.name:
        c = a.displayName.toLowerCase().compareTo(b.displayName.toLowerCase());
      case _Sort.id:
        c = a.id.compareTo(b.id);
      case _Sort.platform:
        c = a.platform.compareTo(b.platform);
      case _Sort.status:
        c = qrdDeviceOrder(a, b);
      case _Sort.path:
        c = (_paths[a.id]?.path ?? '~').compareTo(_paths[b.id]?.path ?? '~');
      case _Sort.version:
        c = (_buildOf(a, fetch: false)?.build ?? 0)
            .compareTo(_buildOf(b, fetch: false)?.build ?? 0);
    }
    return _asc ? c : -c;
  }

  Widget _table(BuildContext context, List<ServerPeer> own) {
    // Sorting by version needs every device's answer, not only the visible
    // rows': queue them here (cheap, de-duplicated), sort on the cache.
    if (_sort == _Sort.version) {
      for (final p in own) {
        _Builds.of(p.id);
      }
    }
    final rows = [...own]..sort(_cmp);
    final head = TextStyle(
        fontSize: 12, color: Theme.of(context).textTheme.bodySmall?.color);
    Widget h(String label, _Sort s, int flex) => Expanded(
          flex: flex,
          child: InkWell(
            onTap: () => setState(() {
              if (_sort == s) {
                _asc = !_asc;
              } else {
                _sort = s;
                _asc = true;
              }
            }),
            child: Row(children: [
              Flexible(
                  child: Text(translate(label),
                      style: head, overflow: TextOverflow.ellipsis)),
              if (_sort == s)
                Icon(_asc ? Icons.arrow_drop_up : Icons.arrow_drop_down,
                    size: 16),
            ]),
          ),
        );
    return Column(children: [
      Container(
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
        decoration: BoxDecoration(
            border: Border(
                bottom: BorderSide(color: Theme.of(context).dividerColor))),
        child: Row(children: [
          h('qrd_col_name', _Sort.name, 4),
          h('ID', _Sort.id, 3),
          h('qrd_col_platform', _Sort.platform, 2),
          h('qrd_col_status', _Sort.status, 2),
          h('qrd_col_path', _Sort.path, 2),
          h('Version', _Sort.version, 2),
          const SizedBox(width: 150),
        ]),
      ),
      Expanded(
        child: ListView.builder(
          itemCount: rows.length,
          itemBuilder: (context, i) => _tableRow(context, rows[i]),
        ),
      ),
    ]);
  }

  Widget _tableRow(BuildContext context, ServerPeer p) {
    final self = qrdIsSelf(p.id);
    final b = _buildOf(p);
    final path = _paths[p.id];
    final small = const TextStyle(fontSize: 13);
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
      decoration: BoxDecoration(
          border: Border(
              bottom: BorderSide(
                  color: Theme.of(context).dividerColor.withOpacity(0.5)))),
      child: Row(children: [
        Expanded(
            flex: 4,
            child: Row(children: [
              _dot(p.online),
              Flexible(
                  child: _withMacs(
                      p,
                      Text(p.displayName,
                          overflow: TextOverflow.ellipsis,
                          style:
                              const TextStyle(fontWeight: FontWeight.w500)))),
              if (self) _chip(context, translate('qrd_this_device')),
            ])),
        Expanded(flex: 3, child: Text(formatID(p.id), style: small)),
        Expanded(
            flex: 2, child: Text(qrdPlatformLabel(p.platform), style: small)),
        Expanded(
            flex: 2,
            child: Text(p.online ? translate('Online') : qrdAgo(p.lastRegMs),
                style: small, overflow: TextOverflow.ellipsis)),
        Expanded(
            flex: 2,
            child: Text(path == null ? '—' : translate('qrd_path_${path.path}'),
                style: small)),
        Expanded(
            flex: 2,
            child: Text(b == null || b.build == 0 ? '—' : '${b.build}',
                style: small.copyWith(
                    color: b?.outdated == true ? Colors.orange : null))),
        SizedBox(
          width: 150,
          child: Row(mainAxisAlignment: MainAxisAlignment.end, children: [
            ..._primary(context, p, compact: true),
            QrdDeviceMenuButton(peer: p),
          ]),
        ),
      ]),
    );
  }
}

Widget _dot(bool online) => Container(
      width: 8,
      height: 8,
      margin: const EdgeInsets.only(right: 7),
      decoration: BoxDecoration(
          shape: BoxShape.circle,
          color: online ? const Color(0xFF12B76A) : const Color(0xFF98A2B3)),
    );

Widget _chip(BuildContext context, String text, {Color? bg, Color? fg}) =>
    Container(
      margin: const EdgeInsets.only(left: 6),
      padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 1),
      decoration: BoxDecoration(
          color: bg ?? MyTheme.tint(context),
          borderRadius: BorderRadius.circular(9)),
      child: Text(text,
          style:
              TextStyle(fontSize: 11, color: fg ?? MyTheme.tintText(context))),
    );

/// The buttons next to a device: online = Connect (+ Files), offline
/// = Wake (+ Access records), this device = none.
List<Widget> _primary(BuildContext context, ServerPeer p,
    {bool compact = false}) {
  if (qrdIsSelf(p.id)) return [];
  final signedIn = gFFI.userModel.userName.value.isNotEmpty;
  Widget btn(String label, VoidCallback f, {bool primary = false}) => Padding(
        padding: const EdgeInsets.only(right: 6),
        child: SizedBox(
          height: 28,
          child: primary
              ? ElevatedButton(
                  style: ElevatedButton.styleFrom(
                      padding: const EdgeInsets.symmetric(horizontal: 12)),
                  onPressed: f,
                  child: Text(translate(label),
                      style: const TextStyle(fontSize: 12)))
              : OutlinedButton(
                  style: OutlinedButton.styleFrom(
                      padding: const EdgeInsets.symmetric(horizontal: 10)),
                  onPressed: f,
                  child: Text(translate(label),
                      style: const TextStyle(fontSize: 12))),
        ),
      );
  final keys = qrdPrimaryKeys(p,
      self: false,
      signedIn: signedIn,
      compact: compact,
      wakeFeature: qrdFeatureAvailable(QrdFeature.wake),
      canWake: !p.online && qrdCanWake(p),
      records: qrdFeatureAvailable(QrdFeature.accessRecords));
  return keys.map<Widget>((k) {
    switch (k) {
      case 'Connect':
        return btn(k, () => connect(context, p.id), primary: true);
      case 'qrd_watch':
        return btn(
            k, () => qrdConnectWithIntent(context, p.id, kQrdIntentWatch));
      case 'qrd_send_files':
        return btn(k, () => connect(context, p.id, isFileTransfer: true));
      case 'qrd_wake':
        return btn(k, () => showRemoteWakeDialog(p.id, p.displayName),
            primary: true);
      case '!qrd_not_wakeable':
        return Tooltip(
          message: translate('qrd_not_wakeable_tip'),
          child: Text(translate('qrd_not_wakeable'),
              style: TextStyle(color: Theme.of(context).hintColor)),
        );
      default:
        return btn(k, () => showAccessRecordsDialog(deviceId: p.id));
    }
  }).toList();
}

/// One device in card view, with its last path and latency when known.
class QrdDeviceCard extends StatelessWidget {
  final ServerPeer peer;
  final QrdLastPathEntry? path;
  const QrdDeviceCard({Key? key, required this.peer, this.path})
      : super(key: key);

  @override
  Widget build(BuildContext context) {
    final p = peer;
    final self = qrdIsSelf(p.id);
    final b = _buildOf(p);
    final muted = TextStyle(
        fontSize: 12, color: Theme.of(context).textTheme.bodySmall?.color);
    final parts = <InlineSpan>[
      if (p.platform.isNotEmpty) TextSpan(text: qrdPlatformLabel(p.platform)),
      if (!p.online && p.lastRegMs >= 0) TextSpan(text: qrdAgo(p.lastRegMs)),
      if (p.online && path != null && !self)
        TextSpan(
            text: translate('qrd_last_path')
                .replaceAll('{path}', translate('qrd_path_${path!.path}'))
                .replaceAll('{ms}', '${path!.ms}')),
      if (b != null && b.build > 0) TextSpan(text: 'build ${b.build}'),
      if (b != null && b.outdated)
        TextSpan(
            text: translate('qrd_can_upgrade'),
            style: const TextStyle(color: Colors.orange)),
    ];
    final spans = <InlineSpan>[];
    for (var i = 0; i < parts.length; i++) {
      if (i > 0) spans.add(const TextSpan(text: ' · '));
      spans.add(parts[i]);
    }
    return Container(
      padding: const EdgeInsets.fromLTRB(14, 12, 8, 10),
      decoration: BoxDecoration(
        color: Theme.of(context).cardColor,
        border: Border.all(color: Theme.of(context).dividerColor),
        borderRadius: BorderRadius.circular(11),
      ),
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Row(children: [
          Container(
            width: 34,
            height: 34,
            decoration: BoxDecoration(
                color: Theme.of(context).colorScheme.surfaceContainerHighest,
                borderRadius: BorderRadius.circular(9)),
            child: Icon(qrdPlatformIcon(p.platform), size: 18),
          ),
          const SizedBox(width: 10),
          Expanded(
            child:
                Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Row(children: [
                _dot(p.online),
                Flexible(
                    child: _withMacs(
                        p,
                        Text(p.displayName,
                            overflow: TextOverflow.ellipsis,
                            style:
                                const TextStyle(fontWeight: FontWeight.w600)))),
                if (self) _chip(context, translate('qrd_this_device')),
              ]),
              Text.rich(TextSpan(children: spans, style: muted),
                  maxLines: 1, overflow: TextOverflow.ellipsis),
            ]),
          ),
        ]),
        const SizedBox(height: 10),
        Row(children: [
          ..._primary(context, p),
          const Spacer(),
          QrdDeviceMenuButton(peer: p),
        ]),
      ]),
    );
  }
}

// ------------------------------------------------------------ "⋯" menu

/// The "⋯" button of a device, opening its menu.
class QrdDeviceMenuButton extends StatelessWidget {
  final ServerPeer peer;
  const QrdDeviceMenuButton({Key? key, required this.peer}) : super(key: key);

  @override
  Widget build(BuildContext context) {
    return SizedBox(
      width: 30,
      height: 28,
      child: IconButton(
        padding: EdgeInsets.zero,
        iconSize: 18,
        icon: const Icon(Icons.more_horiz),
        onPressed: () => _open(context),
      ),
    );
  }

  Future<void> _open(BuildContext context) async {
    final box = context.findRenderObject() as RenderBox?;
    if (box == null) return;
    final pos = box.localToGlobal(Offset(0, box.size.height));
    final items = _items(context);
    if (items.isEmpty) return;
    await mod_menu.showMenu<String>(
      context: context,
      position: RelativeRect.fromLTRB(pos.dx, pos.dy, pos.dx + 1, pos.dy + 1),
      items: items
          .map((e) => e.build(
              context,
              const MenuConfig(
                  commonColor: CustomPopupMenuTheme.commonColor,
                  height: CustomPopupMenuTheme.height,
                  dividerHeight: CustomPopupMenuTheme.dividerHeight)))
          .expand((i) => i)
          .toList(),
    );
  }

  MenuEntryButton<String> _btn(String label, VoidCallback f, {String? raw}) =>
      MenuEntryButton<String>(
        childBuilder: (style) => Text(raw ?? translate(label), style: style),
        proc: f,
        padding: kDesktopMenuPadding,
        dismissOnClicked: true,
      );

  List<MenuEntryBase<String>> _items(BuildContext context) {
    final p = peer;
    final signedIn = gFFI.userModel.userName.value.isNotEmpty;
    if (qrdIsSelf(p.id)) {
      return [_btn('qrd_rename_self', () => _renameSelf())];
    }
    final b = _buildOf(p);
    final keys = qrdMenuKeys(p,
        self: false,
        signedIn: signedIn,
        secondScreen: qrdFeatureAvailable(QrdFeature.secondScreen),
        records: qrdFeatureAvailable(QrdFeature.accessRecords),
        canUpgrade: b != null &&
            b.outdated &&
            qrdFeatureAvailable(QrdFeature.updateDevice),
        canRestart: _canRestart(p.platform));
    return keys.map<MenuEntryBase<String>>((k) {
      switch (k) {
        case '-':
          return MenuEntryDivider<String>();
        case 'qrd_second_screen_menu':
          return _btn(
              k,
              () => showSecondScreenDialog(
                  context, _asPeer(p), PeerTabIndex.group));
        case 'View camera':
          return _btn(k, () => connect(context, p.id, isViewCamera: true));
        case 'Terminal':
          return _btn(k, () => connect(context, p.id, isTerminal: true));
        case 'TCP tunneling':
          return _btn(k, () => connect(context, p.id, isTcpTunneling: true));
        case 'qrd_access_records':
          return _btn(k, () => showAccessRecordsDialog(deviceId: p.id));
        case 'qrd_upgrade_device_to':
          return _btn('', () => showDeviceUpdateDialog(p.id, p.displayName),
              raw: translate('qrd_upgrade_device_to')
                  .replaceAll('{from}', '${b!.build}')
                  .replaceAll(
                      '{to}',
                      b.latestVersion.isEmpty
                          ? '${b.latest}'
                          : '${b.latestVersion} (${b.latest})'));
        case 'qrd_restart_device':
          return _btn(
              k, () => qrdConnectWithIntent(context, p.id, kQrdIntentRestart));
        case 'Rename':
          return _btn(k, () => _rename(p));
        case 'Add to Favorites':
          return _btn(k, () async {
            final favs = (await bind.mainGetFav()).toList();
            if (!favs.contains(p.id)) {
              favs.add(p.id);
              await bind.mainStoreFav(favs: favs);
            }
            showToast(translate('Successful'));
          });
        default:
          return _btn(k, () {
            Clipboard.setData(ClipboardData(text: p.id));
            showToast(translate('Copied'));
          });
      }
    }).toList();
  }
}

Peer _asPeer(ServerPeer p) {
  final peer = Peer.loading();
  return Peer(
    id: p.id,
    hash: '',
    password: '',
    username: '',
    hostname: p.hostname,
    platform: p.platform,
    alias: p.alias,
    tags: [],
    forceAlwaysRelay: false,
    rdpPort: '',
    rdpUsername: '',
    loginName: '',
    device_group_name: peer.device_group_name,
    note: '',
  );
}

/// The alias lives on the address-book entry (and the local peer config), as
/// before, so older builds keep reading the same name.
void _rename(ServerPeer p) {
  renameDialog(
      oldName: p.alias,
      onSubmit: (String name) async {
        if (name == p.alias) return;
        if (gFFI.abModel.find(p.id) != null) {
          await gFFI.abModel.changeAlias(id: p.id, alias: name);
        }
        await bind.mainSetPeerAlias(id: p.id, alias: name);
        await gFFI.serverPeersModel.pull(quiet: true);
        showToast(translate('Successful'));
      });
}

/// This device's "rename" is its device name (Settings > General).
void _renameSelf() {
  final cur = bind.mainGetOptionSync(key: kOptQrdDeviceName);
  renameDialog(
      oldName: cur,
      onSubmit: (String name) async {
        final v = cleanQrdDeviceName(name);
        if (v == cur) return;
        await bind.mainSetOption(key: kOptQrdDeviceName, value: v);
        qrdDeviceNameRev.value++;
        await gFFI.serverPeersModel.pull(quiet: true);
        showToast(translate('Successful'));
      });
}

/// The session menu offers "Restart remote device" for these platforms.
bool _canRestart(String platform) =>
    platform == kPeerPlatformWindows ||
    platform == kPeerPlatformMacOS ||
    platform == kPeerPlatformLinux;
