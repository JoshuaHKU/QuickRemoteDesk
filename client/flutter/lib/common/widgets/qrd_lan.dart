// LAN mode (doc 30 stages 0 + 1, b50).
//
// `qrd-lan-mode` = Y: no ID server; this device's encrypted LAN listener
// is on (unless `qrd-lan-listen` = N) and the main window shows only what
// works without a server: Home, Recent, Favorites, LAN, Settings. Devices in
// the LAN list are connected by address, over the encrypted LAN port.
//
// The b49 local option `qrd-no-server` ("no server, IP only") is migrated
// into LAN mode once at start (see [qrdMigrateNoServer]).

import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/desktop/pages/home/nav_rail.dart';
import 'package:flutter_hbb/models/peer_model.dart';
import 'package:flutter_hbb/models/peer_tab_model.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:get/get.dart';

const kOptQrdLanMode = 'qrd-lan-mode';
const kOptQrdLanListen = 'qrd-lan-listen';
const kOptQrdLanPort = 'qrd-lan-port';
const kQrdLanDefaultPort = 21121;

/// The b49 option, read only for the migration.
const kOptQrdNoServerLegacy = 'qrd-no-server';

/// LAN mode as last read; the rail and the home page follow it.
final RxBool qrdLanMode = false.obs;

/// Reads `qrd-lan-mode` again (after it changed) and returns it.
bool qrdRefreshLanMode() {
  qrdLanMode.value = bind.mainGetOptionSync(key: kOptQrdLanMode) == 'Y';
  return qrdLanMode.value;
}

// ------------------------------------------------------------- pure rules

/// The rail's pages. LAN mode drops My devices (it needs the account and
/// the server); [lanPanel] is the user's "show the discovery panel".
List<QrdNav> qrdVisibleNavs({required bool lanMode, required bool lanPanel}) =>
    [
      QrdNav.home,
      if (!lanMode) QrdNav.devices,
      QrdNav.recent,
      QrdNav.favorites,
      if (lanPanel || lanMode) QrdNav.lan,
    ];

/// The page the main window opens on.
QrdNav qrdDefaultNavFor({required bool lanMode, required bool signedIn}) {
  if (lanMode) return QrdNav.lan;
  return signedIn ? QrdNav.devices : QrdNav.home;
}

/// A page picked earlier that LAN mode no longer shows goes to its default.
QrdNav qrdNavInMode(QrdNav n, {required bool lanMode}) =>
    lanMode && n == QrdNav.devices ? QrdNav.lan : n;

/// Server-only parts of the window (account, update entry, network path
/// settings, clipboard relay, address book): shown outside LAN mode only.
bool qrdShowServerUi({required bool lanMode}) => !lanMode;

/// What a LAN-list card connects to. In LAN mode: the device's LAN address
/// (from discovery, or the one typed for a device added by hand); outside
/// it, and for other lists, the ID as before (a failure then offers LAN).
String qrdLanConnectTarget(Peer peer, PeerTabIndex tab,
    {required bool lanMode}) {
  if (tab != PeerTabIndex.lan) return peer.id;
  if (peer.lanManual) return peer.id;
  if (lanMode && peer.lanTarget.isNotEmpty) return peer.lanTarget;
  return peer.id;
}

/// The card's capability label key, '' for none.
String qrdLanCapLabel(Peer peer) {
  if (peer.lanPinned) return 'qrd_lan_pinned';
  switch (peer.lanCap) {
    case 'enc':
      return 'qrd_lan_cap_enc';
    case 'plain':
      return 'qrd_lan_cap_plain';
  }
  return '';
}

/// Whether [s] is an address "Add LAN device" accepts: IPv4 or IPv6, with
/// an optional port (`[v6]:port` for IPv6).
bool qrdIsLanAddress(String s) {
  s = s.trim();
  final v4 =
      RegExp(r'^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(:(\d{1,5}))?$');
  final m = v4.firstMatch(s);
  if (m != null) {
    for (var i = 1; i <= 4; i++) {
      if (int.parse(m.group(i)!) > 255) return false;
    }
    final p = m.group(6);
    return p == null || (int.parse(p) > 0 && int.parse(p) <= 65535);
  }
  final v6port = RegExp(r'^\[([0-9a-fA-F:]+)\]:(\d{1,5})$').firstMatch(s);
  if (v6port != null) {
    final p = int.parse(v6port.group(2)!);
    return v6port.group(1)!.contains(':') && p > 0 && p <= 65535;
  }
  return RegExp(r'^[0-9a-fA-F:]+$').hasMatch(s) &&
      s.contains(':') &&
      s.split(':').length >= 3;
}

/// The b49 → b50 migration rule: what to do with `qrd-no-server`.
/// Returns (set LAN mode, clear the old option).
(bool, bool) qrdNoServerMigration(
    {required String noServer,
    required bool serverConfigured,
    required String lanMode}) {
  if (noServer != 'Y') return (false, false);
  if (serverConfigured) return (false, true);
  return (lanMode.isEmpty, true);
}

/// `qrd-lan-listen` after the switch is set to [on]: the value that means
/// "on" / "off" in the current mode, so a choice made in one mode does not
/// surprise in the other (empty = the mode's default: on in LAN mode, off
/// in server mode).
String qrdLanListenValue({required bool on, required bool lanMode}) {
  if (lanMode) return on ? '' : 'N';
  return on ? 'Y' : '';
}

// ------------------------------------------------------------- actions

/// b49 users who chose "no server, IP only" are in LAN mode from b50 on:
/// the same intent, now encrypted. Their old option is cleared; with a
/// server set meanwhile only that happens.
Future<void> qrdMigrateNoServer() async {
  if (isWeb) return;
  final noServer = bind.mainGetLocalOption(key: kOptQrdNoServerLegacy);
  if (noServer.isEmpty) {
    qrdRefreshLanMode();
    return;
  }
  final (setMode, clear) = qrdNoServerMigration(
      noServer: noServer,
      serverConfigured: !await bind.mainIsUsingPublicServer(),
      lanMode: bind.mainGetOptionSync(key: kOptQrdLanMode));
  if (setMode) {
    await bind.mainSetOption(key: kOptQrdLanMode, value: 'Y');
  }
  if (clear) {
    await bind.mainSetLocalOption(key: kOptQrdNoServerLegacy, value: '');
  }
  qrdRefreshLanMode();
}

/// Turns LAN mode on (clearing the server settings, after a confirmation
/// when one is set) or off. Returns the new state.
Future<bool> qrdSetLanMode(bool on) async {
  if (on) {
    if (!await bind.mainIsUsingPublicServer()) {
      final ok = await gFFI.dialogManager
          .show<bool>((setState, close, context) => CustomAlertDialog(
                title: Text(translate('qrd_lan_title')),
                content: ConstrainedBox(
                    constraints: const BoxConstraints(maxWidth: 460),
                    child: Text(translate('qrd_lan_mode_on_confirm'))),
                actions: [
                  dialogButton('Cancel',
                      onPressed: () => close(false), isOutline: true),
                  dialogButton('OK', onPressed: () => close(true)),
                ],
                onCancel: () => close(false),
                onSubmit: () => close(true),
              ));
      if (ok != true) return qrdRefreshLanMode();
      for (final k in [
        'custom-rendezvous-server',
        'relay-server',
        'api-server',
        'key',
        'qrd-id-servers',
      ]) {
        await bind.mainSetOption(key: k, value: '');
      }
    }
    await bind.mainSetOption(key: kOptQrdLanMode, value: 'Y');
  } else {
    await bind.mainSetOption(key: kOptQrdLanMode, value: '');
  }
  final v = qrdRefreshLanMode();
  if (isDesktop) qrdSelectNav(qrdNavInMode(qrdNav.value, lanMode: v));
  return v;
}

/// Explains LAN mode before the wizard turns it on; true when confirmed.
Future<bool> qrdConfirmLanMode() async {
  final ok = await gFFI.dialogManager.show<bool>((setState, close, context) {
    return CustomAlertDialog(
      title: Text(translate('qrd_lan_title')),
      content: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 480),
        child: Text(translate('qrd_lan_explain')),
      ),
      actions: [
        dialogButton('Cancel', onPressed: () => close(false), isOutline: true),
        dialogButton('OK', onPressed: () => close(true)),
      ],
      onCancel: () => close(false),
      onSubmit: () => close(true),
    );
  });
  return ok == true;
}

/// "Add LAN device": an address (IP or IP:port) and an optional name.
void qrdShowAddLanDeviceDialog() {
  final addr = TextEditingController();
  final name = TextEditingController();
  String err = '';
  gFFI.dialogManager.show((setState, close, context) {
    void submit() {
      final a = addr.text.trim();
      if (!qrdIsLanAddress(a)) {
        setState(() => err = translate('qrd_lan_add_bad'));
        return;
      }
      bind.mainSetCommon(
          key: 'qrd-lan-add',
          value: jsonEncode({'addr': a, 'name': name.text.trim()}));
      close();
    }

    return CustomAlertDialog(
      title: Text(translate('qrd_lan_add')),
      content: ConstrainedBox(
        constraints: const BoxConstraints(minWidth: 380),
        child: Column(mainAxisSize: MainAxisSize.min, children: [
          TextField(
            controller: addr,
            autofocus: true,
            decoration: InputDecoration(
                labelText: translate('qrd_lan_add_addr'),
                hintText: '192.168.1.20',
                errorText: err.isEmpty ? null : err),
          ),
          TextField(
            controller: name,
            decoration:
                InputDecoration(labelText: translate('qrd_lan_add_name')),
          ),
          const SizedBox(height: 8),
          Text(translate('qrd_lan_subnet_hint'),
              style: const TextStyle(fontSize: 12, color: Colors.grey)),
        ]),
      ),
      actions: [
        dialogButton('Cancel', onPressed: close, isOutline: true),
        dialogButton('OK', onPressed: submit),
      ],
      onSubmit: submit,
      onCancel: close,
    );
  });
}

/// One pinned device of the settings list.
class QrdLanPin {
  /// The pin's key (the device public key in hex); "Forget" sends it back.
  final String fp;

  /// The same key as the user-facing fingerprint.
  final String fingerprint;
  final String id;
  final String name;
  final String addr;
  QrdLanPin(this.fp, this.fingerprint, this.id, this.name, this.addr);

  /// Parses the pin list (`pins_json` on the Rust side, newest first); rows
  /// without a key are dropped, malformed JSON gives an empty list.
  static List<QrdLanPin> parse(String json) {
    try {
      final v = jsonDecode(json);
      if (v is! List) return const [];
      return v
          .whereType<Map>()
          .map((e) => QrdLanPin(
                (e['fp'] ?? '').toString(),
                (e['fingerprint'] ?? '').toString(),
                (e['id'] ?? '').toString(),
                (e['name'] ?? '').toString(),
                (e['addr'] ?? '').toString(),
              ))
          .where((p) => p.fp.isNotEmpty)
          .toList();
    } catch (_) {
      return const [];
    }
  }
}

/// Settings › Remote control › LAN devices: the pinned fingerprints, each
/// with "Forget".
class QrdLanPinsList extends StatefulWidget {
  const QrdLanPinsList({Key? key}) : super(key: key);

  @override
  State<QrdLanPinsList> createState() => _QrdLanPinsListState();
}

class _QrdLanPinsListState extends State<QrdLanPinsList> {
  List<QrdLanPin> _pins = const [];

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    final s = await bind.mainGetCommon(key: 'qrd-lan-pins');
    if (mounted) setState(() => _pins = QrdLanPin.parse(s));
  }

  Future<void> _forget(QrdLanPin p) async {
    final ok = await gFFI.dialogManager
        .show<bool>((setState, close, context) => CustomAlertDialog(
              title: Text(translate('qrd_lan_forget')),
              content: Text(translate('qrd_lan_forget_confirm')),
              actions: [
                dialogButton('Cancel',
                    onPressed: () => close(false), isOutline: true),
                dialogButton('qrd_lan_forget', onPressed: () => close(true)),
              ],
              onCancel: () => close(false),
            ));
    if (ok != true) return;
    await bind.mainSetCommon(key: 'qrd-lan-forget', value: p.fp);
    await _load();
  }

  @override
  Widget build(BuildContext context) {
    final small = TextStyle(
        fontSize: 12, color: Theme.of(context).textTheme.bodySmall?.color);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(translate('qrd_lan_pins_tip'), style: small)
            .marginOnly(left: 16, right: 16, bottom: 6),
        if (_pins.isEmpty)
          Text(translate('qrd_lan_pins_empty'), style: small)
              .marginOnly(left: 16, bottom: 8),
        for (final p in _pins)
          ListTile(
            dense: true,
            title: Text(
                [if (p.name.isNotEmpty) p.name, if (p.id.isNotEmpty) p.id]
                    .join(' · '),
                overflow: TextOverflow.ellipsis),
            subtitle: SelectableText('${p.addr}\n${p.fingerprint}',
                style: const TextStyle(fontSize: 11, fontFamily: 'monospace')),
            trailing: TextButton(
                onPressed: () => _forget(p),
                child: Text(translate('qrd_lan_forget'))),
          ),
      ],
    );
  }
}
