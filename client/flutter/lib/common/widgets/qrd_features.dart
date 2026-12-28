// QRDesk account features: second screen, remote wake, access records,
// alerts, blacklist (ported from the legacy 1.6.0 UI), plus the device card
// menu, client updates and the device name.
//
// Server calls go through `mainGetCommon('qrd-user-api:<json>')`
// (src/hbbs_http/qrd_api.rs::user_api), so no bridge function had to be added.

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:get/get.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/common/qrd/qrd_account.dart';
import 'package:flutter_hbb/common/qrd/qrd_api.dart';
import 'package:flutter_hbb/common/widgets/peer_card.dart';
import 'package:flutter_hbb/desktop/widgets/popup_menu.dart';
import 'package:flutter_hbb/consts.dart';
import 'package:flutter_hbb/models/model.dart';
import 'package:flutter_hbb/models/peer_model.dart';
import 'package:flutter_hbb/models/peer_tab_model.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:flutter_hbb/models/server_peers_model.dart';
import 'package:flutter_hbb/models/state_model.dart';

/// Calls the account API on the server through the service process.
/// Returns `{"status":n,"body":...}`, or `{"error":"..."}` when the call
/// could not be made or the answer was not a JSON object; never throws.
Future<Map<String, dynamic>> qrdUserApi(String method, String path,
    [Map<String, dynamic>? body]) async {
  try {
    final raw = await bind.mainGetCommon(
        key: 'qrd-user-api:${jsonEncode({
          'method': method,
          'path': path,
          'body': body ?? {}
        })}');
    final v = jsonDecode(raw);
    if (v is Map<String, dynamic>) return v;
  } catch (e) {
    return {'error': e.toString()};
  }
  return {'error': 'bad response'};
}

/// The body when the call worked and the server reported no error, else null
/// (and a toast with the translated reason; the raw detail is only logged).
Future<dynamic> _call(String method, String path,
    [Map<String, dynamic>? body]) async {
  final r = parseQrdAnswer(await qrdUserApi(method, path, body));
  if (!r.ok) {
    logQrdError('$method $path', r);
    showToast(translate(r.errorKey));
    return null;
  }
  return r.data;
}

/// Asks before an action that affects another device.
Future<bool> _confirm(String titleKey, String text,
    {OverlayDialogManager? dm}) async {
  final r = await (dm ?? gFFI.dialogManager).show<bool>((setState, close, ctx) {
    return CustomAlertDialog(
      title: Text(translate(titleKey)),
      content: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 420), child: Text(text)),
      actions: [
        dialogButton('Cancel', onPressed: () => close(false), isOutline: true),
        dialogButton('OK', onPressed: () => close(true)),
      ],
      onCancel: () => close(false),
      onSubmit: () => close(true),
    );
  });
  return r == true;
}

/// Features that need a desktop device (wake proxies, the audit API's
/// dialogs, pushing updates). Mobile and web hide them.
enum QrdFeature { wake, accessRecords, updateDevice, secondScreen }

/// Whether [f] can be offered on this platform.
bool qrdFeatureAvailable(QrdFeature f) {
  switch (f) {
    case QrdFeature.wake:
    case QrdFeature.accessRecords:
    case QrdFeature.updateDevice:
    case QrdFeature.secondScreen:
      return isDesktop;
  }
}

/// UTC "2026-11-29T14:12:12Z" -> local "11-29 22:12:12".
String _localTime(dynamic s) {
  if (s is! String || s.isEmpty) return '';
  final t = DateTime.tryParse(s);
  if (t == null) return s;
  final l = t.toLocal();
  String two(int n) => n.toString().padLeft(2, '0');
  return '${two(l.month)}-${two(l.day)} ${two(l.hour)}:${two(l.minute)}:${two(l.second)}';
}

/// Human-readable length of a session from two ISO times (`end` null: still
/// running); empty when a time does not parse.
String _duration(dynamic start, dynamic end) {
  final a = DateTime.tryParse(start ?? '');
  final b = end == null ? DateTime.now() : DateTime.tryParse(end);
  if (a == null || b == null) return '';
  final m = b.difference(a).inMinutes;
  if (m < 1) return translate('qrd_dur_lt1');
  if (m < 60) return translate('qrd_dur_min').replaceAll('{m}', '$m');
  return translate('qrd_dur_hm')
      .replaceAll('{h}', '${m ~/ 60}')
      .replaceAll('{m}', '${m % 60}');
}

// ---------------------------------------------------------------- connect intent

/// Entries that are a normal connection plus something else ("Watch": this
/// side sends no input; "Restart..." of a device that is not of this account:
/// the session menu's restart dialog once the peer info arrives). Neither is
/// persisted as a session setting (legacy 1.6.0 trap: the view-only toggle is).
///
/// "Watch" goes along with the request to connect, as the session has to know
/// it before it logs in. "Restart" is a one-shot, time-stamped peer option,
/// read and cleared by the session (model.dart).
const kQrdIntentWatch = 'watch';
const kQrdIntentRestart = 'restart';
const _kQrdIntentKey = 'qrd-connect-intent';

/// A request older than this is ignored: the connection it was for never
/// started a new session (e.g. a window for that peer was already open).
const _kQrdIntentMaxAge = 30;

/// Connects to [id] for [intent].
Future<void> qrdConnectWithIntent(
    BuildContext context, String id, String intent) async {
  if (intent == kQrdIntentWatch) {
    connect(context, id, viewOnly: true);
    return;
  }
  // The session looks under the ID that `connect` makes of it.
  final name = await bind.mainHandleRelayId(id: id.replaceAll(' ', ''));
  final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
  await bind.mainSetPeerOption(
      id: name, key: _kQrdIntentKey, value: '$intent|$now');
  // ignore: use_build_context_synchronously
  connect(context, id);
}

/// Reads and clears the pending intent for [id]; null when there is none or
/// it is too old.
Future<String?> qrdTakeConnectIntent(String id) async {
  final v = await bind.mainGetPeerOption(id: id, key: _kQrdIntentKey);
  if (v.isEmpty) return null;
  await bind.mainSetPeerOption(id: id, key: _kQrdIntentKey, value: '');
  final parts = v.split('|');
  if (parts.length < 2) return null;
  final ts = int.tryParse(parts[1]) ?? 0;
  final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
  if ((now - ts).abs() > _kQrdIntentMaxAge) return null;
  return parts[0];
}

// ---------------------------------------------------------------- second screen

/// Peer card entry "Connect as second screen...". Writes a one-shot, time-stamped
/// peer option (client.rs::qrd_second_screen_request) and connects normally.
void showSecondScreenDialog(
    BuildContext context, Peer peer, PeerTabIndex tab) async {
  final last = await bind.mainGetPeerOption(
      id: peer.id, key: 'qrd-second-screen-placement');
  var placement = int.tryParse(last) ?? 0;
  var allowInput = false;
  gFFI.dialogManager.show((setState, close, ctx) {
    submit() async {
      await bind.mainSetPeerOption(
          id: peer.id, key: 'qrd-second-screen-placement', value: '$placement');
      final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
      await bind.mainSetPeerOption(
          id: peer.id,
          key: 'qrd-second-screen',
          value: '$placement|$now|${allowInput ? 1 : 0}');
      close();
      // ignore: use_build_context_synchronously
      connectInPeerTab(context, peer, tab);
    }

    Widget opt(int v, String label) => RadioListTile<int>(
          dense: true,
          contentPadding: EdgeInsets.zero,
          value: v,
          groupValue: placement,
          onChanged: (x) => setState(() => placement = x ?? 0),
          title: Text(translate(label)),
        );
    return CustomAlertDialog(
      title: Text(translate('qrd_second_screen')),
      content: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 420),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(translate('qrd_second_screen_tip')),
            const SizedBox(height: 8),
            Text(translate('qrd_second_screen_where'),
                style: const TextStyle(fontWeight: FontWeight.bold)),
            opt(0, 'qrd_place_right'),
            opt(1, 'qrd_place_left'),
            opt(2, 'qrd_place_above'),
            opt(3, 'qrd_place_below'),
            CheckboxListTile(
              dense: true,
              contentPadding: EdgeInsets.zero,
              value: allowInput,
              onChanged: (v) => setState(() => allowInput = v ?? false),
              title: Text(translate('qrd_second_screen_input')),
            ),
          ],
        ),
      ),
      actions: [
        dialogButton('Cancel', onPressed: close, isOutline: true),
        dialogButton('Connect', onPressed: submit),
      ],
      onCancel: close,
      onSubmit: submit,
    );
  });
}

/// Called once per session after the peer info arrives. If this connection was
/// started as a second screen: full screen, and input blocked in this window
/// only unless the user asked for input. Nothing is persisted, so there is
/// nothing to restore; qrdSecondScreenEnd only clears the one-shot request.
Future<void> qrdSecondScreenBegin(FFI ffi, PeerInfo pi) async {
  final id = ffi.id;
  final v = await bind.mainGetPeerOption(id: id, key: 'qrd-second-screen');
  final parts = v.split('|');
  if (parts.length < 2) return;
  final ts = int.tryParse(parts[1]) ?? 0;
  final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
  if ((now - ts).abs() > 60) return;
  if (!pi.qrdSecondScreen) {
    showToast(translate('qrd_second_screen_unsupported'));
    return;
  }
  ffi.ffiModel.qrdSecondScreen = true;
  final allowInput = parts.length > 2 && parts[2] == '1';
  // "View only" for this session only: block input in this window, nothing else.
  // Not the view-only toggle: that is a persisted peer option, and it also asks
  // the controlled side to disable keyboard and mouse for the connection. A
  // session that ended without restoring it left every later connection to the
  // Mac unable to type or click (win-1, 2026-11-30).
  ffi.ffiModel.qrdLocalViewOnly = !allowInput;
  if (!allowInput) ffi.ffiModel.setViewOnly(id, true);
  // Keep the request fresh while the session lives, so an automatic reconnect
  // asks for a second screen again; qrdSecondScreenEnd clears it. A crashed
  // app leaves a value that expires after 60 s (client.rs).
  ffi.ffiModel.qrdSecondScreenTimer?.cancel();
  ffi.ffiModel.qrdSecondScreenTimer =
      Timer.periodic(const Duration(seconds: 30), (_) {
    final t = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    bind.mainSetPeerOption(
        id: id,
        key: 'qrd-second-screen',
        value: '${parts[0]}|$t|${allowInput ? 1 : 0}');
  });
  if (isDesktop) stateGlobal.setFullscreen(true);
}

/// Ends second-screen mode for [ffi]'s session, if it is on.
void qrdSecondScreenEnd(FFI ffi) {
  if (!ffi.ffiModel.qrdSecondScreen) return;
  ffi.ffiModel.qrdSecondScreen = false;
  ffi.ffiModel.qrdSecondScreenTimer?.cancel();
  ffi.ffiModel.qrdSecondScreenTimer = null;
  bind.mainSetPeerOption(id: ffi.id, key: 'qrd-second-screen', value: '');
  ffi.ffiModel.qrdLocalViewOnly = false;
}

// ---------------------------------------------------------------- remote wake

ServerPeer? _rosterPeer(String id) {
  for (final x in gFFI.serverPeersModel.peers) {
    if (x.id == id) return x;
  }
  return null;
}

/// The `mainGetCommon` key for a local wake of [id], carrying its MACs and
/// subnets from the server roster ([p]); [dry] only counts the routes.
String _wakeReq(String id, ServerPeer? p, bool dry) =>
    'qrd-wake-local:${jsonEncode({
          'id': id,
          'macs': p?.macs ?? const [],
          'subnets': p?.subnets ?? const [],
          'dry': dry,
        })}';

/// Sends the wake packet from this computer, or with [dry] counts the ways it
/// could; 0 when there is none.
Future<int> qrdWakeFromHere(String id, ServerPeer? peer,
        {required bool dry}) async =>
    int.tryParse(await bind.mainGetCommon(key: _wakeReq(id, peer, dry))) ?? 0;

/// Per device: (local wake routes, when counted), see [qrdLocalWakeRoutes].
final Map<String, (int, DateTime)> _localWakeCache = {};

/// Unified wake: how many local routes reach [id] -- its subnet
/// from the server roster, or LAN discovery. Cached for 30 s: card builds
/// call this, and enumerating interfaces is not free.
int qrdLocalWakeRoutes(String id) {
  final c = _localWakeCache[id];
  if (c != null && DateTime.now().difference(c.$2).inSeconds < 30) return c.$1;
  final n = int.tryParse(
          bind.mainGetCommonSync(key: _wakeReq(id, _rosterPeer(id), true))) ??
      0;
  _localWakeCache[id] = (n, DateTime.now());
  return n;
}

/// Whether an offline device of the roster can be woken at all: from this
/// machine (same subnet) or by the server through a proxy device.
bool qrdCanWake(ServerPeer p) => !p.online && qrdWakeable(p);

/// The same without asking whether it is offline, for who knows that better than the roster.
bool qrdWakeable(ServerPeer p) =>
    qrdFeatureAvailable(QrdFeature.wake) &&
    (p.wakeable || qrdLocalWakeRoutes(p.id) > 0);

/// How long a device gets between its first sign of life and a connection.
const kQrdWakeSettle = Duration(seconds: 3);

/// Whether only this computer can wake the device, so the server need not be
/// asked. [forSession]: a connection just failed. The roster is then no guide:
/// it can still call the device online, while the server itself knows better
/// (doc 70 §3.3).
bool qrdWakeOnlyHere(
        {required int sent,
        required ServerPeer? peer,
        required bool forSession}) =>
    sent > 0 && (forSession ? peer == null : peer != null && !peer.wakeable);

/// What to say when the server refuses to wake a device.
String qrdWakeErrorKey(QrdResult<dynamic> r, {required bool forSession}) =>
    forSession && r.code == 'already_online' ? 'qrd_cf_soon' : r.errorKey;

/// Wakes device [id]: first from this machine on the device's own subnet,
/// then through the server (a proxy device).
///
/// For a session that could not connect: [peer] and [dialogManager] of its
/// window, [onOnline] once the device is up (unless the user closed the dialog
/// before), or [onSentHere] when nobody will tell. [wanted] is asked before
/// anything is shown: meanwhile the window may have turned to something else,
/// such as the box to unlock the device's disk.
Future<void> showRemoteWakeDialog(String id, String name,
    {ServerPeer? peer,
    OverlayDialogManager? dialogManager,
    VoidCallback? onOnline,
    VoidCallback? onSentHere,
    bool Function()? wanted}) async {
  final forSession = onOnline != null;
  final sp = forSession ? peer : _rosterPeer(id);
  // Local half first: only out of interfaces on the device's own subnet.
  final local = await qrdWakeFromHere(id, sp, dry: false);
  if (wanted?.call() == false) return;
  void localOnly() {
    showToast(translate('qrd_wake_sent')
        .replaceAll('{by}', translate('qrd_wake_local')));
    onSentHere?.call();
  }

  if (qrdWakeOnlyHere(sent: local, peer: sp, forSession: forSession)) {
    localOnly();
    return;
  }
  final r =
      parseQrdAnswer(await qrdUserApi('POST', '/api/qrd/wake', {'id': id}));
  if (wanted?.call() == false) return;
  if (!r.ok) {
    if (local > 0) {
      localOnly();
    } else {
      logQrdError('POST /api/qrd/wake', r);
      showToast(translate(qrdWakeErrorKey(r, forSession: forSession)));
    }
    return;
  }
  final start = r.data;
  if (start is! Map) return;
  final task = start['task'] as String? ?? '';
  final proxies = ((start['proxies'] as List?) ?? [])
      .map((p) =>
          (p['name'] as String?)?.isNotEmpty == true ? p['name'] : p['id'])
      .join(', ');
  var status = 'queued';
  var by = proxies;
  Timer? timer;
  // The poll timer must stop however the dialog is closed, and a poll that
  // was in flight then must not touch the closed dialog (doc 29d [03]).
  var closed = false;
  var told = false;
  await (dialogManager ?? gFFI.dialogManager).show((setState, close, ctx) {
    timer ??= Timer.periodic(const Duration(seconds: 3), (t) async {
      // F-06 (doc 39, fixed with doc 46): values from the server are encoded
      // before they go back into a path or query.
      final r = parseQrdAnswer(await qrdUserApi(
          'GET', '/api/qrd/wake/${Uri.encodeComponent(task)}'));
      if (closed) return;
      final b = r.data;
      if (b is Map && b['status'] is String) {
        setState(() {
          status = b['status'];
          final d = b['detail'];
          if (d is Map && d['by'] != null) by = d['by'].toString();
        });
        if (['online', 'timeout', 'failed'].contains(status)) t.cancel();
        if (status == 'online' && onOnline != null && !told) {
          told = true;
          Timer(kQrdWakeSettle, () {
            if (closed) return;
            close();
            onOnline();
          });
        }
      }
    });
    Widget step(String key, bool done, bool active) => ListTile(
          dense: true,
          leading: done
              ? const Icon(Icons.check_circle, color: Colors.green)
              : (active
                  ? const SizedBox(
                      width: 20,
                      height: 20,
                      child: CircularProgressIndicator(strokeWidth: 2))
                  : const Icon(Icons.radio_button_unchecked)),
          title: Text(translate(key).replaceAll('{by}', by)),
        );
    final sent = ['sent', 'online'].contains(status);
    return CustomAlertDialog(
      title: Text('${translate('qrd_wake')} $name'),
      content: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 420),
        child: Column(mainAxisSize: MainAxisSize.min, children: [
          step('qrd_wake_queued', true, false),
          step('qrd_wake_sent', sent, status == 'queued'),
          step('qrd_wake_online', status == 'online', status == 'sent'),
          if (status == 'timeout' || status == 'failed')
            Text(translate('qrd_wake_$status'),
                style: const TextStyle(color: Colors.red)),
        ]),
      ),
      actions: [
        dialogButton('Close', onPressed: () {
          timer?.cancel();
          close();
        }),
      ],
      onCancel: () {
        timer?.cancel();
        close();
      },
    );
  }).whenComplete(() => closed = true);
  timer?.cancel();
}

// ---------------------------------------------------------------- access records

/// Access records from the server, optionally for one [deviceId].
void showAccessRecordsDialog({String? deviceId}) async {
  var kind = 'conn';
  var device = deviceId ?? '';
  List<dynamic> items = [];
  dynamic next;
  var loading = false;
  var inited = false;
  // One controller for the dialog's life (it was recreated on every
  // rebuild, losing the cursor and half-typed text).
  final deviceCtl = TextEditingController(text: device);

  Future<void> load(StateSetter setState, {bool more = false}) async {
    if (loading) return;
    setState(() => loading = true);
    var path = '/api/qrd/audit?kind=$kind&limit=50';
    if (device.isNotEmpty)
      path += '&device=${Uri.encodeQueryComponent(device)}';
    // F-06 (doc 39): the server's cursor is encoded, so it cannot add
    // parameters of its own.
    if (more && next != null) {
      path += '&before=${Uri.encodeQueryComponent('$next')}';
    }
    final b = await _call('GET', path);
    setState(() {
      loading = false;
      if (b is Map) {
        final got = (b['items'] as List?) ?? [];
        items = more ? [...items, ...got] : got;
        next = b['next'];
      }
    });
  }

  gFFI.dialogManager.show((setState, close, ctx) {
    if (!inited) {
      inited = true;
      Future.microtask(() => load(setState));
    }
    Widget row(dynamic x) {
      if (kind == 'conn') {
        final who = '${x['peer_name'] ?? ''} ${x['peer_id'] ?? ''}'.trim();
        final authed = x['auth_at'] != null;
        return ListTile(
          dense: true,
          title: Text(
              '${_localTime(x['start'] ?? x['auth_at'])}  ${x['device_name'] ?? x['device']}  ←  ${who.isEmpty ? translate('qrd_unauthenticated') : who}'),
          subtitle: Text([
            x['ip'] ?? '',
            if (authed) x['auth'] ?? '',
            if (authed) _duration(x['start'] ?? x['auth_at'], x['end']),
            if (!authed) translate('qrd_attempt_only'),
          ].where((s) => s.toString().isNotEmpty).join(' · ')),
          trailing: x['live'] == true
              ? dialogButton('qrd_disconnect', onPressed: () async {
                  if (!await _confirm(
                      'qrd_disconnect',
                      translate('qrd_disconnect_confirm')
                          .replaceAll('{who}', who))) {
                    return;
                  }
                  final r = await _call('POST', '/api/qrd/disconnect',
                      {'id': x['device'], 'conn_id': x['conn_id']});
                  if (r != null) showToast(translate('qrd_disconnect_sent'));
                })
              : null,
        );
      }
      if (kind == 'alarm') {
        final info = x['info'];
        return ListTile(
          dense: true,
          leading: const Icon(Icons.warning_amber, color: Colors.orange),
          title: Text(
              '${_localTime(x['at'])}  ${x['device_name'] ?? x['device']}  ${x['name'] ?? ''}'),
          subtitle: Text(info is Map
              ? (info['ip'] ?? info['id'] ?? '').toString()
              : '$info'),
        );
      }
      final info = x['info'];
      return ListTile(
        dense: true,
        title: Text(
            '${_localTime(x['at'])}  ${x['device_name'] ?? x['device']}  ${x['typ'] == 0 ? '→' : '←'}  ${x['peer_id'] ?? ''}'),
        subtitle: Text(
            '${x['path'] ?? ''}  ${info is Map ? '${info['num'] ?? ''} ${translate('qrd_files')}' : ''}'),
      );
    }

    return CustomAlertDialog(
      title: Row(children: [
        Expanded(child: Text(translate('qrd_access_records'))),
        IconButton(
            tooltip: translate('qrd_notify_settings'),
            icon: const Icon(Icons.notifications_active_outlined),
            onPressed: showNotifySettingsDialog),
        IconButton(
            tooltip: translate('qrd_blacklist'),
            icon: const Icon(Icons.block),
            onPressed: showBlacklistDialog),
        IconButton(
            tooltip: translate('qrd_refresh'),
            icon: const Icon(Icons.refresh),
            onPressed: () => load(setState)),
      ]),
      content: SizedBox(
        width: 680,
        height: 460,
        child: Column(children: [
          Row(children: [
            for (final k in ['conn', 'file', 'alarm'])
              Padding(
                padding: const EdgeInsets.only(right: 8),
                child: ChoiceChip(
                  label: Text(translate('qrd_records_$k')),
                  selected: kind == k,
                  onSelected: (_) {
                    setState(() => kind = k);
                    load(setState);
                  },
                ),
              ),
            const Spacer(),
            SizedBox(
              width: 180,
              child: TextField(
                controller: deviceCtl,
                decoration: InputDecoration(
                    isDense: true, hintText: translate('qrd_filter_device')),
                onSubmitted: (v) {
                  device = v.trim();
                  load(setState);
                },
              ),
            ),
          ]),
          const Divider(),
          Expanded(
            child: items.isEmpty
                ? Center(
                    child: loading
                        ? const CircularProgressIndicator()
                        : Text(translate('qrd_no_records')))
                : ListView.builder(
                    itemCount: items.length + (next != null ? 1 : 0),
                    itemBuilder: (c, i) => i < items.length
                        ? row(items[i])
                        : TextButton(
                            onPressed: () => load(setState, more: true),
                            child: Text(translate('qrd_load_more'))),
                  ),
          ),
        ]),
      ),
      actions: [dialogButton('Close', onPressed: close)],
      onCancel: close,
    );
  });
}

// ---------------------------------------------------------------- notifications

/// The account's notification settings on the server.
void showNotifySettingsDialog() async {
  final cfg = await _call('GET', '/api/qrd/notify');
  if (cfg is! Map) return;
  // `secret` and `saved` (the URL it belongs to) come from the server; only a wish for a
  // new secret (`rotate`) is sent back (doc 38 C).
  List<Map<String, dynamic>> fromServer(dynamic v) => [
        for (final c in (v as List? ?? []))
          {
            'kind': c['kind'],
            'url': TextEditingController(text: c['url']),
            'saved': c['url'],
            'secret': c['secret'],
          }
      ];
  final channels = fromServer(cfg['channels']);
  var closed = false;
  final flags = <String, bool>{
    for (final k in [
      'on_auth',
      'on_alarm',
      'on_close',
      'on_file',
      'skip_same_account'
    ])
      k: cfg[k] == true
  };
  Map<String, dynamic> payload() => {
        'channels': [
          for (final c in channels)
            if ((c['url'] as TextEditingController).text.trim().isNotEmpty)
              {
                'kind': c['kind'],
                'url': (c['url'] as TextEditingController).text.trim(),
                // Tells two channels with the same URL apart.
                if (c['rotate'] == true)
                  'rotate': true
                else if (c['secret'] != null &&
                    (c['url'] as TextEditingController).text.trim() ==
                        c['saved'])
                  'secret': c['secret'],
              }
        ],
        ...flags,
      };

  /// Saves; null when that failed, else whether there are secrets to pass on now.
  Future<bool?> save(StateSetter setState) async {
    final known = {for (final c in channels) c['secret']};
    String url(Map c) => (c['url'] as TextEditingController).text.trim();
    final sent = [
      for (final c in channels)
        if (url(c).isNotEmpty) (c, url(c))
    ];
    final r = await _call('POST', '/api/qrd/notify', payload());
    if (r == null) return null;
    final stored = r is Map ? (r['channels'] as List? ?? []) : [];
    var fresh = false;
    void take() {
      // In the order sent; the server leaves out what is not an http address.
      var i = 0;
      for (final (c, sentUrl) in sent) {
        if (i >= stored.length || stored[i]['url'] != sentUrl) continue;
        final secret = stored[i++]['secret'];
        fresh |= secret != null && !known.contains(secret);
        c['saved'] = sentUrl;
        c['secret'] = secret;
        c['rotate'] = null;
      }
    }

    // The dialog may have been closed, or edited, while the request ran.
    closed ? take() : setState(take);
    return fresh;
  }

  Widget secretRow(Map<String, dynamic> c, StateSetter setState) {
    final secret = c['secret'] as String;
    final changed =
        (c['url'] as TextEditingController).text.trim() != c['saved'];
    final String text;
    if (c['rotate'] == true) {
      text = translate('qrd_wh_rotated');
    } else if (changed) {
      text = translate('qrd_wh_url_changed');
    } else {
      text = '${translate('qrd_wh_secret')}: '
          '${c['shown'] == true ? secret : 'whsec_••••${secret.substring(secret.length - 4)}'}';
    }
    return Padding(
      padding: const EdgeInsets.only(left: 12),
      child: Row(children: [
        Expanded(
            child: SelectableText(text, style: const TextStyle(fontSize: 12))),
        if (c['rotate'] != true && !changed) ...[
          IconButton(
              iconSize: 16,
              tooltip: translate('qrd_wh_show'),
              icon: Icon(c['shown'] == true
                  ? Icons.visibility_off_outlined
                  : Icons.visibility_outlined),
              onPressed: () => setState(() => c['shown'] = c['shown'] != true)),
          IconButton(
              iconSize: 16,
              tooltip: translate('Copy to clipboard'),
              icon: const Icon(Icons.copy_outlined),
              onPressed: () {
                Clipboard.setData(ClipboardData(text: secret));
                showToast(translate('Copied'));
              }),
          IconButton(
              iconSize: 16,
              tooltip: translate('qrd_wh_rotate'),
              icon: const Icon(Icons.autorenew),
              onPressed: () async {
                if (await _confirm(
                    'qrd_wh_rotate', translate('qrd_wh_rotate_confirm'))) {
                  setState(() => c['rotate'] = true);
                }
              }),
        ],
      ]),
    );
  }

  await gFFI.dialogManager.show((setState, close, ctx) {
    return CustomAlertDialog(
      title: Text(translate('qrd_notify_settings')),
      content: SizedBox(
        width: 560,
        child: SingleChildScrollView(
          child: Column(mainAxisSize: MainAxisSize.min, children: [
            for (final c in channels) ...[
              Row(children: [
                DropdownButton<String>(
                  value: c['kind'],
                  items: [
                    for (final k in ['wecom', 'bark', 'webhook'])
                      DropdownMenuItem(
                          value: k, child: Text(translate('qrd_ch_$k')))
                  ],
                  onChanged: (v) => setState(() => c['kind'] = v),
                ),
                const SizedBox(width: 8),
                Expanded(
                    child: TextField(
                        controller: c['url'],
                        onChanged: (_) => setState(() {}),
                        decoration: const InputDecoration(
                            isDense: true, hintText: 'https://...'))),
                IconButton(
                    icon: const Icon(Icons.delete_outline),
                    onPressed: () => setState(() => channels.remove(c))),
              ]),
              if (c['kind'] == 'webhook' && c['secret'] is String)
                secretRow(c, setState),
            ],
            Align(
              alignment: Alignment.centerLeft,
              child: TextButton.icon(
                icon: const Icon(Icons.add),
                label: Text(translate('qrd_add_channel')),
                onPressed: () => setState(() => channels
                    .add({'kind': 'wecom', 'url': TextEditingController()})),
              ),
            ),
            const Divider(),
            for (final k in flags.keys)
              CheckboxListTile(
                dense: true,
                contentPadding: EdgeInsets.zero,
                value: flags[k],
                onChanged: (v) => setState(() => flags[k] = v ?? false),
                title: Text(translate('qrd_notify_$k')),
              ),
          ]),
        ),
      ),
      actions: [
        dialogButton('qrd_send_test', isOutline: true, onPressed: () async {
          if (await save(setState) == null) return;
          final r = await _call('POST', '/api/qrd/notify/test');
          if (r is Map) {
            final res = (r['results'] as List? ?? []);
            showToast(res.isEmpty
                ? translate('qrd_no_channel')
                : res
                    .map((x) =>
                        '${translate('qrd_ch_${x['kind']}')}: ${x['ok'] == true ? 'OK' : '✗'}')
                    .join('  '));
          }
        }),
        dialogButton('Cancel', onPressed: close, isOutline: true),
        dialogButton('Save', onPressed: () async {
          // Stays open with a new secret: the receiver needs it.
          switch (await save(setState)) {
            case true:
              showToast(translate('qrd_wh_saved'));
            case false:
              if (!closed) close();
            case null:
          }
        }),
      ],
      onCancel: close,
    );
  });
  closed = true;
}

// ---------------------------------------------------------------- blacklist

/// The account's blacklist on the server.
void showBlacklistDialog() async {
  final bl = await _call('GET', '/api/qrd/blacklist');
  if (bl is! Map) return;
  final ids =
      TextEditingController(text: ((bl['ids'] as List?) ?? []).join('\n'));
  final ips =
      TextEditingController(text: ((bl['ips'] as List?) ?? []).join('\n'));
  List<String> lines(TextEditingController c) => c.text
      .split(RegExp(r'[\s,]+'))
      .map((s) => s.trim())
      .where((s) => s.isNotEmpty)
      .toList();
  gFFI.dialogManager.show((setState, close, ctx) {
    return CustomAlertDialog(
      title: Text(translate('qrd_blacklist')),
      content: SizedBox(
        width: 520,
        child: Column(mainAxisSize: MainAxisSize.min, children: [
          Text(translate('qrd_blacklist_tip'),
              style: const TextStyle(fontSize: 12)),
          const SizedBox(height: 8),
          TextField(
            controller: ips,
            minLines: 3,
            maxLines: 6,
            decoration: InputDecoration(
                labelText: translate('qrd_blacklist_ips'),
                hintText: '203.0.113.9\n198.51.100.0/24'),
          ),
          TextField(
            controller: ids,
            minLines: 2,
            maxLines: 4,
            decoration:
                InputDecoration(labelText: translate('qrd_blacklist_ids')),
          ),
        ]),
      ),
      actions: [
        dialogButton('Cancel', onPressed: close, isOutline: true),
        dialogButton('Save', onPressed: () async {
          final raw = await qrdUserApi('POST', '/api/qrd/blacklist',
              {'ids': lines(ids), 'ips': lines(ips)});
          final r = parseQrdAnswer(raw);
          // Any error in the answer is a failed save, not only bad_ip.
          if (!r.ok) {
            logQrdError('save blacklist', r);
            final b = raw['body'];
            final items = (b is Map && b['items'] is List)
                ? (b['items'] as List)
                : const [];
            showToast(items.isEmpty
                ? translate(r.errorKey)
                : '${translate(r.errorKey)}: ${items.join(', ')}');
            return;
          }
          showToast(translate('qrd_blacklist_saved'));
          close();
        }),
      ],
      onCancel: close,
    );
  });
}

// ---------------------------------------------------------------- peer card menu

/// Extra peer-card menu entries (peer_card.dart). `peer.online` is only known in
/// the lists that track it; elsewhere wake is offered regardless.
List<MenuEntryBase<String>> qrdPeerActions(
    BuildContext context, Peer peer, PeerTabIndex tab, EdgeInsets padding) {
  final items = <MenuEntryBase<String>>[];
  if (qrdFeatureAvailable(QrdFeature.secondScreen) &&
      peer.platform == kPeerPlatformMacOS) {
    items.add(MenuEntryButton<String>(
      childBuilder: (style) =>
          Text(translate('qrd_second_screen_menu'), style: style),
      proc: () => showSecondScreenDialog(context, peer, tab),
      padding: padding,
      dismissOnClicked: true,
    ));
  }
  if (gFFI.userModel.userName.value.isNotEmpty) {
    final sp = gFFI.serverPeersModel.peers.where((p) => p.id == peer.id);
    if (!peer.online && sp.isNotEmpty && qrdCanWake(sp.first)) {
      items.add(MenuEntryButton<String>(
        childBuilder: (style) => Text(translate('qrd_wake'), style: style),
        proc: () => showRemoteWakeDialog(
            peer.id, peer.alias.isNotEmpty ? peer.alias : peer.hostname),
        padding: padding,
        dismissOnClicked: true,
      ));
    }
    if (qrdFeatureAvailable(QrdFeature.accessRecords))
      items.add(MenuEntryButton<String>(
        childBuilder: (style) =>
            Text(translate('qrd_access_records'), style: style),
        proc: () => showAccessRecordsDialog(deviceId: peer.id),
        padding: padding,
        dismissOnClicked: true,
      ));
    if (qrdFeatureAvailable(QrdFeature.updateDevice))
      items.add(MenuEntryButton<String>(
        childBuilder: (style) =>
            Text(translate('qrd_update_device'), style: style),
        proc: () => showDeviceUpdateDialog(
            peer.id, peer.alias.isNotEmpty ? peer.alias : peer.hostname),
        padding: padding,
        dismissOnClicked: true,
      ));
  }
  return items;
}

// ---------------------------------------------------------------- updates (legacy 1.7)
//
// The `--server` process owns the update
// (it has the device key and runs the heartbeat); the window only asks it, via
// `mainGetCommon('qrd-update:<state|check|install|skip>')` (src/qrd_update.rs).

/// Options: check for updates automatically / install them automatically.
const kOptQrdUpdateCheck = 'qrd-update-check';
const kOptQrdUpdateAuto = 'qrd-update-auto';
const kOptQrdUpdateChannel = 'qrd-update-channel';

/// Doc 89f U1: the channel option written by the phone's "receive test builds" switch. Always
/// written out, never left empty: an empty one would be pinned by the server's word again.
///
/// 文档 89f U1：手机“接收测试版”开关写入的渠道选项。总是明确写，不留空：留空会在下一次检查时又被
/// 服务端的话固定。
String qrdChannelOptionFor(bool test) => test ? 'test' : 'stable';

/// Doc 92 §J J1: what the phone's "Enable TCP tunneling" switch reads and
/// writes. `enable-tunnel` is allowed unless explicitly refused -- unset
/// counts as allowed, like every enable- option -- and the switch always
/// writes an explicit Y / N (like the channel option, doc 89f U1: an empty
/// value would leave the choice unrecorded, and `bool2option` writes '' for
/// "on" on a non-custom client). b85 let the phone see a "port forwarding"
/// connection card with no way to refuse it; this switch is that missing
/// refusal.
///
/// 文档 92 §J J1：手机“允许端口转发”开关的读与写。`enable-tunnel` 未设置即视为允许
/// （enable- 前缀语义）；开关始终写明确的 Y/N（与渠道选项同理，文档 89f U1：空值
/// 等于没记录，且非定制客户端下 `bool2option` 对“开”写的就是空串）。b85 起手机能
/// 看到“端口转发”连接卡片却无处拒绝，此开关补上这个缺口。
bool qrdTunnelAllowedFromOption(String raw) =>
    option2bool(kOptionEnableTunnel, raw);

String qrdTunnelOptionFor(bool allowed) => allowed ? 'Y' : 'N';

/// Doc 92 §J J2: the change-password entry needs a signed-in account
/// (`/api/password` carries the bearer token), on the phone as on the
/// desktop.
///
/// 文档 92 §J J2：改密入口需已登录（`/api/password` 要带令牌），手机与桌面同。
bool qrdShowChangePasswordEntry(String userName) => userName.isNotEmpty;

/// Doc 89f U2: the text of a failed update for the `failure` kind the core gives; the raw error
/// never reaches the screen (it can carry the download URL). `android` picks how to change the
/// channel. The permission kind keeps the plain text: its own hint is shown below it.
///
/// 文档 89f U2：按核心给的 `failure` 类别给出更新失败的说明；原始错误不上屏（可能带下载地址）。
/// `android` 决定怎样改渠道。权限类仍用一般文字：下面另有专门的提示。
String qrdUpdateFailureKey(Object? kind, {required bool android}) {
  switch (kind) {
    case 'channel':
      return android
          ? 'qrd_update_fail_channel_android'
          : 'qrd_update_fail_channel_desktop';
    case 'too_old':
      return 'qrd_update_fail_too_old';
    case 'expired':
      return 'qrd_update_fail_expired';
    case 'clock':
      return 'qrd_update_fail_clock';
    case 'cancelled':
      return 'qrd_update_fail_cancelled';
    case 'storage':
      return 'qrd_update_fail_storage';
    case 'network':
      return 'qrd_update_fail_network';
    default:
      return 'qrd_update_failed';
  }
}

/// The text of the failed phase: no room on the disk first (its numbers say most), then the
/// failure kind. 失败阶段的文字：先看磁盘空间不足（带具体数字），再按失败类别。
String qrdUpdateFailedText(Map s, {bool? android}) {
  final room = qrdUpdateNoRoom(s);
  if (room != null) {
    return translate('qrd_update_no_room')
        .replaceAll('{d}', room.disk)
        .replaceAll('{n}', '${room.need}')
        .replaceAll('{f}', '${room.free}');
  }
  return translate(
      qrdUpdateFailureKey(s['failure'], android: android ?? isAndroid));
}

/// `<build>|<unix secs>`, set before "start service and update" restarts
/// this window; the next window installs once the service answers (since
/// legacy 1.9).
const kOptQrdUpdateResume = 'qrd-update-resume';

/// A resume request older than this is dropped.
const kQrdUpdateResumeSecs = 600;

/// Windows with the service stopped: the update cannot run (src/qrd_update.rs).
bool _noService(Map s) => s['service'] == false && s['installed'] != false;

/// Records the build to resume ([kOptQrdUpdateResume]) and starts the
/// service; this window then restarts and the next one installs.
Future<void> _startServiceAndUpdate(Map a) async {
  final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
  await bind.mainSetLocalOption(
      key: kOptQrdUpdateResume, value: '${a['build']}|$now');
  // Same as the home page's "start service": UAC, then this window restarts.
  await bind.mainSetOption(key: 'stop-service', value: '');
}

/// Sends `state` / `check` / `install` / `skip` to the `--server` process and
/// returns its JSON state; empty on any failure.
Future<Map<String, dynamic>> qrdUpdateCommand(String cmd) async {
  try {
    final v = jsonDecode(await bind.mainGetCommon(key: 'qrd-update:$cmd'));
    if (v is Map<String, dynamic>) return v;
  } catch (_) {}
  return {};
}

/// Review S3: starts a check and waits for its end, at most [tries] × [step]; returns the last state.
/// The `check` answer already says "checking" when a check started.
/// 审查 S3：开始检查并等它结束，最多 [tries] × [step]；返回最后的状态。检查开始时 `check` 的应答就已是“检查中”。
Future<Map<String, dynamic>> qrdCheckAndWait(
    {Future<Map<String, dynamic>> Function(String) command = qrdUpdateCommand,
    Duration step = const Duration(seconds: 1),
    int tries = 30}) async {
  var s = await command('check');
  for (var i = 0; i < tries && s['phase'] == 'checking'; i++) {
    await Future.delayed(step);
    s = await command('state');
  }
  return s;
}

/// The release notes of offer [a] in the UI language (Chinese or English),
/// falling back to the other one when that is empty.
String _notes(Map a) {
  final zh = (a['notes_zh'] ?? '').toString();
  final en = (a['notes_en'] ?? '').toString();
  final lang = bind.mainGetLocalOption(key: 'lang');
  final preferZh = lang.startsWith('zh') ||
      (lang.isEmpty && Platform.localeName.startsWith('zh'));
  return preferZh ? (zh.isNotEmpty ? zh : en) : (en.isNotEmpty ? en : zh);
}

/// Main-window banner: shown when the server offers a newer verified build.
class QrdUpdateBanner extends StatefulWidget {
  const QrdUpdateBanner({Key? key}) : super(key: key);

  @override
  State<QrdUpdateBanner> createState() => _QrdUpdateBannerState();
}

class _QrdUpdateBannerState extends State<QrdUpdateBanner> {
  static bool _checkedThisRun = false;
  Map<String, dynamic> _s = {};
  Timer? _timer;

  @override
  void initState() {
    super.initState();
    // One-time signalling proofs: let this (user) process see the server's caps once,
    // so a Windows window signed in before proofs existed switches to them.
    if (!_checkedThisRun) bind.mainGetCommon(key: 'qrd-caps-refresh');
    // Design A: check once when the window opens, then follow the heartbeat.
    _poll(_checkedThisRun ? 'state' : 'check');
    _checkedThisRun = true;
    _timer = Timer.periodic(const Duration(seconds: 30), (_) => _poll('state'));
    _armResume();
  }

  // legacy 1.9: finish "start service and update" after the restart.
  Timer? _resumeTimer;

  void _armResume() {
    final v = bind.mainGetLocalOption(key: kOptQrdUpdateResume);
    if (v.isEmpty) return;
    final parts = v.split('|');
    final ts = parts.length > 1 ? int.tryParse(parts[1]) ?? 0 : 0;
    final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    if (now - ts > kQrdUpdateResumeSecs) {
      bind.mainSetLocalOption(key: kOptQrdUpdateResume, value: '');
      return;
    }
    var tries = 0;
    _resumeTimer = Timer.periodic(const Duration(seconds: 5), (t) async {
      if (++tries > 36) {
        t.cancel();
        bind.mainSetLocalOption(key: kOptQrdUpdateResume, value: '');
        return;
      }
      final s = await qrdUpdateCommand('state');
      if (s['service'] != true || s['available'] is! Map) {
        if (s['service'] == true && tries % 6 == 1) qrdUpdateCommand('check');
        return;
      }
      final phase = (s['phase'] ?? '').toString();
      if (['checking', 'downloading', 'waiting', 'installing', 'confirming']
          .contains(phase)) {
        return;
      }
      t.cancel();
      await bind.mainSetLocalOption(key: kOptQrdUpdateResume, value: '');
      await qrdUpdateCommand('install');
      if (mounted) {
        showQrdUpdateDialog(following: true).then((_) => _poll('state'));
      }
    });
  }

  @override
  void dispose() {
    _timer?.cancel();
    _resumeTimer?.cancel();
    super.dispose();
  }

  void _poll(String cmd) async {
    final s = await qrdUpdateCommand(cmd);
    if (mounted) setState(() => _s = s);
  }

  @override
  Widget build(BuildContext context) {
    if (!qrdUpdateOffered(_s)) return const SizedBox.shrink();
    final a = _s['available'] as Map;
    return Container(
      margin: const EdgeInsets.fromLTRB(0, 20, 0, 0),
      padding: const EdgeInsets.all(16),
      decoration: const BoxDecoration(
          gradient: LinearGradient(colors: [
        Color.fromARGB(255, 0, 113, 255),
        Color.fromARGB(255, 0, 170, 220),
      ])),
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Text(
            translate('qrd_update_available')
                .replaceAll('{v}', '${a['version']} (${a['build']})'),
            style: const TextStyle(
                color: Colors.white, fontWeight: FontWeight.bold)),
        if (_rolledBackText(_s).isNotEmpty) ...[
          const SizedBox(height: 6),
          Text(_rolledBackText(_s),
              style: const TextStyle(color: Colors.white)),
        ],
        const SizedBox(height: 10),
        ElevatedButton(
          style: ElevatedButton.styleFrom(
              backgroundColor: Colors.white,
              foregroundColor: const Color.fromARGB(255, 0, 113, 255)),
          onPressed: () => showQrdUpdateDialog().then((_) => _poll('state')),
          child: Text(translate('qrd_update_details')),
        ),
      ]),
    );
  }
}

/// "new version b23" at the bottom of the nav rail. The home
/// banner lives on one page of the rail, and while the window is blocked under
/// remote control the rail can't switch pages; this entry is visible on every
/// page and is drawn again above the mask (desktop_home_page `_buildBlock`).
class QrdUpdatePill extends StatefulWidget {
  const QrdUpdatePill({Key? key}) : super(key: key);

  @override
  State<QrdUpdatePill> createState() => _QrdUpdatePillState();
}

class _QrdUpdatePillState extends State<QrdUpdatePill> {
  Map<String, dynamic> _s = {};
  Timer? _timer;

  @override
  void initState() {
    super.initState();
    // The home banner does the one "check"; this follows the state.
    _poll();
    _timer = Timer.periodic(const Duration(seconds: 30), (_) => _poll());
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  void _poll() async {
    final s = await qrdUpdateCommand('state');
    if (mounted) setState(() => _s = s);
  }

  @override
  Widget build(BuildContext context) {
    if (!qrdUpdateOffered(_s)) return const SizedBox.shrink();
    final a = _s['available'] as Map;
    return Padding(
      padding: const EdgeInsets.only(bottom: 8),
      child: Material(
        color: MyTheme.accent,
        borderRadius: BorderRadius.circular(8),
        child: InkWell(
          borderRadius: BorderRadius.circular(8),
          onTap: () => showQrdUpdateDialog().then((_) => _poll()),
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
            child: Row(children: [
              const Icon(Icons.system_update_alt,
                  size: 18, color: Colors.white),
              const SizedBox(width: 10),
              Expanded(
                child: Text(
                    translate('qrd_update_pill')
                        .replaceAll('{b}', '${a['build']}'),
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                        color: Colors.white, fontWeight: FontWeight.w600)),
              ),
            ]),
          ),
        ),
      ),
    );
  }
}

/// "The last update to b83 did not succeed; the previous version is back", or that it is not, or
/// empty.
String _rolledBackText(Map s) {
  if (qrdUpdateNotRestored(s)) return translate('qrd_update_not_restored');
  final b = qrdUpdateRolledBack(s);
  return b == null
      ? ''
      : translate('qrd_update_rolled_back').replaceAll('{b}', '$b');
}

/// Status line for the update state [s] (downloading with percentage,
/// waiting, installing, ...).
String _phaseText(Map s) {
  final phase = (s['phase'] ?? '').toString();
  switch (phase) {
    case 'downloading':
      final total = (s['total'] ?? 0) as num;
      final done = (s['done'] ?? 0) as num;
      final pct = total > 0 ? (done * 100 / total).toStringAsFixed(0) : '0';
      return translate('qrd_update_downloading').replaceAll('{p}', pct);
    case 'waiting':
      return translate('qrd_update_waiting');
    case 'installing':
      return translate('qrd_update_installing');
    case 'confirming':
      // Android: the system waits for someone at the device (doc 87 L1).
      return translate('qrd_android_update_confirm');
    case 'checking':
      return translate('qrd_update_checking');
    case 'uptodate':
      return translate('qrd_update_uptodate');
    case 'failed':
      // The raw error can carry the download URL; it goes to the log only.
      debugPrint('qrd update failed: ${s['error'] ?? ''}');
      return qrdUpdateFailedText(s);
  }
  return '';
}

/// b31: "Channel: Test · Published: 2026-12-05" for an update state (the
/// offered release's fields first); "-" for whatever the state lacks.
String qrdUpdateMetaLine(Map s, {bool withDate = true}) {
  final (ch, at) = qrdUpdateChannelDate(s);
  final key = qrdChannelKey(ch);
  final chText = key != null
      ? translate(key)
      : (ch == null || '$ch'.isEmpty ? '-' : '$ch');
  final channel = translate('qrd_update_channel').replaceAll('{c}', chText);
  if (!withDate) return channel;
  return '$channel  ·  ${translate('qrd_update_published').replaceAll('{d}', qrdPublishDate(at))}';
}

/// The update dialog. With [following], it polls the state every second from
/// the start (an install is already running).
Future<void> showQrdUpdateDialog({bool following = false}) async {
  var s = await qrdUpdateCommand('state');
  Timer? timer;
  var started = following;
  await gFFI.dialogManager.show((setState, close, ctx) {
    void stop() {
      timer?.cancel();
      close();
    }

    void follow() {
      timer ??= Timer.periodic(const Duration(seconds: 1), (_) async {
        final n = await qrdUpdateCommand('state');
        setState(() => s = n);
      });
    }

    if (following) follow();
    final a = s['available'];
    final phase = (s['phase'] ?? '').toString();
    final busy =
        ['checking', 'downloading', 'waiting', 'installing'].contains(phase);
    final noService = _noService(s);
    return CustomAlertDialog(
      title: Text(translate('qrd_update_title')),
      content: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 460),
        child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(translate('qrd_update_current')
                  .replaceAll('{v}', '${s['version']} (${s['build']})')),
              if (_rolledBackText(s).isNotEmpty) ...[
                const SizedBox(height: 6),
                Text(_rolledBackText(s),
                    style: const TextStyle(color: Colors.orange)),
              ],
              if (a is Map) ...[
                const SizedBox(height: 6),
                Text(
                    translate('qrd_update_new')
                        .replaceAll('{v}', '${a['version']} (${a['build']})'),
                    style: const TextStyle(fontWeight: FontWeight.bold)),
                const SizedBox(height: 2),
                Text(qrdUpdateMetaLine(s),
                    style: TextStyle(
                        fontSize: 12, color: Theme.of(ctx).hintColor)),
                if (_notes(a).isNotEmpty) ...[
                  const SizedBox(height: 8),
                  ConstrainedBox(
                    constraints: const BoxConstraints(maxHeight: 200),
                    child: SingleChildScrollView(child: Text(_notes(a))),
                  ),
                ],
                const SizedBox(height: 10),
                Text(translate('qrd_update_warn'),
                    style: const TextStyle(color: Colors.orange)),
                // Doc 87: the system ends the screen recording consent with the old app.
                // 文档 87：系统会随旧版本一起结束录屏授权。
                if (isAndroid) ...[
                  const SizedBox(height: 6),
                  Text(translate('qrd_android_update_warn'),
                      style: const TextStyle(color: Colors.orange)),
                ],
              ],
              if (s['installed'] == false)
                Text(translate('qrd_update_portable'),
                    style: const TextStyle(color: Colors.orange)),
              if (noService) ...[
                const SizedBox(height: 6),
                Text(translate('qrd_update_no_service'),
                    style: const TextStyle(color: Colors.orange)),
              ],
              if (_phaseText(s).isNotEmpty) ...[
                const SizedBox(height: 10),
                Text(_phaseText(s),
                    style: TextStyle(
                        color: phase == 'failed' ? Colors.red : null)),
              ],
              if (isAndroid &&
                  phase == 'failed' &&
                  s['failure'] == 'permission') ...[
                const SizedBox(height: 6),
                Text(translate('qrd_android_update_permission'),
                    style: const TextStyle(color: Colors.orange)),
              ],
              if (s['still_running'] == true) ...[
                const SizedBox(height: 10),
                Text(translate('qrd_update_still_running'),
                    style: const TextStyle(color: Colors.orange)),
              ],
              if (phase == 'downloading' && ((s['total'] ?? 0) as num) > 0)
                Padding(
                    padding: const EdgeInsets.only(top: 6),
                    child: LinearProgressIndicator(
                        value: ((s['done'] ?? 0) as num) /
                            ((s['total'] ?? 1) as num))),
            ]),
      ),
      actions: [
        if (a is Map && !busy && !started)
          dialogButton('qrd_update_skip', isOutline: true, onPressed: () async {
            await qrdUpdateCommand('skip');
            stop();
          }),
        dialogButton(busy || started ? 'Close' : 'qrd_update_later',
            isOutline: true, onPressed: stop),
        if (a is Map && !busy && noService)
          dialogButton('qrd_update_start_service', onPressed: () async {
            stop();
            await _startServiceAndUpdate(a);
          }),
        if (a is Map && !busy && s['installed'] != false && !noService)
          dialogButton('qrd_update_now', onPressed: () async {
            // Doc 87 (b84 review): the update ends the sessions this phone has open to others
            // too; say so first. 文档 87（b84 审查）：更新也会断开本机向别人开着的会话，先说一声。
            if (isAndroid) {
              final cur = await qrdUpdateCommand('state');
              final out = (cur['controlling'] ?? 0) as num;
              if (out > 0 &&
                  !await _confirm(
                      'qrd_update_now',
                      translate('qrd_android_update_controlling')
                          .replaceAll('{n}', '$out'))) {
                return;
              }
            }
            started = true;
            final n = await qrdUpdateCommand('install');
            setState(() => s = n);
            follow();
          }),
        if (a is! Map && !busy)
          dialogButton('qrd_update_check', onPressed: () async {
            final n = await qrdUpdateCommand('check');
            setState(() => s = n);
            follow();
          }),
      ],
      onCancel: stop,
    );
  });
  timer?.cancel();
}

/// Settings card (General page).
class QrdUpdateSettings extends StatefulWidget {
  const QrdUpdateSettings({Key? key}) : super(key: key);

  @override
  State<QrdUpdateSettings> createState() => _QrdUpdateSettingsState();
}

class _QrdUpdateSettingsState extends State<QrdUpdateSettings> {
  Map<String, dynamic> _s = {};

  @override
  void initState() {
    super.initState();
    _load();
  }

  void _load() {
    qrdUpdateCommand('state').then((s) {
      if (mounted) setState(() => _s = s);
    });
  }

  /// Doc 89f U1: Android has no `--option`, so a pinned device can change its channel only here.
  /// After a change the device checks again at once.
  /// 文档 89f U1：安卓没有 `--option`，已固定渠道的设备只能在这里改。改后马上再检查一次。
  List<Widget> _testChannel(BuildContext context) {
    final on = bind.mainGetOptionSync(key: kOptQrdUpdateChannel) == 'test';
    final hint = TextStyle(fontSize: 12, color: Theme.of(context).hintColor);
    return [
      CheckboxListTile(
        dense: true,
        contentPadding: EdgeInsets.zero,
        controlAffinity: ListTileControlAffinity.leading,
        value: on,
        title: Text(translate('qrd_update_opt_test')),
        onChanged: (b) async {
          await bind.mainSetOption(
              key: kOptQrdUpdateChannel,
              value: qrdChannelOptionFor(b ?? false));
          // The check goes out even if the page is left at once (review R6).
          // 即使马上离开页面，检查也照样发出（审查 R6）。
          final checked = qrdCheckAndWait();
          if (mounted) setState(() {}); // the switch itself 开关本身
          final st = await checked;
          if (!mounted || st.isEmpty) return;
          setState(() => _s = st);
        },
      ),
      Text(translate('qrd_update_test_note_on'), style: hint),
      Text(translate('qrd_update_test_note_off'), style: hint),
    ];
  }

  Widget _box(String label, String key, bool defaultOn) {
    final v = bind.mainGetOptionSync(key: key);
    final on = defaultOn ? v != 'N' : v == 'Y';
    return CheckboxListTile(
      dense: true,
      contentPadding: EdgeInsets.zero,
      controlAffinity: ListTileControlAffinity.leading,
      value: on,
      title: Text(translate(label)),
      onChanged: (b) async {
        await bind.mainSetOption(
            key: key, value: (b ?? false) ? 'Y' : (defaultOn ? 'N' : ''));
        setState(() {});
      },
    );
  }

  @override
  Widget build(BuildContext context) {
    if (_s.isEmpty) return const SizedBox.shrink();
    // Say why updates cannot work here instead of hiding the card. A
    // build without the release key ("no_pubkey", the public source) has no
    // updater at all, so there is nothing to retry or explain to the user.
    final reason = (_s['reason'] ?? '').toString();
    if (_s['enabled'] != true || reason.isNotEmpty) {
      if (reason.isEmpty || reason == 'no_pubkey')
        return const SizedBox.shrink();
      return Card(
        margin: const EdgeInsets.fromLTRB(12, 12, 12, 0),
        child: Padding(
          padding: const EdgeInsets.fromLTRB(16, 12, 16, 12),
          child:
              Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text(translate('qrd_update_settings'),
                style: const TextStyle(fontWeight: FontWeight.bold)),
            const SizedBox(height: 6),
            Text(translate('qrd_update_unavailable_$reason'),
                style: const TextStyle(color: Colors.orange)),
            const SizedBox(height: 6),
            Align(
              alignment: Alignment.centerLeft,
              child: OutlinedButton(
                onPressed: () async {
                  bind.mainGetCommon(key: 'qrd-caps-refresh');
                  await qrdUpdateCommand('check');
                  await Future.delayed(const Duration(seconds: 2));
                  _load();
                },
                child: Text(translate('qrd_retry')),
              ),
            ),
          ]),
        ),
      );
    }
    return Card(
      margin: const EdgeInsets.fromLTRB(12, 12, 12, 0),
      child: Padding(
        padding: const EdgeInsets.fromLTRB(16, 12, 16, 12),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text(translate('qrd_update_settings'),
              style: const TextStyle(fontWeight: FontWeight.bold)),
          const SizedBox(height: 6),
          Text(translate('qrd_update_current')
              .replaceAll('{v}', '${_s['version']} (${_s['build']})')),
          Text(qrdUpdateMetaLine(_s, withDate: _s['available'] is Map),
                  style: TextStyle(
                      fontSize: 12, color: Theme.of(context).hintColor))
              .marginOnly(top: 2),
          if (_rolledBackText(_s).isNotEmpty)
            Text(_rolledBackText(_s),
                    style: const TextStyle(color: Colors.orange))
                .marginOnly(top: 2),
          _box('qrd_update_opt_check', kOptQrdUpdateCheck, true),
          _box('qrd_update_opt_auto', kOptQrdUpdateAuto, false),
          if (isAndroid)
            Text(translate('qrd_android_update_auto_note'),
                style: TextStyle(
                    fontSize: 12, color: Theme.of(context).hintColor)),
          if (isAndroid) ..._testChannel(context),
          Align(
            alignment: Alignment.centerLeft,
            child: OutlinedButton(
              onPressed: () async {
                await qrdUpdateCommand('check');
                await Future.delayed(const Duration(seconds: 2));
                await showQrdUpdateDialog();
              },
              child: Text(translate('qrd_update_check')),
            ),
          ),
        ]),
      ),
    );
  }
}

final Map<String, (DateTime, ({int from, String to})?)> _peerOfferCache = {};

/// Controller side, inside a session. Whether the account's own
/// device `id` can be pushed a newer build, for the session menu. Quiet: no
/// toast when not signed in, not the owner, or the server has no updates;
/// answers are kept a minute so opening the menu does not ask every time.
Future<({int from, String to})?> qrdPeerUpdateOffer(String id) async {
  if (!qrdFeatureAvailable(QrdFeature.updateDevice)) return null;
  final c = _peerOfferCache[id];
  if (c != null && DateTime.now().difference(c.$1).inSeconds < 60) return c.$2;
  final r = parseQrdAnswer(await qrdUserApi(
      'GET', '/api/qrd/update/device?id=${Uri.encodeQueryComponent(id)}'));
  final offer = r.ok && r.data is Map ? qrdPushOffer(r.data as Map) : null;
  _peerOfferCache[id] = (DateTime.now(), offer);
  return offer;
}

/// Controller side: what a device runs, and "update it now" (heartbeat push).
/// `dm`: the session window's dialog manager when called from a session.
void showDeviceUpdateDialog(String id, String name,
    {OverlayDialogManager? dm}) async {
  final info = await _call(
      'GET', '/api/qrd/update/device?id=${Uri.encodeQueryComponent(id)}');
  if (info is! Map) return;
  final latest = info['latest'];
  final build = info['build'];
  final canPush = qrdCanPushUpdate(info);
  String line(String k, dynamic v) => '${translate(k)}: ${v ?? '-'}';
  (dm ?? gFFI.dialogManager).show((setState, close, ctx) {
    return CustomAlertDialog(
      title: Text('${translate('qrd_update_device')} $name'),
      content: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 420),
        child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(line(
                  'qrd_update_dev_running',
                  info['version'] == null
                      ? null
                      : '${info['version']} (${info['build']}) ${info['platform']}')),
              Text(line(
                  'qrd_update_dev_latest',
                  latest is Map
                      ? '${latest['version']} (${latest['build']})'
                      : null)),
              if (info['state'] != null)
                Text(line('qrd_update_dev_last',
                    '${info['state']} ${info['from_build']}→${info['to_build']} ${_localTime(info['state_at'])} ${info['error'] ?? ''}')),
              if (info['online'] != true)
                Text(translate('qrd_err_offline'),
                    style: const TextStyle(color: Colors.orange)),
              if (latest is Map &&
                  build is num &&
                  (latest['build'] as num) <= build)
                Text(translate('qrd_update_uptodate')),
            ]),
      ),
      actions: [
        dialogButton('Close', isOutline: !canPush, onPressed: close),
        if (canPush)
          dialogButton('qrd_update_push', onPressed: () async {
            if (!await _confirm(
                'qrd_update_push',
                translate('qrd_update_push_confirm')
                        .replaceAll('{name}', name) +
                    // Doc 87: an Android device shows no picture after the update until
                    // someone at it allows screen recording again.
                    // 文档 87：安卓设备更新后，要等设备前的人重新允许录屏才有画面。
                    ('${info['platform'] ?? ''}'.startsWith('android')
                        ? '\n\n${translate('qrd_update_push_android_note')}'
                        : ''),
                dm: dm)) {
              return;
            }
            final r = await _call('POST', '/api/qrd/update/push', {'id': id});
            if (r is Map && r['queued'] == true) {
              _peerOfferCache.remove(id);
              showToast(translate('qrd_update_pushed'));
              close();
            }
          }),
      ],
      onCancel: close,
    );
  });
}

// ---------------------------------------------------------------- device name

/// LOCAL FORK: option holding the name this device reports to the server;
/// read by the server process (`crate::common::qrd_device_name`) and sent in
/// the signed /api/sysinfo as `qrd_name`. Empty = use the hostname.
const kOptQrdDeviceName = 'qrd-device-name';

/// Longest device name, in characters (same limit as the server).
const kQrdDeviceNameMax = 32;

/// Bumped when the name is saved, so the home page label follows at once.
final qrdDeviceNameRev = 0.obs;

/// This machine's hostname; empty when unavailable.
String qrdHostname() {
  try {
    return bind.mainGetCommonSync(key: 'qrd-hostname');
  } catch (_) {
    return '';
  }
}

/// Same rule as the Rust side and legacy server 1.9.3: no control characters,
/// trimmed, at most [kQrdDeviceNameMax] characters.
String cleanQrdDeviceName(String s) {
  final noCtl = s.runes
      .where((r) => r >= 0x20 && !(r >= 0x7f && r <= 0x9f))
      .map(String.fromCharCode)
      .join();
  final t = noCtl.trim();
  final chars = t.characters;
  return (chars.length > kQrdDeviceNameMax
          ? chars.take(kQrdDeviceNameMax).toString()
          : t)
      .trim();
}

/// Saves the device name (cleaned; empty = the hostname) to the option the
/// server process reports, and refreshes the labels. False when unchanged.
Future<bool> saveQrdDeviceName(String raw) async {
  final v = cleanQrdDeviceName(raw);
  if (v == cleanQrdDeviceName(bind.mainGetOptionSync(key: kOptQrdDeviceName))) {
    return false;
  }
  await bind.mainSetOption(key: kOptQrdDeviceName, value: v);
  qrdDeviceNameRev.value++;
  showToast(translate('Successful'));
  return true;
}

/// The text field in Settings -> General. Saves on Enter and when focus
/// leaves. Not tied to the service state: the name is the device's identity,
/// and whichever process serves incoming connections reports it.
class QrdDeviceNameField extends StatefulWidget {
  const QrdDeviceNameField({Key? key}) : super(key: key);
  @override
  State<QrdDeviceNameField> createState() => _QrdDeviceNameFieldState();
}

class _QrdDeviceNameFieldState extends State<QrdDeviceNameField> {
  late final TextEditingController _c;
  final _focus = FocusNode();
  String _saved = '';
  String _host = '';
  bool _saving = false;

  @override
  void initState() {
    super.initState();
    _saved = bind.mainGetOptionSync(key: kOptQrdDeviceName);
    _host = qrdHostname();
    _c = TextEditingController(text: _saved);
    _focus.addListener(() {
      if (!_focus.hasFocus) _save();
    });
  }

  /// The name may have been changed elsewhere; what is typed here stays.
  ///
  /// 名称可能在别处改过；这里已输入的内容不动。
  @override
  void didUpdateWidget(QrdDeviceNameField old) {
    super.didUpdateWidget(old);
    final now = bind.mainGetOptionSync(key: kOptQrdDeviceName);
    bool keep() => _saving || now == _saved || _c.text != _saved;
    if (keep()) return;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted || keep()) return;
      _saved = now;
      _c.text = now;
    });
  }

  @override
  void dispose() {
    _focus.dispose();
    _c.dispose();
    super.dispose();
  }

  Future<void> _save() async {
    final v = cleanQrdDeviceName(_c.text);
    if (v != _c.text) _c.text = v;
    if (v == _saved) return;
    _saving = true;
    try {
      await saveQrdDeviceName(v);
    } finally {
      _saving = false;
    }
    _saved = v;
  }

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        TextField(
          controller: _c,
          focusNode: _focus,
          maxLength: kQrdDeviceNameMax,
          decoration: InputDecoration(
            isDense: true,
            hintText: _host,
            counterText: '',
          ),
          onSubmitted: (_) => _save(),
        ),
        Text(
          translate('qrd_device_name_tip'),
          style: TextStyle(fontSize: 12, color: Theme.of(context).hintColor),
        ).marginOnly(top: 6),
      ],
    );
  }
}

/// The name above the ID on the home page: the device name, else the hostname.
/// b31: [editable] adds a pencil that turns the name into a text field in
/// place -- Enter (or leaving the field) saves, Esc cancels, empty = hostname.
class QrdDeviceNameLabel extends StatefulWidget {
  final bool editable;
  const QrdDeviceNameLabel({Key? key, this.editable = false}) : super(key: key);
  @override
  State<QrdDeviceNameLabel> createState() => _QrdDeviceNameLabelState();
}

class _QrdDeviceNameLabelState extends State<QrdDeviceNameLabel> {
  static const _style = TextStyle(fontSize: 16, fontWeight: FontWeight.w600);
  bool _editing = false;
  final _hover = false.obs;
  TextEditingController? _c;
  FocusNode? _focus;

  @override
  void dispose() {
    _endEdit();
    super.dispose();
  }

  void _startEdit() {
    _c = TextEditingController(
        text:
            cleanQrdDeviceName(bind.mainGetOptionSync(key: kOptQrdDeviceName)));
    _c!.selection = TextSelection(baseOffset: 0, extentOffset: _c!.text.length);
    _focus = FocusNode(onKeyEvent: (node, e) {
      if (e is KeyDownEvent && e.logicalKey == LogicalKeyboardKey.escape) {
        _finish(save: false);
        return KeyEventResult.handled;
      }
      return KeyEventResult.ignored;
    });
    _focus!.addListener(() {
      if (_editing && !(_focus?.hasFocus ?? true)) _finish(save: true);
    });
    setState(() => _editing = true);
    WidgetsBinding.instance.addPostFrameCallback((_) => _focus?.requestFocus());
  }

  void _endEdit() {
    final c = _c, f = _focus;
    _c = null;
    _focus = null;
    // After the frame that drops the field, which still holds them.
    WidgetsBinding.instance.addPostFrameCallback((_) {
      f?.dispose();
      c?.dispose();
    });
  }

  Future<void> _finish({required bool save}) async {
    if (!_editing) return;
    final text = _c?.text ?? '';
    _editing = false;
    _endEdit();
    if (mounted) setState(() {});
    if (save) await saveQrdDeviceName(text);
  }

  @override
  Widget build(BuildContext context) {
    if (_editing && _c != null) {
      return TextField(
        controller: _c,
        focusNode: _focus,
        maxLength: kQrdDeviceNameMax,
        style: _style,
        decoration: InputDecoration(
          isDense: true,
          hintText: qrdHostname(),
          counterText: '',
          contentPadding: const EdgeInsets.symmetric(vertical: 4),
        ),
        onSubmitted: (_) => _finish(save: true),
      );
    }
    return Obx(() {
      qrdDeviceNameRev.value; // rebuild after a save
      var n =
          cleanQrdDeviceName(bind.mainGetOptionSync(key: kOptQrdDeviceName));
      if (n.isEmpty) n = qrdHostname();
      if (n.isEmpty && !widget.editable) return const SizedBox.shrink();
      final text =
          Text(n, maxLines: 1, overflow: TextOverflow.ellipsis, style: _style);
      if (!widget.editable) return text;
      return MouseRegion(
        onEnter: (_) => _hover.value = true,
        onExit: (_) => _hover.value = false,
        child: Row(children: [
          Flexible(
              child: GestureDetector(onDoubleTap: _startEdit, child: text)),
          Tooltip(
            message: translate('qrd_device_name_edit'),
            child: InkWell(
              onTap: _startEdit,
              borderRadius: BorderRadius.circular(4),
              child: Icon(Icons.edit_outlined,
                      size: 15,
                      color: Theme.of(context)
                          .hintColor
                          .withOpacity(_hover.value ? 1 : 0.5))
                  .paddingAll(3),
            ),
          ).marginOnly(left: 4),
        ]),
      );
    });
  }
}
