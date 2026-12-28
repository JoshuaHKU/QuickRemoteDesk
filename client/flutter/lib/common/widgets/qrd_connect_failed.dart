import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/common/formatter/id_formatter.dart';
import 'package:flutter_hbb/common/widgets/qrd_features.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:flutter_hbb/models/server_peers_model.dart';

/// Why a device could not be reached, and what to do about it (doc 70 §3.4).

/// What the server sends when the device did not answer. The words are part of
/// the protocol: server/src/rendezvous_server.rs has the same ones.
///
/// 服务端在设备没有应答时发来的原文，属于协议内容，与服务端逐字相同。
const kQrdNoAnswerSilent =
    'The device did not answer. It may be asleep or offline.';
const kQrdNoAnswerRegistered =
    'The device is registered but did not answer. It may be busy; if this goes on, treat it as offline.';
const kQrdOffline = 'Remote desktop is offline';
const kQrdNoServer = 'Failed to connect via rendezvous server';

/// What `Client::start` (client/src/client.rs) adds to every error that begins
/// with "Failed".
const kQrdTryLater = ': Please try later';

enum QrdConnectFail {
  /// Not seen again since it was asked.
  silent,

  /// Seen again since, but it did not answer.
  registered,
  offline,

  /// The server itself did not answer.
  server,
}

/// Null: not one of these, and shown as before.
QrdConnectFail? qrdConnectFailOf(String text) {
  var t = text.trim();
  if (t.endsWith(kQrdTryLater)) {
    t = t.substring(0, t.length - kQrdTryLater.length);
  }
  switch (t) {
    case kQrdNoAnswerSilent:
      return QrdConnectFail.silent;
    case kQrdNoAnswerRegistered:
      return QrdConnectFail.registered;
    case kQrdOffline:
      return QrdConnectFail.offline;
    case kQrdNoServer:
      return QrdConnectFail.server;
  }
  return null;
}

/// The device itself is away, as far as anybody can tell. Such an error passes
/// when it is only changing its session, and a FileVault Mac may wait at its
/// unlock screen behind it.
///
/// 设备本身不在（就目前所知）。它可能只是在切换会话，稍后就好；也可能是停在解锁界面的
/// FileVault Mac。
bool qrdDeviceAway(String text) {
  final f = qrdConnectFailOf(text);
  return f != null && f != QrdConnectFail.server;
}

/// Whether the error may pass by itself, so that a session that was connected
/// tries again for a while: the device is changing its session, or this
/// computer has just woken up and has no network yet.
///
/// 这个错误可能很快自己好，连上过的会话先自动重连一段时间：对方正在切换会话，或本机刚唤醒、网络
/// 还没恢复，连不上服务器。
bool qrdMayPass(String text) => qrdConnectFailOf(text) != null;

/// What a message about a failed connection leads to.
enum QrdFailRoute {
  /// The ordinary message box, with a countdown if it retries.
  box,

  /// Nothing: what the user is looking at must stay.
  none,

  /// We woke the device and keep trying.
  starting,

  /// The dialog of this file.
  dialog,
}

/// [unlocking]: the user is unlocking the device's disk. [shown]: the dialog is
/// open. An attempt that was under way then may still fail, whatever its words;
/// it must neither take the box away nor start the retries again.
///
/// [fail]: null when the text is not one of the four, or the session is of a
/// kind that has no such dialog. [starting]: this computer woke the device and
/// waits for it; that goes before [retry], which a session that was connected
/// once always gets for a while. [once]: this was the one attempt after the
/// server saw the device come up.
///
/// [unlocking]：用户正在解锁磁盘；[shown]：提示框已打开。这时在途的连接仍可能以任何原文失败，既不能
/// 关掉眼前的框，也不能又开始自动重试。
/// [starting]：本机唤醒了设备、正在等它；要先于 [retry] 判断，因为连上过的会话总有一段时间会自动重试。
/// [once]：这是服务端报告上线后仅有的一次重连。
QrdFailRoute qrdFailRoute(QrdConnectFail? fail,
    {required bool unlocking,
    required bool shown,
    required bool starting,
    required bool retry,
    required bool once}) {
  if (unlocking || shown) return QrdFailRoute.none;
  if (fail == null) return QrdFailRoute.box;
  if (starting) return QrdFailRoute.starting;
  return retry && !once ? QrdFailRoute.box : QrdFailRoute.dialog;
}

/// Whether the unlock box, now closed, leaves the user with nothing to go on
/// from. [online]: the device came up, and we connect. [connState]: see
/// `qrdConnectAgain`; an attempt under way may have got through meanwhile.
bool qrdUnlockGivenUp(
        {required bool online,
        required bool closed,
        required bool tunnel,
        required String? connState}) =>
    !online && !closed && !tunnel && connState != 'connected';

/// What the dialog says and offers. The values are translation keys.
class QrdConnectFailView {
  final String why;
  final String next;
  final bool wake;
  const QrdConnectFailView(this.why, this.next, this.wake);
}

QrdConnectFailView qrdConnectFailView(QrdConnectFail f,
    {required bool canWake}) {
  switch (f) {
    case QrdConnectFail.silent:
      return QrdConnectFailView('qrd_cf_silent',
          canWake ? 'qrd_cf_silent_wake' : 'qrd_cf_check', canWake);
    case QrdConnectFail.offline:
      return QrdConnectFailView('qrd_cf_offline',
          canWake ? 'qrd_cf_offline_wake' : 'qrd_cf_check', canWake);
    case QrdConnectFail.registered:
      return const QrdConnectFailView(
          'qrd_cf_registered', 'qrd_cf_registered_next', false);
    case QrdConnectFail.server:
      return const QrdConnectFailView(
          'qrd_cf_server', 'qrd_cf_server_next', false);
  }
}

/// Whether waking may work, and is allowed: with an account only its own devices
/// ([peer] from its roster, null when it is not there or could not be read);
/// signed out only what this computer can reach itself, over [localRoutes].
///
/// For half a minute after a device fell asleep the server lists it as online
/// and does not say whether it can wake it, although it will (doc 70 §3.3). So
/// for [QrdConnectFail.silent] we look for a device on the same network that
/// could send the packet.
///
/// 能否唤醒、是否允许。已登录时只限自己账号里的设备（[peer] 为 null 表示不在账号里或名单没取到）；
/// 未登录时只限本机能直接发到的设备。设备刚睡着的半分钟内服务端仍列为在线、不说明能否唤醒，但实际会
/// 照常唤醒，所以对 [QrdConnectFail.silent] 改为看有没有同网段的在线设备可以代发。
bool qrdMayWake(QrdConnectFail f,
    {required bool signedIn,
    required ServerPeer? peer,
    required List<ServerPeer> roster,
    required int localRoutes}) {
  if (f != QrdConnectFail.silent && f != QrdConnectFail.offline) return false;
  if (!signedIn) return localRoutes > 0;
  if (peer == null) return false;
  if (localRoutes > 0) return true;
  if (peer.wakeable) return true;
  if (f != QrdConnectFail.silent || !peer.online || peer.macs.isEmpty) {
    return false;
  }
  return roster.any((p) =>
      p.id != peer.id &&
      p.online &&
      ((p.ip.isNotEmpty && p.ip == peer.ip) ||
          p.subnets.any((a) => peer.subnets.any((b) => _sameSubnet(a, b)))));
}

/// "192.0.2.7/24" and "192.0.2.9/24".
bool _sameSubnet(String a, String b) {
  (int, int)? parse(String s) {
    final m = RegExp(r'^(\d+)\.(\d+)\.(\d+)\.(\d+)/(\d+)$').firstMatch(s);
    if (m == null) return null;
    final n = [for (var i = 1; i <= 5; i++) int.parse(m.group(i)!)];
    if (n.take(4).any((x) => x > 255) || n[4] < 1 || n[4] > 32) return null;
    final mask = (0xffffffff << (32 - n[4])) & 0xffffffff;
    return ((n[0] << 24 | n[1] << 16 | n[2] << 8 | n[3]) & mask, n[4]);
  }

  final x = parse(a);
  return x != null && x == parse(b);
}

/// Characters that show nothing, or turn the direction of the text.
final _unseen = RegExp(
    r'[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f'
    r'\u200b-\u200f\u202a-\u202e\u2060-\u206f\u2800\u3164\ufeff\uffa0'
    r'\ufff0-\ufffb\u{e0000}-\u{e0fff}]',
    unicode: true);

/// The first of [names] that shows something, else [id]. A device chooses its
/// name itself, so nothing in it may break the line or fill the dialog.
///
/// 取第一个可显示的名称，都没有就用 [id]。名称由对方设备自己填，不能让它换行或撑满对话框。
String qrdFailName(Iterable<String> names, String id) {
  for (final n in names) {
    final clean = n
        .replaceAll(_unseen, '')
        .replaceAll(RegExp(r'[\u0000-\u001f\u007f-\u009f\u2028\u2029]'), ' ')
        .replaceAll(RegExp(r'\s+'), ' ')
        .trim();
    if (clean.isEmpty) continue;
    final c = clean.characters;
    return c.length > 40 ? '${c.take(40)}…' : clean;
  }
  return id;
}

/// The account's devices, asked for now: a session window has an engine of its
/// own, whose `serverPeersModel` nobody fills. Empty when that fails.
Future<List<ServerPeer>> qrdFetchRoster() async {
  try {
    final v = jsonDecode(await bind.mainGetCommon(key: 'server-peers'));
    if (v is Map && v['peers'] is List) {
      return (v['peers'] as List)
          .whereType<Map<String, dynamic>>()
          .map(ServerPeer.fromJson)
          .toList();
    }
  } catch (e) {
    debugPrint('roster: $e');
  }
  return const [];
}

/// Shows what became of the connection to [id]. The dialog comes at once; the
/// device's name from the account and the wake button follow when they are
/// known.
///
/// [onOnline]: the server saw the device come up. [onSentHere]: only this
/// computer could send the packet, so nobody will tell when it is up.
///
/// Completes when the dialog is gone.
Future<void> showQrdConnectFailed({
  required QrdConnectFail fail,
  required String id,
  required OverlayDialogManager dialogManager,
  required VoidCallback onRetry,
  required VoidCallback onClose,
  required VoidCallback onOnline,
  required VoidCallback onSentHere,
}) {
  final alias = bind.mainGetPeerOptionSync(id: id, key: 'alias');
  ServerPeer? peer;
  var canWake = false;
  var asked = false;
  var waking = false;
  var closed = false;

  Future<void> ask(StateSetter setState) async {
    final signedIn =
        bind.mainGetLocalOption(key: 'access_token').trim().isNotEmpty;
    final roster = signedIn ? await qrdFetchRoster() : const <ServerPeer>[];
    for (final p in roster) {
      if (p.id == id) peer = p;
    }
    var routes = 0;
    if (qrdFeatureAvailable(QrdFeature.wake)) {
      routes = await qrdWakeFromHere(id, peer, dry: true);
    }
    if (closed) return;
    setState(() => canWake = qrdFeatureAvailable(QrdFeature.wake) &&
        qrdMayWake(fail,
            signedIn: signedIn,
            peer: peer,
            roster: roster,
            localRoutes: routes));
  }

  return dialogManager.show((setState, close, context) {
    if (!asked) {
      asked = true;
      ask(setState);
    }
    final name =
        qrdFailName([alias, peer?.name ?? '', peer?.hostname ?? ''], '');
    final shown = name.isEmpty ? formatID(id) : name;
    final view = qrdConnectFailView(fail, canWake: canWake);
    Future<void> wake() async {
      setState(() => waking = true);
      await showRemoteWakeDialog(id, shown,
          peer: peer,
          dialogManager: dialogManager,
          onOnline: onOnline,
          onSentHere: onSentHere,
          wanted: () => !closed);
      if (!closed) setState(() => waking = false);
    }

    return CustomAlertDialog(
      title: null,
      content: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 420),
        child: SelectionArea(
          child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
            msgboxIcon('error'),
            Expanded(
              child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(translate('qrd_cf_title').replaceAll('{name}', shown),
                        style: const TextStyle(fontSize: 18)),
                    const SizedBox(height: 10),
                    Text(translate(view.why)),
                    const SizedBox(height: 6),
                    Text(translate(view.next)),
                  ]),
            ),
          ]),
        ),
      ),
      actions: [
        dialogButton('Close', onPressed: onClose, isOutline: true),
        dialogButton('Retry', onPressed: onRetry, isOutline: view.wake),
        if (view.wake)
          dialogButton('qrd_cf_wake', onPressed: waking ? null : wake),
      ],
      onSubmit: view.wake ? null : onRetry,
      onCancel: onClose,
    );
  }).whenComplete(() => closed = true);
}
