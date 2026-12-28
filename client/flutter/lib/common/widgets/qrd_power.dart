// The restarts and shutdowns of this window: the one model, the dialog that
// starts one, and what happens besides the page (doc 72 §7).
//
// 主窗口的重启与关机：唯一的模型、发起时的对话框，以及页面之外要做的事
// （文档 72 §7）。

import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/common/qrd/qrd_power.dart';
import 'package:flutter_hbb/common/widgets/dialog.dart';
import 'package:flutter_hbb/common/widgets/qrd_features.dart';
import 'package:flutter_hbb/common/widgets/qrd_power_dialog.dart';
import 'package:flutter_hbb/consts.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:flutter_hbb/models/server_peers_model.dart';
import 'package:window_manager/window_manager.dart';

final QrdPowerModel qrdPower = QrdPowerModel(
  read: () => bind.mainGetCommon(key: 'qrd-power-states'),
  send: (json) => bind.mainSetCommon(key: 'qrd-power', value: json),
)
  ..onTrouble = _tellIfHidden
  ..onOffline = _maybeLocked;

String _nameOf(String id) {
  final peers = gFFI.serverPeersModel.peers.where((p) => p.id == id);
  return peers.isEmpty ? id : peers.first.displayName;
}

/// Whoever closes the main window has not confirmed anything: the dialog goes,
/// and an order that is on its way is taken back.
///
/// 关闭主窗口不算确认：对话框随之关闭，正在发出的请求会被取消。
class _WindowClosing extends ChangeNotifier with WindowListener {
  @override
  void onWindowClose() => notifyListeners();
}

/// Asks [p] about itself, then the user.
void showQrdPowerDialog(ServerPeer p, {required bool restart}) {
  final context = globalKey.currentContext;
  if (context == null) return;
  qrdPower.query(p.id, restart: restart, online: p.online);
  final closing = _WindowClosing();
  windowManager.addListener(closing);
  showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (context) => QrdPowerDialog(
            model: qrdPower,
            id: p.id,
            name: p.displayName,
            platform: p.platform,
            restart: restart,
            wakePath: qrdWakeable(p),
            closing: closing,
            close: () => Navigator.of(context).pop(),
          )).whenComplete(() => windowManager.removeListener(closing));
}

/// The window is in the tray: a notification of the system says it.
Future<void> _tellIfHidden(QrdPowerState s) async {
  if (await windowManager.isVisible() && !await windowManager.isMinimized()) {
    return;
  }
  bind.mainSetCommon(
      key: 'qrd-power-tell',
      value: '${_nameOf(s.id)}: ${s.sentence(translate)}');
}

/// A FileVault Mac that was restarted the plain way waits for its password
/// (doc 54, doc 72 §7.8). Looked for a few times: its SSH takes a while to
/// answer there.
///
/// 普通重启的 FileVault Mac 会停在解锁界面等密码（文档 54、文档 72 §7.8）。那里的
/// SSH 要过一会儿才有回应，所以多探测几次。
void _maybeLocked(QrdPowerState s) {
  final peers = gFFI.serverPeersModel.peers.where((p) => p.id == s.id);
  if (!s.restart ||
      s.info?.diskEncrypted != true ||
      peers.isEmpty ||
      peers.first.platform != kPeerPlatformMacOS ||
      !mainGetLocalBoolOptionSync(kOptionQrdFvAuto)) return;
  Timer.periodic(const Duration(seconds: 15), (timer) async {
    if (qrdPower.shown(s.id)?.phase != QrdPowerPhase.offline ||
        qrdPower.shown(s.id)?.acceptedAt != s.acceptedAt) {
      timer.cancel();
      return;
    }
    Map state = {};
    try {
      state = jsonDecode(await bind.mainGetCommon(key: 'qrd-fv-state:${s.id}'))
          as Map;
    } catch (_) {}
    if (!timer.isActive) return;
    if (state['state'] != 'locked') {
      // Does nothing while one is under way.
      bind.mainSetCommon(key: 'qrd-fv-probe', value: s.id);
      return;
    }
    timer.cancel();
    showQrdFvUnlockDialog(s.id, '${state['addr'] ?? ''}',
        '${state['user'] ?? ''}', gFFI.dialogManager, () {});
  });
}
