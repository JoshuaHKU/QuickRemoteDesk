// 被控端提示窗“不可关闭”。
//
// 有活动连接时提示窗不能关：关闭按钮隐藏（macOS 红灯置灰），关闭事件改成“收起”；
// 最小化照常（build 35 起恢复，最小化到 Dock / 任务栏，新连接到来时自动还原）；
// 收起状态是贴在屏幕边上的一条小窗（窗口本身缩小），显示连接数和“正在使用”指示，
// 点一下展开。
// 托盘图标看得见时（文档 45），让开就是完全隐藏，连接信息和操作在托盘菜单里；
// 图标看不见时才用小条（macOS 自动让开时仍最小化到 Dock）。
// 小条的位置记在本机 LocalConfig（qrd-cm-bar-pos），
// Windows / macOS 各用自己的小条尺寸；展开时回到右上角的原尺寸。

import 'dart:async';

import 'package:flutter/material.dart';
import 'package:get/get.dart';
import 'package:window_manager/window_manager.dart';
import 'package:window_size/window_size.dart' as window_size;

import '../../common.dart';
import '../../consts.dart';
import '../../models/platform_model.dart';
import '../../models/qrd_cm_activity.dart';
import '../../models/qrd_cm_close.dart';
import '../../models/server_model.dart';
import '../../utils/platform_channel.dart';

/// 提示窗是否处于收起（小条）状态。
final RxBool qrdCmCollapsed = false.obs;

/// LocalConfig key for the collapsed bar's position.
const String kOptionQrdCmBarPos = 'qrd-cm-bar-pos';

/// 小条尺寸：macOS 没有自绘边框，稍高一点好拖。
Size get kQrdCmBarSize => isMacOS ? const Size(300, 44) : const Size(300, 40);

/// Whether any incoming connection is still open.
bool qrdHasActiveConnections() =>
    qrdAnyActive(gFFI.serverModel.clients.map((c) => c.disconnected));

bool _isCm() => desktopType == DesktopType.cm;

/// 窗口已隐藏，由托盘图标代替（文档 45）。
bool _inTray = false;

/// 小条是让开的结果：托盘图标重新可见时改为隐藏。用户展开后清除。
bool _away = false;

String _trayStatus() => bind.mainGetCommonSync(key: 'qrd-cm-tray');

/// 有请求等着接受或有来电时，窗口必须留在屏幕上。
bool _needsAnswer() => gFFI.serverModel.clients
    .any((c) => !c.disconnected && (!c.authorized || c.incomingVoiceCall));

/// Hides the window; the tray icon and its menu stand in for it.
Future<void> _hideInTray() async {
  if (_inTray) return;
  _inTray = true;
  if (gFFI.chatModel.isShowCMSidePage) {
    await gFFI.chatModel.toggleCMSidePage();
  }
  if (qrdCmCollapsed.value) {
    qrdCmCollapsed.value = false;
    await qrdSyncMacWindowButtons();
  }
  // 上面等待期间可能来了新连接，qrdExpandCm 已把状态改回。
  if (_inTray) await windowManager.hide();
}

/// 每半秒由 ServerModel 调用：图标看不见了就换回小条，重新看见就隐藏小条。
Future<void> qrdCheckCmTray() async {
  if (!_isCm() || !qrdHasActiveConnections()) return;
  final status = _trayStatus();
  if (_inTray) {
    // macOS 全屏时菜单栏会自动隐藏，所以只在托盘进程没了时才换回。
    if (isMacOS ? status.isNotEmpty : status == 'visible') return;
    _inTray = false;
    if (isMacOS) {
      await windowManager.show();
      await windowManager.minimize();
    } else {
      await windowManager.show();
      await _collapseToBar();
      await windowManager.setAlwaysOnTop(true);
    }
  } else if (_away && qrdCmCollapsed.value && status == 'visible') {
    await _hideInTray();
  }
}

/// 最后一个连接断开时窗口若已隐藏，就不再弹出：清掉记录，进程随后退出。
bool qrdForgetIfInTray() {
  if (!_isCm() || !_inTray) return false;
  for (final c in gFFI.serverModel.clients) {
    bind.cmRemoveDisconnectedConnection(connId: c.id);
  }
  return true;
}

/// 窗口隐藏在托盘里时为 true，并交还状态（整个窗口随后由 hideCmWindow 处理）。
bool qrdTakeInTray() {
  final v = _inTray;
  _inTray = false;
  _away = false;
  return v;
}

/// 收起：托盘图标看得见就完全隐藏，否则收成小条。
Future<void> qrdCollapseCm() async {
  if (!_isCm() || qrdCmCollapsed.value || _inTray) return;
  if (gFFI.serverModel.clients.isEmpty) return;
  _away = true;
  if (!_needsAnswer() && _trayStatus() == 'visible') return _hideInTray();
  await _collapseToBar();
}

/// Collapses the window into the bar (at its saved position, else top right).
Future<void> _collapseToBar() async {
  // 用户已经最小化了（例如在自动收起的 3 秒内），不去改最小化窗口的尺寸。
  if (await windowManager.isMinimized()) return;
  if (gFFI.chatModel.isShowCMSidePage) {
    await gFFI.chatModel.toggleCMSidePage();
  }
  _barDragged = false;
  qrdCmCollapsed.value = true;
  await qrdSyncMacWindowButtons();
  final pos = await _savedBarPos();
  if (pos != null) {
    await windowManager.setSize(kQrdCmBarSize);
    await windowManager.setPosition(pos);
  } else {
    await windowManager.setSizeAlignment(kQrdCmBarSize, Alignment.topRight);
  }
}

/// 授权后自动让开（3 秒计时、点“接受”/“提权”之后）：托盘图标看得见就隐藏；
/// 否则 macOS 最小化到 Dock（build 37 起，用户提议，小条停在屏幕上反而碍事），
/// 其他平台收成小条。手动“收起”按钮和关闭事件不走这里，不最小化。
Future<void> qrdAutoHideCm() async {
  if (!_isCm() || gFFI.serverModel.clients.isEmpty || _inTray) return;
  if (_needsAnswer()) return;
  if (!isMacOS || _trayStatus() == 'visible') return qrdCollapseCm();
  if (await windowManager.isMinimized()) return;
  if (gFFI.chatModel.isShowCMSidePage) {
    await gFFI.chatModel.toggleCMSidePage();
  }
  await windowManager.minimize();
}

/// Minimises the window to the Dock / taskbar. Closing stays impossible.
Future<void> qrdMinimizeCm() async {
  if (!_isCm()) return;
  await windowManager.minimize();
}

/// Restores the full window at the top right (also un-minimises it, so a new
/// connection, an incoming call or the last disconnect is always seen).
Future<void> qrdExpandCm() async {
  if (!_isCm()) return;
  _away = false;
  if (_inTray) {
    _inTray = false;
    await windowManager.setSizeAlignment(
        kConnectionManagerWindowSizeClosedChat, Alignment.topRight);
    await windowOnTop(null);
    // 隐藏期间的位置不一定被窗口管理器记住。
    await windowManager.setSizeAlignment(
        kConnectionManagerWindowSizeClosedChat, Alignment.topRight);
    await qrdSyncMacWindowButtons();
    return;
  }
  if (await windowManager.isMinimized()) {
    await windowManager.restore();
  }
  if (!qrdCmCollapsed.value) return;
  qrdCmCollapsed.value = false;
  await windowManager.setSizeAlignment(
      kConnectionManagerWindowSizeClosedChat, Alignment.topRight);
  await qrdSyncMacWindowButtons();
}

/// 聊天页等自己改窗口尺寸的地方调用：只改状态，不动窗口。
void qrdMarkCmExpanded() {
  if (qrdCmCollapsed.value) {
    qrdCmCollapsed.value = false;
    qrdSyncMacWindowButtons();
  }
}

Timer? _saveBarTimer;

/// Linux：收起后用户拖动过小条。
bool _barDragged = false;

/// Linux 的 window_manager 只发 move，不发 moved，而且程序自己摆放窗口时也会发，
/// 所以只在用户拖动过小条之后才记位置。
void qrdOnCmWindowMove() {
  if (isLinux && _barDragged) qrdOnCmWindowMoved();
}

/// 收起状态下窗口被拖动后记住位置（拖动时 move 事件很密，延后写一次）。
void qrdOnCmWindowMoved() {
  if (!qrdCmCollapsed.value) return;
  _saveBarTimer?.cancel();
  _saveBarTimer = Timer(const Duration(milliseconds: 600), () async {
    if (!qrdCmCollapsed.value) return;
    final p = await windowManager.getPosition();
    await bind.mainSetLocalOption(
        key: kOptionQrdCmBarPos, value: '${p.dx.round()},${p.dy.round()}');
  });
}

/// 收起小条上次保存的位置；没有保存、无法解析或已不在任何屏幕可见区内时为 null。
Future<Offset?> _savedBarPos() async {
  final v = bind.mainGetLocalOption(key: kOptionQrdCmBarPos).split(',');
  if (v.length != 2) return null;
  final x = double.tryParse(v[0]);
  final y = double.tryParse(v[1]);
  if (x == null || y == null) return null;
  // 显示器布局变了时不要把小条放到看不见的地方。
  try {
    final screens = await window_size.getScreenList();
    if (screens.isEmpty) return null;
    final r = Rect.fromLTWH(x, y, kQrdCmBarSize.width, kQrdCmBarSize.height);
    for (final s in screens) {
      final i = r.intersect(s.visibleFrame);
      if (i.width >= 40 && i.height >= 20) return Offset(x, y);
    }
  } catch (e) {
    debugPrint('qrd cm bar: screen list failed: $e');
  }
  return null;
}

/// macOS 的红绿灯按钮由系统画，Flutter 里藏不掉：有活动连接时请原生侧把
/// 关闭按钮置灰（最小化照常可用），收起时三个都藏。
Future<void> qrdSyncMacWindowButtons() async {
  if (!isMacOS || !_isCm()) return;
  try {
    await RdPlatformChannel.instance.qrdSetWindowButtons(
        disableClose: qrdHasActiveConnections(), hideAll: qrdCmCollapsed.value);
  } catch (e) {
    debugPrint('qrdSetWindowButtons failed: $e');
  }
}

/// 鼠标 / 键盘 / 剪贴板 / 文件四个“正在使用”小图标，自己每半秒刷新一次以便熄灭。
class QrdActivityIcons extends StatefulWidget {
  /// 返回此刻亮着的活动位集（kQrdAct*）。
  final int Function(DateTime now) activeKinds;
  final Color activeColor;
  final Color idleColor;
  final double size;

  const QrdActivityIcons({
    Key? key,
    required this.activeKinds,
    required this.activeColor,
    required this.idleColor,
    this.size = 14,
  }) : super(key: key);

  @override
  State<QrdActivityIcons> createState() => _QrdActivityIconsState();
}

class _QrdActivityIconsState extends State<QrdActivityIcons> {
  Timer? _timer;

  @override
  void initState() {
    super.initState();
    _timer = Timer.periodic(const Duration(milliseconds: 500), (_) {
      if (mounted) setState(() {});
    });
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final kinds = widget.activeKinds(DateTime.now());
    Widget icon(int kind, IconData data, String tip) {
      final on = kinds & kind != 0;
      return Tooltip(
        message:
            '${translate(tip)}: ${translate(on ? 'qrd_cm_in_use' : 'qrd_cm_idle')}',
        waitDuration: const Duration(milliseconds: 300),
        child: Icon(data,
            size: widget.size,
            color: on ? widget.activeColor : widget.idleColor),
      ).marginOnly(right: 4);
    }

    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        icon(kQrdActMouse, Icons.mouse_outlined, 'qrd_cm_act_mouse'),
        icon(kQrdActKeyboard, Icons.keyboard_outlined, 'qrd_cm_act_keyboard'),
        icon(kQrdActClipboard, Icons.content_paste_rounded,
            'qrd_cm_act_clipboard'),
        icon(kQrdActFile, Icons.insert_drive_file_outlined, 'qrd_cm_act_file'),
        // 对方的 AI 助手正在操作（文档 38 B.7）。
        if (kinds & kQrdActAgent != 0)
          Tooltip(
            message: translate('qrd_cm_act_agent'),
            child: Container(
              padding: const EdgeInsets.symmetric(horizontal: 5, vertical: 1),
              decoration: BoxDecoration(
                  color: const Color(0xFFB54708),
                  borderRadius: BorderRadius.circular(8)),
              child: Row(mainAxisSize: MainAxisSize.min, children: const [
                Icon(Icons.smart_toy_outlined, size: 12, color: Colors.white),
                Text(' AI',
                    style: TextStyle(
                        fontSize: 11,
                        color: Colors.white,
                        fontWeight: FontWeight.w600)),
              ]),
            ),
          ),
      ],
    );
  }
}

/// Activity bits currently lit across all open connections.
int qrdAllClientsActiveKinds(DateTime now) {
  var r = 0;
  for (final c in gFFI.serverModel.clients) {
    if (!c.disconnected) r |= c.activity.activeKinds(now);
  }
  return r;
}

/// 收起后的贴边小条：整条可拖动，点一下展开。
class QrdCmCollapsedBar extends StatelessWidget {
  final ServerModel model;
  const QrdCmCollapsedBar({Key? key, required this.model}) : super(key: key);

  @override
  Widget build(BuildContext context) {
    final active = model.clients.where((c) => !c.disconnected).toList();
    final String label;
    if (active.isEmpty) {
      label = translate('Disconnected');
    } else if (active.length == 1) {
      label = active.first.name;
    } else {
      label = translate('qrd_cm_bar_connections')
          .replaceAll('{n}', active.length.toString());
    }
    return Material(
      color: Theme.of(context).colorScheme.background,
      child: GestureDetector(
        behavior: HitTestBehavior.opaque,
        onPanStart: (_) {
          _barDragged = true;
          windowManager.startDragging();
        },
        onTap: qrdExpandCm,
        child: Container(
          decoration: BoxDecoration(
            border: Border(
                left: BorderSide(color: MyTheme.accentFg(context), width: 4)),
          ),
          padding: const EdgeInsets.symmetric(horizontal: 8),
          child: Row(
            children: [
              loadIcon(20).marginOnly(right: 6),
              Container(
                width: 8,
                height: 8,
                decoration: BoxDecoration(
                  color: active.isEmpty ? Colors.grey : Colors.green,
                  shape: BoxShape.circle,
                ),
              ).marginOnly(right: 6),
              Expanded(
                child: Text(
                  label,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                      fontSize: 13, fontWeight: FontWeight.w600),
                ),
              ),
              QrdActivityIcons(
                activeKinds: qrdAllClientsActiveKinds,
                activeColor: MyTheme.accentFg(context),
                idleColor: Colors.grey.withOpacity(0.45),
              ),
              Tooltip(
                message: translate('qrd_cm_expand'),
                child: InkWell(
                  onTap: qrdExpandCm,
                  child: Icon(Icons.open_in_full_rounded,
                      size: 16, color: MyTheme.accentFg(context)),
                ),
              ).marginOnly(left: 4),
            ],
          ),
        ),
      ),
    );
  }
}
