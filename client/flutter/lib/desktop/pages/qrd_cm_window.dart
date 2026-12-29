// The controlled side's connection window that "cannot be closed".
//
// While a connection is live the window must stay: the close button is hidden
// (the macOS red button is greyed out) and a close request collapses it instead.
// Minimising works as usual (since build 35: to the Dock / taskbar, restored
// when a new connection arrives).
// Collapsed means a small bar at the screen edge (the window itself shrinks) with
// the number of connections and the "in use" indicators; a click expands it.
// While the tray icon stands in for it (doc 45), making way means hiding
// completely: the connections and "disconnect" are in the tray menu. On Windows
// an icon behind the arrow of the taskbar counts too, which the window then
// says before it goes (doc 99 §2). The bar is
// used only when there is no icon to go by (on macOS, making way automatically
// still minimises to the Dock).
// Started on demand (doc 58, qrdCmSplit), the connections live in the manager
// process, so making way and closing both quit this process; while there is no
// icon to go by the window may not be closed and still becomes the bar.
// The bar's position is kept in this machine's LocalConfig (qrd-cm-bar-pos).
// macOS has its own bar size; expanding returns to the full size, top right.
//
// 被控端提示窗“不可关闭”。
//
// 有活动连接时提示窗不能关：关闭按钮隐藏（macOS 红灯置灰），关闭事件改成“收起”；
// 最小化照常（build 35 起恢复，最小化到 Dock / 任务栏，新连接到来时自动还原）；
// 收起状态是贴在屏幕边上的一条小窗（窗口本身缩小），显示连接数和“正在使用”指示，
// 点一下展开。
// 有托盘图标代替时（文档 45），让开就是完全隐藏，连接信息和“断开”在托盘菜单里。
// Windows 上图标收在任务栏的箭头里也算，窗口离开前会说明
// （文档 99 §2）。没有可依靠的图标时才用小条（macOS 自动让开时仍最小化到 Dock）。
// 按需启动（文档 58，qrdCmSplit）：连接在后台进程里，让开和关闭都是退出本进程；
// 没有可依靠的图标时不能关，仍收成小条。
// 小条的位置记在本机 LocalConfig（qrd-cm-bar-pos）；
// macOS 的小条尺寸与其他平台不同；展开时回到右上角的原尺寸。

import 'dart:async';
import 'dart:convert';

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
import 'qrd_power_notice.dart';

/// Whether the window is collapsed into the bar.
///
/// 提示窗是否处于收起（小条）状态。
final RxBool qrdCmCollapsed = false.obs;

/// LocalConfig key for the collapsed bar's position.
const String kOptionQrdCmBarPos = 'qrd-cm-bar-pos';

/// Size of the bar: macOS draws no frame of its own, so a little taller is
/// easier to drag.
///
/// 小条尺寸：macOS 没有自绘边框，稍高一点好拖。
Size get kQrdCmBarSize => isMacOS ? const Size(300, 44) : const Size(300, 40);

/// Whether any incoming connection is still open.
bool qrdHasActiveConnections() =>
    qrdAnyActive(gFFI.serverModel.clients.map((c) => c.disconnected));

bool _isCm() => desktopType == DesktopType.cm;

bool? _split;

/// Whether this window was started on demand by the background connection
/// manager (doc 58).
///
/// 窗口是后台连接管理按需启动的（文档 58）。
bool get qrdCmSplit =>
    _isCm() && (_split ??= bind.mainGetCommonSync(key: 'qrd-cm-split') == 'Y');

/// Whether the window may be closed while connections are live (decides the
/// title bar buttons and the macOS red button).
///
/// 有连接时窗口能不能关（决定标题栏按钮和 macOS 红灯）。
final RxBool qrdCmClosable = false.obs;

QrdCmCloseAction _closeAction() => qrdCmCloseAction(
    isCm: _isCm(),
    hasActiveConnections: qrdHasActiveConnections(),
    split: qrdCmSplit,
    iconVisible: _trayStatus() == 'visible',
    needsAnswer: _needsAnswer());

/// Close button, red button, Alt+F4. False: the caller goes on as before,
/// disconnecting everyone and quitting.
///
/// 关闭按钮、红灯、Alt+F4。返回 false：照旧断开所有连接再退出。
bool qrdCloseCm() {
  if (_closeAction() == QrdCmCloseAction.collapse) {
    qrdCollapseCm();
    return true;
  }
  if (!qrdCmSplit) return false;
  qrdQuitCmWindow();
  return true;
}

bool _quitting = false;

/// Quits this process; the connections live in the manager and are unaffected.
///
/// 退出本进程；连接在后台进程里，不受影响。
Future<void> qrdQuitCmWindow() async {
  if (_quitting) return;
  _quitting = true;
  await bind.mainSetCommon(key: 'qrd-cm-window', value: 'bye');
  if (isMacOS) {
    RdPlatformChannel.instance.terminate();
  } else if (isLinux) {
    // Destroying the window directly crashes the engine (doc 38 V2 A.4).
    //
    // 直接销毁窗口会让引擎崩溃（文档 38 V2 A.4）。
    bind.mainSetCommon(key: 'qrd-quit-cm', value: '');
  } else {
    await windowManager.setPreventClose(false);
    windowManager.close();
  }
}

/// Tells the manager whether the window is expanded, or only a bar / minimised.
///
/// 告诉后台窗口是展开着，还是只剩小条 / 最小化。
void _tellOpen(bool open) {
  if (qrdCmSplit && !_quitting) {
    bind.mainSetCommon(key: 'qrd-cm-window', value: open ? 'open' : 'bar');
  }
}

/// The row that is open when there are several connections.
///
/// 多连接时展开的那一行。
int? qrdCmExpandedId;

/// Takes over the chat and file records the manager kept, and shows the window
/// according to why it was started.
///
/// 接手后台保存的聊天和文件记录，并按启动原因显示。
Future<void> qrdApplyCmStart() async {
  if (!qrdCmSplit) return;
  final model = gFFI.serverModel;
  await model.updateClientState();
  final Map<String, dynamic> start;
  try {
    start = jsonDecode(bind.mainGetCommonSync(key: 'qrd-cm-start'));
  } catch (e) {
    debugPrint('qrd cm start: $e');
    return;
  }
  model.setShowElevation(start['elevation'] == true);
  for (final f in start['files'] as List) {
    gFFI.cmFileModel.qrdRestore(f['id'], f['action'], f['log']);
  }
  for (final c in model.clients) {
    c.unreadChatMessageCount.value = 0;
  }
  for (final chat in start['chats'] as List) {
    final client =
        model.clients.firstWhereOrNull((c) => c.peerId == chat['peer']);
    if (client == null) continue;
    gFFI.chatModel.qrdRestore(client, chat['lines'] as List);
    client.unreadChatMessageCount.value = chat['unread'];
  }
  final id = start['id'] as int;
  switch (start['reason']) {
    case 'bar':
      await qrdAutoHideCm();
      break;
    case 'power':
      await model.qrdShowClient(0);
      break;
    case 'notice':
      model.qrdAutoCollapseSoon();
      break;
    default:
      final at = start['at'] as List?;
      await model.qrdShowClient(id,
          chat: start['reason'] == 'chat',
          at: at == null ? null : Offset(at[0] * 1.0, at[1] * 1.0));
  }
}

/// Moves the window to the top right of the screen that contains [p] (the one
/// the controller is looking at).
///
/// 把窗口移到包含 [p] 的那块屏幕的右上角（对方正在看的屏幕）。
Future<void> qrdMoveCmTo(Offset p) async {
  try {
    // Screen bounds are half-open, so use a point a little further inside.
    //
    // 屏幕边界是半开的，取靠里一点的点。
    final point = p + const Offset(8, 8);
    final screen = (await window_size.getScreenList())
        .firstWhereOrNull((s) => s.frame.contains(point));
    if (screen == null) return;
    // Screen coordinates on Windows are physical pixels; window_manager uses
    // logical ones.
    //
    // Windows 的屏幕坐标是物理像素，window_manager 用的是逻辑像素。
    final scale = isWindows ? windowManager.getDevicePixelRatio() : 1.0;
    final size = await windowManager.getSize();
    await windowManager.setPosition(Offset(
        screen.visibleFrame.right / scale - size.width,
        screen.visibleFrame.top / scale));
  } catch (e) {
    debugPrint('qrd cm: move to screen failed: $e');
  }
}

/// The user brought the window back from the Dock / taskbar.
///
/// 用户从程序坞 / 任务栏把窗口点了回来。
void qrdOnCmRestored() {
  if (_refit) _fitCmHeight();
  if (!qrdCmSplit || qrdCmCollapsed.value) return;
  _away = false;
  _tellOpen(true);
}

/// The window is hidden and the tray icon stands in for it (doc 45).
///
/// 窗口已隐藏，由托盘图标代替（文档 45）。
bool _inTray = false;

/// The window made way: when the tray icon is back the bar is hidden too.
/// Cleared once the user expands the window.
///
/// 窗口是主动让开的：托盘图标恢复时小条也改为隐藏。用户展开后清除。
bool _away = false;

String _trayStatus() => bind.mainGetCommonSync(key: 'qrd-cm-tray');

/// A request waiting to be accepted, or an incoming call, keeps the window on
/// screen.
///
/// 有请求等着接受或有来电时，窗口必须留在屏幕上。
bool _needsAnswer() => gFFI.serverModel.clients
    .any((c) => !c.disconnected && (!c.authorized || c.incomingVoiceCall));

/// The extra line that says where the tray icon is; null: no room for it.
/// False leaves the room empty, so that nothing moves under the pointer when a
/// click takes the line away.
///
/// 说明托盘图标在哪里的那一行；null 表示不占位置。false 表示位置留空：点一下
/// 窗口使这行消失时，下面的按钮不会在鼠标下移动。
final Rxn<bool> qrdCmIconHint = Rxn<bool>();

/// Height of the line. The window grows by it, so nothing below is cut off.
///
/// 那一行的高度。窗口加高这么多，下面的内容才不会被截掉。
double _hintHeight = 0;

/// The height was to change while the window was minimised.
///
/// 窗口最小化期间高度本应改变。
bool _refit = false;

/// Called when the 3-second timer starts or stops, and every half second.
///
/// 3 秒计时开始或停止时调用，另外每半秒调用一次。
void qrdCheckIconHint() {
  if (!_isCm()) return;
  final show = !qrdPowerNoticeShown &&
      qrdHasActiveConnections() &&
      qrdCmTellsWhereIconIs(
          timerRuns: gFFI.serverModel.cmHiddenTimer != null,
          chatOpen: gFFI.chatModel.isShowCMSidePage,
          tray: _trayStatus(),
          tucked: bind.mainGetCommonSync(key: 'qrd-cm-icon-tucked') == 'Y',
          needsAnswer: _needsAnswer());
  if (show) {
    qrdCmIconHint.value = true;
    // Expanding from the bar may have set the plain size meanwhile.
    //
    // 期间从小条展开可能又设回了原尺寸。
    _fitCmHeight();
  } else if (qrdCmIconHint.value != null) {
    qrdCmIconHint.value = false;
    _dropIconHintIfMinimised();
  }
}

/// Nobody sees the window: the empty room can go.
Future<void> _dropIconHintIfMinimised() async {
  if (await windowManager.isMinimized() && qrdCmIconHint.value == false) {
    _dropIconHint();
  }
}

void _dropIconHint({bool resize = true}) {
  if (qrdCmIconHint.value == null) return;
  qrdCmIconHint.value = null;
  _hintHeight = 0;
  if (resize) _fitCmHeight();
}

void qrdOnIconHintHeight(double height) {
  if (qrdCmIconHint.value == null || _hintHeight == height) return;
  _hintHeight = height;
  _fitCmHeight();
}

Future<void> _fitCmHeight() async {
  bool busy() => _quitting || _inTray || qrdCmCollapsed.value;
  if (busy()) return;
  if (await windowManager.isMinimized()) {
    _refit = true;
    return;
  }
  _refit = false;
  final size = await windowManager.getSize();
  final height = kConnectionManagerWindowSizeClosedChat.height + _hintHeight;
  if (busy() || (size.height - height).abs() < 1) return;
  await windowManager.setSize(Size(size.width, height));
}

/// "Later, from the icon on the taskbar". Tells [onHeight] how much room it
/// takes, which depends on the language.
///
/// “之后从任务栏图标查看”。把占用的高度告诉 [onHeight]，高度随语言而不同。
class QrdCmIconHint extends StatelessWidget {
  final String text;

  /// False: only the room for it.
  final bool shown;
  final ValueChanged<double> onHeight;

  const QrdCmIconHint(
      {Key? key, required this.text, this.shown = true, required this.onHeight})
      : super(key: key);

  @override
  Widget build(BuildContext context) {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (context.mounted) onHeight(context.size?.height ?? 0);
    });
    return Visibility(
      visible: shown,
      maintainState: true,
      maintainAnimation: true,
      maintainSize: true,
      child: Container(
        width: double.infinity,
        color: MyTheme.tint(context),
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
        child: Text(text,
            style: TextStyle(fontSize: 12, color: MyTheme.tintText(context))),
      ),
    );
  }
}

/// Hides the window; the tray icon and its menu stand in for it.
Future<void> _hideInTray() async {
  if (qrdCmSplit) return qrdQuitCmWindow();
  if (_inTray) return;
  _inTray = true;
  _dropIconHint(resize: false);
  if (gFFI.chatModel.isShowCMSidePage) {
    await gFFI.chatModel.toggleCMSidePage();
  }
  if (qrdCmCollapsed.value) {
    qrdCmCollapsed.value = false;
    await qrdSyncMacWindowButtons();
  }
  // A new connection may have come in during the awaits above; qrdExpandCm has
  // then already reset the state.
  //
  // 上面等待期间可能来了新连接，qrdExpandCm 已把状态改回。
  if (_inTray) await windowManager.hide();
}

/// Called by ServerModel every half second: back to the bar when there is no
/// icon to go by any more, and the bar hides when there is one again.
///
/// 每半秒由 ServerModel 调用：没有可依靠的图标了就换回小条，恢复了就隐藏小条。
Future<void> qrdCheckCmTray() async {
  if (!_isCm()) return;
  qrdCheckIconHint();
  if (qrdCmSplit) {
    final closable = _closeAction() == QrdCmCloseAction.quit;
    if (qrdCmClosable.value != closable) {
      qrdCmClosable.value = closable;
      await qrdSyncMacWindowButtons();
    }
    if (_away &&
        closable &&
        !qrdPowerNoticeShown &&
        qrdHasActiveConnections()) {
      await qrdQuitCmWindow();
    }
    return;
  }
  if (!qrdHasActiveConnections()) return;
  final status = _trayStatus();
  if (_inTray) {
    // The macOS menu bar hides itself in full screen, so there the window comes
    // back only when the tray process is gone.
    //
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
  } else if (_away &&
      qrdCmCollapsed.value &&
      qrdCmLeavesNoBar(
          tray: status, needsAnswer: isWindows && _needsAnswer())) {
    await _hideInTray();
  }
}

/// If the window is hidden when the last connection ends it does not pop up
/// again: the records are cleared and the process quits afterwards.
///
/// 最后一个连接断开时窗口若已隐藏，就不再弹出：清掉记录，进程随后退出。
bool qrdForgetIfInTray() {
  if (!_isCm() || !_inTray) return false;
  for (final c in gFFI.serverModel.clients) {
    bind.cmRemoveDisconnectedConnection(connId: c.id);
  }
  return true;
}

/// True when the window was hidden in the tray, and hands that state over
/// (hideCmWindow deals with the whole window next).
///
/// 窗口隐藏在托盘里时为 true，并交还状态（整个窗口随后由 hideCmWindow 处理）。
bool qrdTakeInTray() {
  final v = _inTray;
  _inTray = false;
  _away = false;
  return v;
}

/// Collapse: hidden completely when the tray icon stands in for it, else the bar.
///
/// 收起：有托盘图标代替就完全隐藏，否则收成小条。
Future<void> qrdCollapseCm() async {
  if (!_isCm() || qrdCmCollapsed.value || _inTray) return;
  if (gFFI.serverModel.clients.isEmpty) return;
  if (qrdPowerNoticeShown) return;
  _away = true;
  if (qrdCmLeavesNoBar(tray: _trayStatus(), needsAnswer: _needsAnswer())) {
    return _hideInTray();
  }
  await _collapseToBar();
}

/// Collapses the window into the bar (at its saved position, else top right).
Future<void> _collapseToBar() async {
  // Already minimised by the user (say within the 3 seconds before it makes way
  // by itself): do not resize a minimised window.
  //
  // 用户已经最小化了（例如在自动收起的 3 秒内），不去改最小化窗口的尺寸。
  if (await windowManager.isMinimized()) return;
  if (gFFI.chatModel.isShowCMSidePage) {
    await gFFI.chatModel.toggleCMSidePage();
  }
  _barDragged = false;
  qrdCmCollapsed.value = true;
  _dropIconHint(resize: false);
  _tellOpen(false);
  await qrdSyncMacWindowButtons();
  final pos = await _savedBarPos();
  if (pos != null) {
    await windowManager.setSize(kQrdCmBarSize);
    await windowManager.setPosition(pos);
  } else {
    await windowManager.setSizeAlignment(kQrdCmBarSize, Alignment.topRight);
  }
}

/// Makes way by itself after authorisation (3-second timer, or after "Accept" /
/// "Elevate"): hidden when the tray icon stands in; otherwise macOS minimises
/// to the Dock (since build 37, at the user's suggestion: a bar left on screen
/// is more in the way) and other platforms use the bar. The collapse button and
/// close requests do not come through here and never minimise.
///
/// 授权后自动让开（3 秒计时、点“接受”/“提权”之后）：有托盘图标代替就隐藏；
/// 否则 macOS 最小化到 Dock（build 37 起，用户提议，小条停在屏幕上反而碍事），
/// 其他平台收成小条。手动“收起”按钮和关闭事件不走这里，不最小化。
Future<void> qrdAutoHideCm() async {
  if (!_isCm() || gFFI.serverModel.clients.isEmpty || _inTray) return;
  if (_needsAnswer() || qrdPowerNoticeShown) return;
  if (!isMacOS || _trayStatus() == 'visible') return qrdCollapseCm();
  if (await windowManager.isMinimized()) return;
  _away = true;
  _tellOpen(false);
  if (gFFI.chatModel.isShowCMSidePage) {
    await gFFI.chatModel.toggleCMSidePage();
  }
  await windowManager.minimize();
}

/// Minimises the window to the Dock / taskbar. Closing stays impossible.
Future<void> qrdMinimizeCm() async {
  if (!_isCm()) return;
  _tellOpen(false);
  await windowManager.minimize();
}

/// Whether the window has made way (bar, minimised or hidden).
///
/// 是否已让开（小条、最小化或隐藏）。
bool get qrdCmAway => _away || qrdCmCollapsed.value;

/// Restores the full window at the top right (also un-minimises it, so a new
/// connection, an incoming call or the last disconnect is always seen).
Future<void> qrdExpandCm() async {
  if (!_isCm()) return;
  _away = false;
  _tellOpen(true);
  if (_inTray) {
    _inTray = false;
    await windowManager.setSizeAlignment(
        kConnectionManagerWindowSizeClosedChat, Alignment.topRight);
    await windowOnTop(null);
    // Window managers do not always remember a position set while hidden.
    //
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

/// For callers that resize the window themselves, such as the chat page: only
/// the state changes, the window is not touched.
///
/// 聊天页等自己改窗口尺寸的地方调用：只改状态，不动窗口。
void qrdMarkCmExpanded() {
  _dropIconHint(resize: false);
  if (qrdCmCollapsed.value) {
    qrdCmCollapsed.value = false;
    _tellOpen(true);
    qrdSyncMacWindowButtons();
  }
}

Timer? _saveBarTimer;

/// Linux: the user has dragged the bar since it was collapsed.
///
/// Linux：收起后用户拖动过小条。
bool _barDragged = false;

/// window_manager on Linux sends only move, never moved, and also sends it when
/// the program places the window, so the position is saved only after the user
/// has dragged the bar.
///
/// Linux 的 window_manager 只发 move，不发 moved，而且程序自己摆放窗口时也会发，
/// 所以只在用户拖动过小条之后才记位置。
void qrdOnCmWindowMove() {
  if (isLinux && _barDragged) qrdOnCmWindowMoved();
}

/// Remembers where the bar was dragged to (move events come in bursts, so the
/// write is delayed and done once).
///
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

/// The bar's saved position; null when there is none, it does not parse, or it
/// is no longer inside any screen's visible area.
///
/// 收起小条上次保存的位置；没有保存、无法解析或已不在任何屏幕可见区内时为 null。
Future<Offset?> _savedBarPos() async {
  final v = bind.mainGetLocalOption(key: kOptionQrdCmBarPos).split(',');
  if (v.length != 2) return null;
  final x = double.tryParse(v[0]);
  final y = double.tryParse(v[1]);
  if (x == null || y == null) return null;
  // After a change of display layout, do not put the bar where nobody sees it.
  //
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

/// The macOS traffic lights are drawn by the system and cannot be hidden from
/// Flutter: while a connection is live and the window may not be closed, the
/// native side greys out the close button (minimise still works); collapsed, all
/// three are hidden.
///
/// macOS 的红绿灯按钮由系统画，Flutter 里藏不掉：有活动连接且窗口不许关闭时
/// 请原生侧把关闭按钮置灰（最小化照常可用），收起时三个都藏。
Future<void> qrdSyncMacWindowButtons() async {
  if (!isMacOS || !_isCm()) return;
  try {
    await RdPlatformChannel.instance.qrdSetWindowButtons(
        disableClose: qrdHasActiveConnections() && !qrdCmClosable.value,
        hideAll: qrdCmCollapsed.value);
  } catch (e) {
    debugPrint('qrdSetWindowButtons failed: $e');
  }
}

/// The four "in use" icons for mouse, keyboard, clipboard and files; refreshes
/// itself every half second so that they go out.
///
/// 鼠标 / 键盘 / 剪贴板 / 文件四个“正在使用”小图标，自己每半秒刷新一次以便熄灭。
class QrdActivityIcons extends StatefulWidget {
  /// The activity bits lit at [now] (kQrdAct*).
  ///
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
        // The controller's AI assistant is operating (doc 38 B.7).
        //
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

/// The bar shown when collapsed: draggable anywhere, a click expands it.
///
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
