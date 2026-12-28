// "View only" in the session toolbar, and what the arrow next to "Disconnect" opens
// (doc 75b §4.4).

import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/consts.dart';
import 'package:flutter_hbb/models/model.dart';
import 'package:flutter_hbb/models/platform_model.dart';

/// Who may use the keyboard and mouse in a session.
enum QrdControl {
  /// This side controls the host.
  controlling,

  /// The user chose to only watch.
  watching,

  /// The host gave no permission for input; nothing here can change that.
  ///
  /// 被控端没有给键鼠权限；这里的任何操作都改变不了。
  refused,
}

QrdControl qrdControlOf(FfiModel m) => !m.keyboard
    ? QrdControl.refused
    : m.viewOnly
        ? QrdControl.watching
        : QrdControl.controlling;

/// Not for cameras, a second screen (which only watches anyway) and hosts that do not know it.
bool qrdHasWatchSwitch(FFI ffi) =>
    !isWeb &&
    ffi.connType == ConnType.defaultConn &&
    !ffi.ffiModel.qrdSecondScreen &&
    versionCmp(ffi.ffiModel.pi.version, '1.2.0') >= 0;

/// Tells the core, which keeps the choice for this session only and informs the host and the
/// other windows of the session.
Future<void> qrdTellViewOnlyOnce(SessionID sessionId, bool on) =>
    bind.sessionSetCommon(
        sessionId: sessionId, key: 'qrd-view-only-once', value: on ? 'Y' : 'N');

/// The toolbar's switch: watching or controlling for this session. It goes before the saved
/// option and does not touch it. Only this side's own input is meant; the host's permissions
/// stay as they are.
///
/// 工具栏的开关：只管本次会话，优先于保存的选项，也不改动它。它只管本端发不发输入，被控端给的权限
/// 不受影响。
Future<void> qrdToggleViewOnlyOnce(FFI ffi) async {
  final m = ffi.ffiModel;
  if (qrdControlOf(m) == QrdControl.refused) return;
  final on = !m.viewOnly;
  // A locked pointer could not be let go of afterwards.
  if (on) ffi.inputModel.setRelativeMouseMode(false);
  // This side stops first and starts last.
  if (on) m.setViewOnly(ffi.id, true);
  await qrdTellViewOnlyOnce(ffi.sessionId, on);
  if (ffi.closed) return;
  m.setViewOnly(ffi.id, on);
  showToast(translate(on ? 'qrd_view_only_now' : 'qrd_control_now'),
      alignment: Alignment.center);
}

/// The tick in the "Input" menu, which is saved for the device.
Future<void> qrdSaveViewOnly(FFI ffi, bool value) async {
  final m = ffi.ffiModel;
  Future<bool?> get(String option) =>
      bind.sessionGetToggleOption(sessionId: ffi.sessionId, arg: option);
  // legacy 1.6.0: a second screen's "view only" lives in this window only
  // (qrd_features.dart). Unticking it lifts that, and must not flip the
  // persisted option into the wrong state.
  if (m.qrdLocalViewOnly && !value) {
    m.qrdLocalViewOnly = false;
    m.setViewOnly(ffi.id, await get(kOptionToggleViewOnly) ?? false);
    return;
  }
  await bind.sessionToggleOption(
      sessionId: ffi.sessionId, value: kOptionToggleViewOnly);
  m.setViewOnly(ffi.id, await get(kOptionToggleViewOnly) ?? value);
  m.setShowMyCursor(await get(kOptionToggleShowMyCursor) ?? value);
}

/// The switch itself. [label]: with words next to the eye while the session only watches;
/// [size] 20 for the handle of the folded toolbar.
class QrdWatchSwitch extends StatelessWidget {
  final FFI ffi;
  final bool label;
  final double size;
  final EdgeInsets margin;
  const QrdWatchSwitch(
      {Key? key,
      required this.ffi,
      required this.label,
      this.size = QrdTokens.toolbarButton,
      this.margin = EdgeInsets.zero})
      : super(key: key);

  @override
  Widget build(BuildContext context) => ListenableBuilder(
        listenable: ffi.ffiModel,
        builder: (context, _) => qrdHasWatchSwitch(ffi)
            ? Padding(
                padding: margin,
                child: _button(context, qrdControlOf(ffi.ffiModel)))
            : const SizedBox.shrink(),
      );

  Widget _button(BuildContext context, QrdControl c) {
    final small = size < QrdTokens.iconButton;
    final grey = Theme.of(context).disabledColor;
    final (text, tip, bg, fg) = switch (c) {
      QrdControl.controlling => (
          '',
          'qrd_view_only_start',
          Colors.transparent,
          Theme.of(context).iconTheme.color ?? MyTheme.accentFg(context)
        ),
      QrdControl.watching => (
          'qrd_view_only_on',
          'qrd_view_only_on',
          QrdTokens.watchBg(context),
          QrdTokens.watchText(context)
        ),
      QrdControl.refused => (
          'qrd_view_only_peer',
          'qrd_no_input_perm',
          grey.withOpacity(0.12),
          grey
        ),
    };
    final words = label && text.isNotEmpty;
    final radius = BorderRadius.circular(
        small ? QrdTokens.radiusSmall : QrdTokens.radiusRow);
    return Tooltip(
      message: translate(tip),
      excludeFromSemantics: true,
      child: Semantics(
        button: true,
        enabled: c != QrdControl.refused,
        toggled: c != QrdControl.controlling,
        label: translate(c == QrdControl.refused ? text : tip),
        excludeSemantics: true,
        onTap: c == QrdControl.refused
            ? null
            : () => unawaited(qrdToggleViewOnlyOnce(ffi)),
        child: Material(
          color: bg,
          borderRadius: radius,
          child: InkWell(
            canRequestFocus: false,
            borderRadius: radius,
            onTap: c == QrdControl.refused
                ? null
                : () => unawaited(qrdToggleViewOnlyOnce(ffi)),
            child: Container(
              height: size,
              width: words ? null : size,
              padding: words
                  ? const EdgeInsets.symmetric(horizontal: QrdTokens.space8)
                  : EdgeInsets.zero,
              child: Row(
                mainAxisSize: MainAxisSize.min,
                mainAxisAlignment: MainAxisAlignment.center,
                children: [
                  Icon(Icons.visibility, size: small ? 16 : 20, color: fg),
                  if (words) ...[
                    const SizedBox(width: 6),
                    Text(translate(text),
                        style:
                            TextStyle(fontSize: QrdTokens.textNote, color: fg)),
                  ],
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}

// ------------------------------------------------- disconnect and ask for a lock

/// Whether the arrow next to "Disconnect" has anything to offer.
bool qrdHasLockRequest(FFI ffi) =>
    !isWeb &&
    ffi.connType == ConnType.defaultConn &&
    !ffi.ffiModel.isPeerAndroid;

/// Why the host cannot be asked to lock now, as a translation key; null when it can. Watching by
/// choice does not matter: the host goes by the permission it gave.
///
/// 现在不能请对方锁屏的原因（译文键）；可以时为 null。自己选的仅观看不影响，被控端看的是它给的权限。
String? qrdLockRefusal(FFI ffi) {
  if (!ffi.ffiModel.keyboard) return 'qrd_lock_no_perm';
  // The core decides the same way when it is asked to do it.
  final refusal = bind.sessionGetCommonSync(
      sessionId: ffi.sessionId, key: 'qrd-lock-refusal', param: '');
  return refusal == '' ? null : refusal ?? 'qrd_lock_no_link';
}

/// Whether the saved "lock after I disconnect", now [on], may be changed. While this side only
/// watches it can be taken back, as it may still be in force, but not set.
///
/// 能否改保存的“断开后锁屏”（现在是 [on]）。仅观看时可以取消，因为它可能仍然生效；但不能打开。
bool qrdMayToggleLockAfter(FfiModel m, bool on) =>
    m.keyboard && (on || !m.viewOnly);

/// The menu entry "Disconnect and ask for a lock". It says neither before nor after that the
/// host is locked, because nobody here knows.
///
/// 菜单项“断开并请求锁屏”。前后都不说对方已锁屏，因为这边并不知道。
class QrdDisconnectAndLockItem extends StatefulWidget {
  final FFI ffi;
  const QrdDisconnectAndLockItem({Key? key, required this.ffi})
      : super(key: key);

  @override
  State<QrdDisconnectAndLockItem> createState() =>
      _QrdDisconnectAndLockItemState();
}

class _QrdDisconnectAndLockItemState extends State<QrdDisconnectAndLockItem> {
  Timer? _timer;

  @override
  void initState() {
    super.initState();
    // The link may break while the menu is open.
    _timer = Timer.periodic(const Duration(seconds: 1), (_) => setState(() {}));
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  /// The core sends the request, ends the session and closes its windows, or does nothing if
  /// the link broke just now.
  void _go() {
    unawaited(bind.sessionSetCommon(
        sessionId: widget.ffi.sessionId,
        key: 'qrd-disconnect-lock',
        value: ''));
  }

  @override
  Widget build(BuildContext context) => ListenableBuilder(
        listenable: widget.ffi.ffiModel,
        builder: (context, _) {
          final refusal = qrdLockRefusal(widget.ffi);
          return MenuItemButton(
            onPressed: refusal == null ? _go : null,
            child: Padding(
              padding: const EdgeInsets.symmetric(vertical: QrdTokens.space4),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                mainAxisSize: MainAxisSize.min,
                children: [
                  Text(translate('qrd_disconnect_lock')),
                  Text(translate(refusal ?? 'qrd_lock_unconfirmed'),
                      style: TextStyle(
                          fontSize: QrdTokens.textNote,
                          color: Theme.of(context).hintColor)),
                ],
              ),
            ),
          );
        },
      );
}
