import 'package:flutter/foundation.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/common/qrd_session_visible.dart';
import 'package:flutter_hbb/common/qrd_window_lifecycle.dart';
import 'package:window_manager/window_manager.dart';

/// Whether this window can be seen: false while it is minimized or in the tray, and on macOS also
/// while other windows cover it. For what asks again and again, and need not while nobody looks.
///
/// 本窗口是否看得见：最小化、收进托盘时为 false，macOS 上被完全遮住时也是。供定时查询的地方使用，
/// 没人看时不必查。
class QrdWindowSeen extends ValueNotifier<bool> with WindowListener {
  final bool _mac;
  bool _gone = false;

  /// [mac]: for tests; as the system is otherwise.
  QrdWindowSeen({bool? mac})
      : _mac = mac ?? isMacOS,
        super(true) {
    windowManager.addListener(this);
    QrdWindowLifecycle.facts.addListener(_update);
    _update();
  }

  void _update() => value = qrdSessionVisible(
      otherTab: false,
      pointerInside: false,
      isMacOS: _mac,
      facts: QrdWindowLifecycle.facts.value,
      windowGone: _gone);

  @override
  void onWindowEvent(String eventName) {
    _gone = qrdWindowGone(_gone, eventName);
    _update();
  }

  @override
  void dispose() {
    windowManager.removeListener(this);
    QrdWindowLifecycle.facts.removeListener(_update);
    super.dispose();
  }
}
