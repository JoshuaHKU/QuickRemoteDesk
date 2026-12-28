import 'package:flutter_hbb/common/qrd_window_lifecycle.dart';

/// Whether anybody can see a session window; its picture stops when not
/// (doc 70 §5, client/src/qrd_pause.rs). When in doubt the answer is yes.
///
/// 是否有人看得见会话窗口；看不见时停止传画面（文档 70 §5）。拿不准就答“看得见”。

/// Whether the window is off the screen after [event], one of the
/// `kWindowEvent*` names; [gone] is the answer before it. Only for systems that
/// do not say by themselves whether a window can be seen.
bool qrdWindowGone(bool gone, String event) {
  switch (event) {
    case 'minimize':
    case 'hide':
      return true;
    case 'restore':
    case 'show':
    case 'focus':
    case 'maximize':
    case 'unmaximize':
    case 'enter-full-screen':
    case 'leave-full-screen':
      return false;
    default:
      return gone;
  }
}

/// [otherTab]: another tab of the window is in front of this one.
/// [pointerInside]: the pointer is over the picture, so the window is there
/// whatever the system says. [facts] is what macOS says about the window, null
/// elsewhere or when it does not answer; then [windowGone] decides, which macOS
/// itself never needs.
bool qrdSessionVisible({
  required bool otherTab,
  required bool pointerInside,
  required bool isMacOS,
  required QrdWindowFacts? facts,
  required bool windowGone,
}) {
  if (otherTab) return false;
  if (pointerInside) return true;
  if (isMacOS) return facts?.visible ?? true;
  return !windowGone;
}
