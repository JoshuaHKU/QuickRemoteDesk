// Doc 29d [20]: what closing the connection-manager window does, as a pure
// function so the "prompt window cannot be closed" rule is under test.

/// What a close request on the server / CM window turns into.
enum QrdCmCloseAction {
  /// Shrink the prompt window into its bar; the window stays.
  collapse,

  /// Close all clients and quit the process.
  quit,
}

/// The prompt window ([isCm]) cannot be closed while a connection is live:
/// a close request collapses it instead. With no live connection, and for
/// any other window, closing quits as before.
///
/// [split] (doc 58): the connections are in another process, so the window may
/// go while the tray icon ([iconVisible]) tells about them and nobody waits
/// for an answer ([needsAnswer]).
///
/// 有活动连接时提示窗（[isCm]）不能关，关闭请求改为收起；没有活动连接或是其他窗口时，
/// 关闭照旧退出。
///
/// [split]（文档 58）：连接在另一个进程里，所以只要托盘图标看得见（[iconVisible]）、
/// 又没有人在等答复（[needsAnswer]），窗口就可以关。
QrdCmCloseAction qrdCmCloseAction(
    {required bool isCm,
    required bool hasActiveConnections,
    bool split = false,
    bool iconVisible = false,
    bool needsAnswer = false}) {
  if (!isCm || !hasActiveConnections) return QrdCmCloseAction.quit;
  return split && iconVisible && !needsAnswer
      ? QrdCmCloseAction.quit
      : QrdCmCloseAction.collapse;
}

/// Whether every controller is a device of this user's own account ([kinds]:
/// how each was let in). Only then may a controller's mouse use the switches:
/// it is not known whose click it is. False when there is no controller.
///
/// 是否所有控制端都是本用户自己账号下的设备（[kinds]：各自的认证方式）。只有这时才允许
/// 控制端的鼠标去点开关：因为分不清是谁点的。没有连接时为否。
bool qrdOnlyOwnDevices(Iterable<String> kinds) =>
    kinds.isNotEmpty && kinds.every((k) => k == 'same_account');

/// A connection is live while its client is not marked disconnected.
bool qrdAnyActive(Iterable<bool> disconnected) => disconnected.any((d) => !d);
