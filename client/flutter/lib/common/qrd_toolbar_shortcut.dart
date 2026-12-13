import 'dart:io' show Platform;

import 'package:flutter/services.dart';

/// Ctrl+Shift+M (macOS: Cmd+Shift+M), the collapse-toolbar
/// shortcut, when keys go through Flutter ("Input source 2"); with the rdev
/// grab the Rust side catches it (`should_block_qrd_toolbar_shortcut`).
bool qrdIsToolbarShortcut(LogicalKeyboardKey key,
    {required bool ctrl,
    required bool shift,
    required bool alt,
    required bool meta,
    bool? mac}) {
  if (key != LogicalKeyboardKey.keyM) return false;
  return (mac ?? Platform.isMacOS)
      ? (meta && shift && !ctrl && !alt)
      : (ctrl && shift && !alt && !meta);
}

/// Toolbar collapse shortcut: Ctrl+Shift+M (macOS: Cmd+Shift+M) on Flutter's key path. The M of a
/// consumed shortcut is consumed up to and including its key-up: upstream
/// compared modifiers again on the key-up, so releasing Shift / Ctrl / Cmd
/// before M sent the peer an M key-up with no key-down.
class QrdToolbarShortcut {
  bool _down = false;

  /// Forget a pending press, e.g. when the session window loses focus and
  /// the key-up of M may never be delivered (29d [10]).
  void reset() => _down = false;

  /// `down`: a first key-down; `up`: a key-up (neither: a repeat). Returns
  /// true when the event is consumed here; calls `fire` once per press.
  bool handle(LogicalKeyboardKey key,
      {required bool down,
      required bool up,
      required bool ctrl,
      required bool shift,
      required bool alt,
      required bool meta,
      required void Function() fire,
      bool? mac}) {
    if (key == LogicalKeyboardKey.keyM && _down) {
      if (up) _down = false;
      return true;
    }
    if (!qrdIsToolbarShortcut(key,
        ctrl: ctrl, shift: shift, alt: alt, meta: meta, mac: mac)) {
      return false;
    }
    if (down) {
      _down = true;
      fire();
    }
    return true;
  }
}
