import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_hbb/main.dart';
import 'package:flutter_hbb/common.dart';

enum SystemWindowTheme { light, dark }

/// The platform channel for RustDesk.
class RdPlatformChannel {
  RdPlatformChannel._();

  static final RdPlatformChannel _windowUtil = RdPlatformChannel._();

  static RdPlatformChannel get instance => _windowUtil;

  final MethodChannel _hostMethodChannel =
      MethodChannel("org.rustdesk.rustdesk/host");

  /// Bump the position of the mouse cursor, if applicable
  Future<bool> bumpMouse({required int dx, required int dy}) async {
    // No debug output; this call is too chatty.

    bool? result = await _hostMethodChannel
        .invokeMethod("bumpMouse", {"dx": dx, "dy": dy});

    return result ?? false;
  }

  /// Change the theme of the system window
  Future<void> changeSystemWindowTheme(SystemWindowTheme theme) {
    assert(isMacOS);
    if (kDebugMode) {
      print(
          "[Window ${kWindowId ?? 'Main'}] change system window theme to ${theme.name}");
    }
    return _hostMethodChannel
        .invokeMethod("setWindowTheme", {"themeName": theme.name});
  }

  /// macOS: the system window buttons of the controlled side's connection window.
  /// disableClose greys out the close button (minimise still works); hideAll
  /// hides all three (while collapsed into the bar).
  ///
  /// macOS：被控端提示窗的系统窗口按钮。
  /// disableClose：关闭按钮置灰（最小化照常）；hideAll：三个都藏（收起成小条时）。
  Future<void> qrdSetWindowButtons(
      {required bool disableClose, required bool hideAll}) {
    assert(isMacOS);
    return _hostMethodChannel.invokeMethod("qrdSetWindowButtons",
        {"disableClose": disableClose, "hideAll": hideAll});
  }

  /// macOS: the pixels of the panel this window is on, [width, height]; null
  /// when the display does not say.
  Future<List<int>?> qrdScreenPixels() {
    assert(isMacOS);
    return _hostMethodChannel.invokeListMethod<int>("qrdScreenPixels");
  }

  /// Terminate .app manually.
  Future<void> terminate() {
    assert(isMacOS);
    return _hostMethodChannel.invokeMethod("terminate");
  }
}
