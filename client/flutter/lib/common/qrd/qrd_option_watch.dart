// Lets an open settings page follow changes that were not made on it, such as
// `--option` on the command line, without touching what the user is typing.
//
// 让已打开的设置页跟上别处做的修改（例如命令行的 `--option`），同时不动用户正在输入的
// 内容。

import 'dart:async';
import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:flutter/widgets.dart';
import 'package:get/get.dart';

/// Tells its listeners when an option has changed, whoever changed it. The core
/// keeps a copy that is refreshed every second, so a look costs no connection.
/// Right after a change made here that copy can be the old one once more: a
/// change only counts when two looks in a row show the same.
///
/// 选项有变化时通知监听者，不论是谁改的。核心里有一份每秒刷新的副本，所以查看它不需要
/// 建立连接。在本页刚改完时，那份副本可能短暂变回旧值，因此连续两次看到相同内容才算数。
class QrdOptionWatch extends ChangeNotifier {
  static const kEvery = Duration(milliseconds: 1500);

  /// All options as JSON.
  final String Function() read;
  QrdOptionWatch(this.read);

  Timer? _timer;
  Map<String, dynamic>? _told;
  Map<String, dynamic>? _seen;

  @override
  void addListener(VoidCallback listener) {
    super.addListener(listener);
    if (_timer != null) return;
    _told = _options();
    _seen = _told;
    _timer = Timer.periodic(kEvery, (_) => look());
  }

  @override
  void removeListener(VoidCallback listener) {
    super.removeListener(listener);
    if (hasListeners) return;
    _timer?.cancel();
    _timer = null;
  }

  @visibleForTesting
  void look() {
    final now = _options();
    if (now == null) return;
    final twice = mapEquals(now, _seen);
    _seen = now;
    if (!twice || mapEquals(now, _told)) return;
    _told = now;
    notifyListeners();
  }

  Map<String, dynamic>? _options() {
    try {
      return jsonDecode(read()) as Map<String, dynamic>;
    } catch (_) {
      return null;
    }
  }
}

/// The text of an option in a field. It follows the option until the user
/// types, and again once that is saved.
///
/// 输入框里的选项文字。用户输入之前跟随选项变化，保存之后重新跟随。
class QrdOptionText {
  final TextEditingController controller;
  final RxBool edited = false.obs;
  bool _disposed = false;

  QrdOptionText(String value) : controller = TextEditingController(text: value);

  /// May be called while widgets are built.
  void follow(String value) {
    bool same() => _disposed || edited.value || controller.text == value;
    if (same()) return;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!same()) controller.text = value;
    });
  }

  /// Runs [write] with the text. What is typed meanwhile stays unsaved.
  Future<void> save(Future<void> Function(String) write) async {
    final text = controller.text;
    await write(text);
    if (!_disposed && controller.text == text) edited.value = false;
  }

  void dispose() {
    _disposed = true;
    controller.dispose();
  }
}
