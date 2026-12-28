import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';

/// Keeps a macOS window drawing while it can be seen.
///
/// Every window has a Flutter engine of its own, and engine 3.24.5 starts each
/// with "not visible". It corrects that only when the occlusion state of the
/// whole application changes. A session window opened while another window of
/// ours is on screen gets no such change, so the next time the application is
/// activated or deactivated its engine reports `hidden`; the framework then
/// draws no frames although the window is in front, until all our windows have
/// been covered or hidden once (see also flutter/flutter#155977).
///
/// So when the engine says `hidden`, or macOS reports a change of this window,
/// we ask the window itself (`QrdWindowVisibility` in MainFlutterWindow.swift).
///
/// 让 macOS 窗口在看得见时一直重绘。每个窗口各有一个 Flutter 引擎，3.24.5 的引擎起始都是
/// “不可见”，只在整个应用的遮挡状态变化时才更正。已有别的窗口显示着时再打开会话窗口，
/// 等不到这个变化，下次应用切到前台或后台时引擎就报 hidden，框架不再出帧，窗口虽在最前面
/// 也不动，直到我们的窗口全部被遮住或隐藏过一次。所以引擎报 hidden、或 macOS 报告本窗口有
/// 变化时，改为询问窗口自身。

/// What macOS says about one window.
class QrdWindowFacts {
  /// Some part of the window can be seen.
  final bool visible;

  /// Our application is the active one.
  final bool active;

  /// The window takes the keyboard.
  final bool key;

  const QrdWindowFacts(
      {required this.visible, required this.active, this.key = false});

  static QrdWindowFacts? parse(dynamic v) {
    if (v is! Map || v['visible'] is! bool || v['active'] is! bool) return null;
    return QrdWindowFacts(
        visible: v['visible'], active: v['active'], key: v['key'] == true);
  }
}

/// The state to put in place of [current], or null to leave it alone.
///
/// [corrected] says that we have overruled the engine before. Only then may we
/// say `hidden`: the engine still believes the window was hidden all along, so
/// it will not reliably say so again. An engine that was never wrong keeps
/// deciding for itself. A null [current] means no state was ever reported;
/// frames are on then.
///
/// 返回应替换 [current] 的状态；null 表示不动。[corrected] 表示我们曾推翻过引擎的判断，
/// 只有这时才由我们说 hidden：引擎一直以为窗口是隐藏的，不一定会再说一遍。从未判断错的引擎
/// 仍由它自己决定。[current] 为 null 表示从未报告过状态，此时出帧是开着的。
AppLifecycleState? qrdCorrectedLifecycle({
  required AppLifecycleState? current,
  required bool corrected,
  required QrdWindowFacts facts,
}) {
  switch (current) {
    case AppLifecycleState.hidden:
      if (!facts.visible) return null;
      return facts.active
          ? AppLifecycleState.resumed
          : AppLifecycleState.inactive;
    case AppLifecycleState.resumed:
    case AppLifecycleState.inactive:
      return corrected && !facts.visible ? AppLifecycleState.hidden : null;
    case null:
    case AppLifecycleState.paused:
    case AppLifecycleState.detached:
      return null;
  }
}

/// Whether Flutter itself takes the keyboard focus away in this state: its
/// focus manager suspends the focus unless `resumed` and gives it back then. A
/// focus lost that way is not the user turning to a local control, so it must
/// not keep the remote picture from getting the keyboard back. It matters
/// when a window is focused before its corrected state arrives; the way up from
/// `hidden` passes through `inactive`.
///
/// 此状态下 Flutter 是否会自行收走键盘焦点：焦点管理器在非 resumed 时挂起焦点，resumed 时
/// 归还。这样失去的焦点不是用户转去操作本地控件，不能因此不再把键盘还给远端画面。窗口先得到
/// 焦点、更正后的状态后到时会遇到：从 hidden 恢复要经过 inactive。
bool qrdFocusSuspended(AppLifecycleState? state) =>
    state != null && state != AppLifecycleState.resumed;

class QrdWindowLifecycle with WidgetsBindingObserver {
  QrdWindowLifecycle._();

  static const _channel = MethodChannel('qrd/window_visibility');
  static QrdWindowLifecycle? _instance;

  bool _corrected = false;

  /// What macOS said last about this window; null elsewhere. Unlike the
  /// lifecycle state it also changes when only another window of ours was in
  /// front of this one.
  static final facts = ValueNotifier<QrdWindowFacts?>(null);

  /// Call once per engine, after the binding exists. macOS only.
  static void install() {
    if (_instance != null || defaultTargetPlatform != TargetPlatform.macOS) {
      return;
    }
    final self = _instance = QrdWindowLifecycle._();
    WidgetsBinding.instance.addObserver(self);
    _channel.setMethodCallHandler((call) async {
      if (call.method == 'changed') self._apply(call.arguments);
    });
    // The engine may have reported its state before we listened.
    self._ask();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.hidden) _ask();
  }

  /// Whether the user has this window in front of them. The engine alone cannot
  /// say so on macOS, where it goes by all our windows together.
  static Future<bool> inFront() async {
    final state = WidgetsBinding.instance.lifecycleState;
    if (state != null && state != AppLifecycleState.resumed) return false;
    if (defaultTargetPlatform != TargetPlatform.macOS) return true;
    final facts = QrdWindowFacts.parse(await _call('facts'));
    return facts != null && facts.visible && facts.active;
  }

  /// Bounces the Dock icon once, unless our application is the active one.
  static Future<void> attention() async {
    if (defaultTargetPlatform == TargetPlatform.macOS) await _call('attention');
  }

  /// Asks again, for a change that macOS did not tell; it shows in [facts].
  static Future<void> refresh() async => await _instance?._ask();

  static Future<dynamic> _call(String method) async {
    try {
      return await _channel.invokeMethod(method);
    } on MissingPluginException {
      // No native side in this process: leave the engine's word.
    } catch (e) {
      debugPrint('window visibility: $e');
    }
    return null;
  }

  Future<void> _ask() async => _apply(await _call('facts'));

  void _apply(dynamic v) {
    final facts = QrdWindowFacts.parse(v);
    if (facts == null) return;
    QrdWindowLifecycle.facts.value = facts;
    final to = qrdCorrectedLifecycle(
        current: WidgetsBinding.instance.lifecycleState,
        corrected: _corrected,
        facts: facts);
    if (to == null) return;
    if (!_corrected) {
      _corrected = true;
      debugPrint('window visibility: engine said hidden, corrected');
    }
    // Through the engine's own channel, so the framework makes the steps in
    // between and tells every observer.
    ServicesBinding.instance.channelBuffers.push(SystemChannels.lifecycle.name,
        SystemChannels.lifecycle.codec.encodeMessage(to.toString()), (_) {});
  }
}
