// Restarts and shutdowns of other devices, as the main window follows them
// (doc 72 §7.7). The work is done in Rust (qrd_power/controller.rs); this reads
// its state. It belongs to the window and not to a page, so that changing the
// view or searching ends nothing.
//
// 主窗口跟踪其他设备的重启和关机（文档 72 §7.7）。实际工作在 Rust 里
// （qrd_power/controller.rs），这里只读取状态。它属于窗口而不是某个页面，
// 所以切换视图或搜索不会中断观察。

import 'dart:async';
import 'dart:convert';

import 'package:flutter/foundation.dart';

/// The first build that knows these requests (`qrd_power::SINCE_BUILD`).
const kQrdPowerSinceBuild = 82;

/// How long a completed one stays on the page.
const kQrdPowerKeep = Duration(minutes: 10);

/// Input at the device within this time: somebody may be there.
const kQrdPowerInUseSecs = 300;

/// `Phase` in controller.rs.
enum QrdPowerPhase {
  connecting,
  asking,
  sending,
  counting,
  running,
  offline,
  back,
  backUnsure,
  off,
  gaveUp,
  cancelled,
  refused,
  failed;

  static QrdPowerPhase? parse(String name) => switch (name) {
        'back_unsure' => backUnsure,
        'gave_up' => gaveUp,
        _ => values.where((p) => p.name == name).firstOrNull,
      };

  bool get isEnd => index > offline.index;
}

/// `Cancelling` in controller.rs: how far a cancel got that the device was
/// sent. Only the phase `cancelled` means that it was cancelled.
///
/// 对应 controller.rs 的 `Cancelling`：已发给对方的取消进行到哪一步。只有阶段
/// `cancelled` 才表示已经取消。
enum QrdPowerCancel {
  no,
  asked,
  unconfirmed,
  tooLate;

  /// One that is not known must not pass for "nothing was cancelled".
  static QrdPowerCancel parse(String? name) => switch (name) {
        null || '' || 'no' => no,
        'asked' => asked,
        'too_late' => tooLate,
        _ => unconfirmed,
      };
}

/// What the device said about itself. Null: it does not know.
class QrdPowerInfo {
  final int sessions;
  final int? idleSecs;
  final bool? loggedIn;
  final bool? diskEncrypted;
  final bool safeRestart;
  final bool? canWake;

  QrdPowerInfo.fromJson(Map<String, dynamic> j)
      : sessions = j['sessions'] as int? ?? 0,
        idleSecs = j['idle_secs'] as int?,
        loggedIn = j['logged_in'] as bool?,
        diskEncrypted = j['disk_encrypted'] as bool?,
        safeRestart = j['safe_restart'] == true,
        canWake = j['can_wake'] as bool?;

  bool get somebodyThere =>
      loggedIn != false && (idleSecs ?? 0) < kQrdPowerInUseSecs;

  /// Somebody may be there, but the device cannot tell.
  bool get cannotTell => loggedIn == null || idleSecs == null;
}

/// One restart or shutdown.
class QrdPowerState {
  final String id;
  final bool restart;
  final QrdPowerPhase phase;
  final String error;

  /// [error] was found out here, before or without the device saying so: not a
  /// "no" of the device. Some codes come from either side.
  ///
  /// [error] 是本机自己判断的，不是对方拒绝。有些代码两边都会给出。
  final bool errorHere;

  /// The connection broke before the answer.
  final bool unknown;

  /// The last look at the server said nothing.
  final bool blind;

  /// The order is out and can still be taken back.
  final bool canCancel;
  final QrdPowerCancel cancel;
  final int acceptedAt;
  final int until;
  final int offlineAt;
  final int endedAt;
  final QrdPowerInfo? info;

  const QrdPowerState({
    required this.id,
    required this.restart,
    required this.phase,
    this.error = '',
    this.errorHere = false,
    this.unknown = false,
    this.blind = false,
    this.canCancel = false,
    this.cancel = QrdPowerCancel.no,
    this.acceptedAt = 0,
    this.until = 0,
    this.offlineAt = 0,
    this.endedAt = 0,
    this.info,
  });

  static QrdPowerState? fromJson(Map<String, dynamic> j) {
    final phase = QrdPowerPhase.parse('${j['phase']}');
    if (phase == null) return null;
    final info = j['info'];
    return QrdPowerState(
      id: '${j['id']}',
      restart: j['restart'] == true,
      phase: phase,
      error: '${j['error'] ?? ''}',
      errorHere: j['error_here'] == true,
      unknown: j['unknown'] == true,
      blind: j['blind'] == true,
      canCancel: j['can_cancel'] == true,
      cancel: QrdPowerCancel.parse(j['cancel'] as String?),
      acceptedAt: j['accepted_at'] as int? ?? 0,
      until: j['until'] as int? ?? 0,
      offlineAt: j['offline_at'] as int? ?? 0,
      endedAt: j['ended_at'] as int? ?? 0,
      info: info is Map<String, dynamic> ? QrdPowerInfo.fromJson(info) : null,
    );
  }

  /// Before it was accepted only the dialog shows it.
  bool get isShown => acceptedAt > 0;

  bool get inProgress => isShown && !phase.isEnd;

  /// It went as it should have, and may go from the page by itself.
  bool get isDone => switch (phase) {
        QrdPowerPhase.back ||
        QrdPowerPhase.off ||
        QrdPowerPhase.cancelled =>
          true,
        _ => false,
      };

  /// Steps completed, of [steps].
  int get stepsDone => switch (phase) {
        QrdPowerPhase.off => 2,
        QrdPowerPhase.back || QrdPowerPhase.backUnsure => 3,
        _ => offlineAt > 0 ? 2 : (unknown ? 0 : 1),
      };

  int get steps => restart ? 3 : 2;

  /// The sentence for `refused`.
  String refusal(String Function(String) t) => errorHere
      ? qrdPowerError(error, t)
      : t('qrd_power_refused').replaceAll('{}', qrdPowerError(error, t));

  /// Said by a screen reader when it changes; so there is no time in it.
  ///
  /// 读屏内容，变化时播报一次，所以不含计时。
  String sentence(String Function(String) t) {
    final what = switch (phase) {
      QrdPowerPhase.back => t('qrd_power_back'),
      QrdPowerPhase.backUnsure => t('qrd_power_back_unsure'),
      QrdPowerPhase.off => t('qrd_power_off'),
      QrdPowerPhase.gaveUp =>
        t(restart ? 'qrd_power_gave_up' : 'qrd_power_gave_up_off'),
      QrdPowerPhase.cancelled => t('qrd_power_cancelled'),
      QrdPowerPhase.refused => refusal(t),
      QrdPowerPhase.failed =>
        t('qrd_power_failed').replaceAll('{}', qrdPowerError(error, t)),
      _ when cancel == QrdPowerCancel.asked => t('qrd_power_cancelling'),
      // Once it is seen to be offline that says enough.
      _ when cancel != QrdPowerCancel.no && phase != QrdPowerPhase.offline =>
        t(cancel == QrdPowerCancel.tooLate
            ? 'qrd_power_cancel_too_late'
            : restart
                ? 'qrd_power_cancel_unconfirmed'
                : 'qrd_power_cancel_unconfirmed_off'),
      _ when blind => t('qrd_power_blind'),
      _ when unknown => t('qrd_power_unknown'),
      QrdPowerPhase.offline => t('qrd_power_offline'),
      QrdPowerPhase.running =>
        t(restart ? 'qrd_power_restarting' : 'qrd_power_shutting_down'),
      _ => t('qrd_power_accepted'),
    };
    return what;
  }

  /// [sentence] with the seconds to go while it counts down.
  String text(String Function(String) t, int nowMs) =>
      phase == QrdPowerPhase.counting && !unknown && cancel == QrdPowerCancel.no
          ? t('qrd_power_accepted_in').replaceAll('{}', '${secondsLeft(nowMs)}')
          : sentence(t);

  int secondsLeft(int nowMs) =>
      until <= nowMs ? 0 : ((until - nowMs) / 1000).ceil();

  /// Time since it was accepted, or how long it took.
  Duration elapsed(int nowMs) =>
      Duration(milliseconds: (endedAt > 0 ? endedAt : nowMs) - acceptedAt);
}

const _kErrors = {
  'off',
  'two_factor',
  'click_only',
  'not_same_account',
  'busy_session',
  'busy_user',
  'stale_boot',
  'updating',
  'in_progress',
  'unsupported',
  'system',
  'too_late',
  'too_old',
  'key_changed',
  'key_unverified',
  'bad_answer',
  'not_connected',
};

/// The sentence for a code of `qrd_power::error`; other text is as the device
/// sent it.
String qrdPowerError(String code, String Function(String) t) =>
    t(_kErrors.contains(code) ? 'qrd_power_err_$code' : code);

/// "1:12".
String qrdPowerClock(Duration d) {
  final s = d.isNegative ? 0 : d.inSeconds;
  return '${s ~/ 60}:${(s % 60).toString().padLeft(2, '0')}';
}

/// "14:02:10".
String qrdPowerTime(int ms) {
  final t = DateTime.fromMillisecondsSinceEpoch(ms);
  return [t.hour, t.minute, t.second]
      .map((n) => n.toString().padLeft(2, '0'))
      .join(':');
}

/// Known to be older than these requests. An unknown build (0) is not: there
/// the device is asked.
bool qrdPowerTooOld(int build) => build > 0 && build < kQrdPowerSinceBuild;

/// The entry of the menu: its text, and whether it can be clicked. Not twice,
/// and not for a device that must be updated first, which the text says.
///
/// 菜单项的文字和能否点击。正在进行时不能再点；对方需要先升级时也不能点，并在文字里说明。
({String text, bool enabled}) qrdPowerItem(String key,
    {required int build,
    required bool inProgress,
    required String Function(String) t}) {
  final old = qrdPowerTooOld(build);
  return (
    text: old ? '${t(key)} (${t('qrd_power_err_too_old')})' : t(key),
    enabled: !old && !inProgress,
  );
}

class QrdPowerModel extends ChangeNotifier {
  /// The states as JSON, and a command to Rust.
  final Future<String> Function() read;
  final void Function(String json) send;
  final DateTime Function() now;

  /// A change that somebody should hear of who does not see the window.
  void Function(QrdPowerState state)? onTrouble;

  /// The device went offline and is followed on.
  void Function(QrdPowerState state)? onOffline;

  QrdPowerModel({required this.read, required this.send, this.now = _now});

  static DateTime _now() => DateTime.now();

  final _states = <String, QrdPowerState>{};

  /// Online when it was begun, by device.
  final _onlineThen = <String, bool>{};
  Timer? _timer;
  Duration _every = Duration.zero;
  bool _disposed = false;
  bool _reading = false;
  String _last = '';

  QrdPowerState? of(String id) => _states[id];

  /// What a page shows below the device.
  QrdPowerState? shown(String id) {
    final s = _states[id];
    return s != null && s.isShown ? s : null;
  }

  Iterable<QrdPowerState> get all => _states.values.where((s) => s.isShown);

  int get nowMs => now().millisecondsSinceEpoch;

  /// For the order of the devices: one that is followed stays where it was, or
  /// the user could not find it again.
  ///
  /// 用于排序：观察中的设备留在原位，否则点完就找不到那一行。
  bool onlineForOrder(String id, bool online) =>
      _onlineThen.containsKey(id) && shown(id) != null
          ? _onlineThen[id]!
          : online;

  void _command(String id, String cmd, [Map<String, dynamic>? more]) {
    _last = '';
    send(jsonEncode({'id': id, 'cmd': cmd, ...?more}));
    _watch();
  }

  /// Asks the device about itself; nothing happens to it yet.
  void query(String id, {required bool restart, required bool online}) {
    if (_states[id]?.inProgress == true) return;
    _states.remove(id);
    _onlineThen[id] = online;
    _command(id, 'query', {'restart': restart});
  }

  void order(String id,
          {bool force = false, String user = '', String password = ''}) =>
      _command(
          id, 'order', {'force': force, 'user': user, 'password': password});

  void cancel(String id) => _command(id, 'cancel');

  void again(String id) => _command(id, 'again');

  /// Ends what is shown. If an order is out that can still be taken back, this
  /// takes it back, and the state is there again with the next look.
  ///
  /// 关闭显示的内容。如果请求已发出且还来得及取消，就等于取消，下次读取时状态会重新
  /// 出现。
  void dismiss(String id) {
    final left = _states.remove(id);
    if (left?.canCancel != true) _onlineThen.remove(id);
    _command(id, 'dismiss');
    notifyListeners();
  }

  /// [dismiss], when the widgets are being taken down and cannot be told.
  void dismissQuietly(String id) => _command(id, 'dismiss');

  /// Often while something is going on. A failure that waits for the user to
  /// close it changes no more, and "shut down" hardly ever.
  void _watch({bool busy = true}) {
    if (_disposed) return;
    final every = Duration(milliseconds: busy ? 500 : 5000);
    if (_timer != null && every == _every) return;
    _timer?.cancel();
    _every = every;
    _timer = Timer.periodic(every, (_) => refresh());
  }

  Future<void> refresh() async {
    if (_reading) return;
    _reading = true;
    try {
      take(await read());
    } finally {
      _reading = false;
    }
  }

  /// The states as Rust gave them.
  @visibleForTesting
  void take(String json) {
    if (_disposed) return;
    if (json == _last && !_states.values.any((s) => s.isDone)) return;
    final changed = json != _last;
    _last = json;
    final List list;
    try {
      list = jsonDecode(json) as List;
    } catch (e) {
      debugPrint('qrd power: $e');
      return;
    }
    final before = Map.of(_states);
    var gone = false;
    _states.clear();
    for (final j in list) {
      final s = QrdPowerState.fromJson(j as Map<String, dynamic>);
      if (s == null) continue;
      if (s.isDone && nowMs - s.endedAt > kQrdPowerKeep.inMilliseconds) {
        _onlineThen.remove(s.id);
        send(jsonEncode({'id': s.id, 'cmd': 'dismiss'}));
        gone = true;
        continue;
      }
      _states[s.id] = s;
      if (!s.isShown) continue;
      final old = before[s.id];
      if (s.cancel != QrdPowerCancel.no &&
          s.cancel != QrdPowerCancel.asked &&
          s.cancel != old?.cancel) onTrouble?.call(s);
      if (old?.phase == s.phase) continue;
      if (s.phase == QrdPowerPhase.offline) onOffline?.call(s);
      if (s.phase == QrdPowerPhase.gaveUp ||
          s.phase == QrdPowerPhase.refused ||
          s.phase == QrdPowerPhase.failed) onTrouble?.call(s);
    }
    if (_states.isEmpty) {
      _timer?.cancel();
      _timer = null;
    } else {
      _watch(busy: _states.values.any((s) => !s.phase.isEnd));
    }
    if (changed || gone) notifyListeners();
  }

  @override
  void dispose() {
    _disposed = true;
    _timer?.cancel();
    super.dispose();
  }
}

/// The switch of this computer, as read back (doc 72 §7.3).
class QrdPowerSwitch {
  final bool on;
  final bool supported;
  final String error;
  const QrdPowerSwitch(this.on, this.supported, this.error);

  /// Null: the background program does not answer.
  static QrdPowerSwitch? parse(String json) {
    try {
      final v = jsonDecode(json) as Map<String, dynamic>;
      return QrdPowerSwitch(
          v['on'] == true, v['supported'] == true, '${v['error'] ?? ''}');
    } catch (_) {
      return null;
    }
  }

  String get errorKey => error == 'remote_session'
      ? 'qrd_power_switch_in_session'
      : 'qrd_power_switch_failed';
}

/// The switch on the settings page: follows changes made elsewhere, and never
/// puts an older answer over what the user has just set.
///
/// 设置页上的开关：跟随别处的修改，但绝不让较早的应答盖掉用户刚设的值。
class QrdPowerSwitchModel extends ChangeNotifier {
  /// '' asks the background program, ':Y' and ':N' set it, ':?' only reads
  /// what is stored ('Y' or 'N') and needs no connection.
  final Future<String> Function(String to) ask;
  QrdPowerSwitchModel(this.ask);

  QrdPowerSwitch? state;

  /// There was an answer, or it was seen that there is none.
  bool asked = false;
  bool _setting = false;
  bool _looking = false;
  int _sets = 0;
  bool _disposed = false;

  Future<void> set(bool on) async {
    if (_setting) return;
    _setting = true;
    _sets++;
    try {
      _take(await ask(on ? ':Y' : ':N'));
    } finally {
      _setting = false;
    }
  }

  /// Every few seconds. The whole answer is only fetched when it may be another
  /// one, which also leaves the reason of a failed change on the page.
  ///
  /// 每隔几秒调用。只有结果可能不同时才重新取完整应答，这样修改失败的原因也会留在页面上。
  Future<void> look() async {
    if (_setting || _looking) return;
    _looking = true;
    final sets = _sets;
    try {
      final s = state;
      if (s != null) {
        final stored = await ask(':?');
        if (stored.isEmpty || (stored == 'Y') == s.on) return;
      }
      final answer = await ask('');
      if (sets == _sets) _take(answer);
    } finally {
      _looking = false;
    }
  }

  void _take(String answer) {
    if (_disposed) return;
    asked = true;
    state = QrdPowerSwitch.parse(answer);
    notifyListeners();
  }

  @override
  void dispose() {
    _disposed = true;
    super.dispose();
  }
}
