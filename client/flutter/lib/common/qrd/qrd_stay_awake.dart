import 'dart:convert';

/// "Stay awake when nobody is connected" (doc 70 §4): off, on AC power, always.
const List<String> kQrdStayAwakeValues = ['', 'ac', 'always'];

/// Unknown values are off, as in `qrd_stay_awake.rs`.
String qrdStayAwakeValue(String option) =>
    kQrdStayAwakeValues.contains(option) ? option : '';

/// The service looks at the setting every 30 s.
const Duration kQrdStayAwakeDelay = Duration(seconds: 40);

/// Whether the settings page says "Not in effect". [answer] is what the
/// service told last ('' = no answer), [sinceChange] the time since the setting
/// was changed here, null when it was not.
bool qrdStayAwakeNotInEffect(
    {required String setting, required String answer, Duration? sinceChange}) {
  final want = qrdStayAwakeValue(setting);
  if (want.isEmpty) return false;
  try {
    final m = jsonDecode(answer);
    if (m is Map && m['setting'] == want) return m['state'] == 'failed';
  } on FormatException {
    // no answer
  }
  return sinceChange == null || sinceChange > kQrdStayAwakeDelay;
}

/// The setting as the page shows it, and since when. The service needs time to
/// notice a change, whoever made it.
///
/// 页面显示的设置，以及从何时起是这个值。不论是谁改的，服务都需要时间才会注意到。
class QrdStayAwakeSetting {
  String value;
  final Stopwatch _changed;

  QrdStayAwakeSetting(this.value, [Stopwatch? changed])
      : _changed = changed ?? Stopwatch();

  /// Null when it has not changed since the page was opened.
  Duration? get sinceChange => _changed.isRunning ? _changed.elapsed : null;

  /// True when that is another value.
  bool follow(String now) {
    if (now == value) return false;
    value = now;
    _changed
      ..reset()
      ..start();
    return true;
  }
}
