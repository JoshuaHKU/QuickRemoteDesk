import 'package:flutter_hbb/common/qrd/qrd_stay_awake.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  bool not(String setting, String answer, [int? seconds]) =>
      qrdStayAwakeNotInEffect(
          setting: setting,
          answer: answer,
          sinceChange: seconds == null ? null : Duration(seconds: seconds));

  test('unknown values are off', () {
    expect(qrdStayAwakeValue('ac'), 'ac');
    expect(qrdStayAwakeValue('always'), 'always');
    for (final v in ['', 'Y', 'AC', 'never']) {
      expect(qrdStayAwakeValue(v), '');
      expect(not(v, ''), isFalse);
    }
  });

  test('held and paused are in effect, failed is not', () {
    expect(not('ac', '{"setting":"ac","state":"held"}'), isFalse);
    expect(not('ac', '{"setting":"ac","state":"paused"}', 90), isFalse);
    expect(not('ac', '{"setting":"ac","state":"failed"}', 1), isTrue);
  });

  test('the service gets time to notice a change', () {
    const old = '{"setting":"","state":"off"}';
    for (final answer in [old, '', 'not json', '[]']) {
      expect(not('always', answer, 5), isFalse, reason: answer);
      expect(not('always', answer, 41), isTrue, reason: answer);
      expect(not('always', answer), isTrue, reason: answer);
    }
  });

  test('a change made elsewhere also gives the service time', () {
    final clock = _Clock();
    final s = QrdStayAwakeSetting('', clock);
    const old = '{"setting":"","state":"off"}';
    bool red() => qrdStayAwakeNotInEffect(
        setting: s.value, answer: old, sinceChange: s.sinceChange);
    expect(s.sinceChange, isNull);
    expect(s.follow('ac'), isTrue);
    expect(red(), isFalse);
    clock.now = const Duration(seconds: 41);
    // Read again without a change: the time goes on.
    expect(s.follow('ac'), isFalse);
    expect(red(), isTrue);
    expect(s.follow('always'), isTrue);
    expect(red(), isFalse);
  });
}

class _Clock implements Stopwatch {
  Duration now = Duration.zero;
  @override
  bool isRunning = false;
  @override
  Duration get elapsed => now;
  @override
  void start() => isRunning = true;
  @override
  void reset() => now = Duration.zero;
  @override
  dynamic noSuchMethod(Invocation i) => super.noSuchMethod(i);
}
