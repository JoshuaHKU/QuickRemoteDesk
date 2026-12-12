import 'package:flutter_hbb/common/qrd_quality.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  const active = 500.0;

  test('badge level', () {
    expect(qrdQualityLevel(const QrdQualitySample()), QrdQualityLevel.unknown);
    expect(
        qrdQualityLevel(const QrdQualitySample(
            delayMs: 20, fps: 30, speedKBs: active, targetFps: 30)),
        QrdQualityLevel.good);
    expect(
        qrdQualityLevel(
            const QrdQualitySample(delayMs: 80, fps: 30, speedKBs: active)),
        QrdQualityLevel.warn);
    expect(
        qrdQualityLevel(const QrdQualitySample(
            delayMs: 20, fps: 15, speedKBs: active, targetFps: 30)),
        QrdQualityLevel.warn);
    expect(qrdQualityLevel(const QrdQualitySample(delayMs: 200, fps: 30)),
        QrdQualityLevel.bad);
    expect(
        qrdQualityLevel(
            const QrdQualitySample(delayMs: 20, fps: 3, speedKBs: active)),
        QrdQualityLevel.bad);
  });

  test('a static screen is not a low frame rate', () {
    expect(
        qrdQualityLevel(
            const QrdQualitySample(delayMs: 20, fps: 0, speedKBs: 2)),
        QrdQualityLevel.good);
  });

  test('window-size encoding is not a downgrade', () {
    // 1280 window on a 2560 display: frame follows the window.
    expect(
        qrdBandwidthDownscaled((1280, 720), (2560, 1440), (1280, 720)), false);
    // No window limit, frame smaller than the display: bandwidth.
    expect(qrdBandwidthDownscaled((1280, 720), (2560, 1440), null), true);
    // Smaller than the window asked for: bandwidth.
    expect(qrdBandwidthDownscaled((960, 540), (2560, 1440), (1280, 720)), true);
    expect(qrdBandwidthDownscaled((2560, 1440), (2560, 1440), null), false);
  });

  test('low frame rate hint after 5 s, once a minute', () {
    final d = QrdDegradeDetector();
    final t0 = DateTime(2026, 1, 1);
    const low = QrdQualitySample(
        delayMs: 30, fps: 10, speedKBs: active, targetFps: 30, path: 'direct');
    expect(d.feed(low, t0), isEmpty);
    expect(d.feed(low, t0.add(const Duration(seconds: 3))), isEmpty);
    expect(d.feed(low, t0.add(const Duration(seconds: 5))),
        ['qrd_hint_fps_lowered']);
    expect(d.feed(low, t0.add(const Duration(seconds: 6))), isEmpty);
    // Recovers, drops again within the minute: throttled.
    const ok = QrdQualitySample(
        delayMs: 30, fps: 30, speedKBs: active, targetFps: 30, path: 'direct');
    d.feed(ok, t0.add(const Duration(seconds: 10)));
    d.feed(low, t0.add(const Duration(seconds: 11)));
    expect(d.feed(low, t0.add(const Duration(seconds: 17))), isEmpty);
    // After a minute it may show again.
    d.feed(ok, t0.add(const Duration(seconds: 70)));
    d.feed(low, t0.add(const Duration(seconds: 71)));
    expect(d.feed(low, t0.add(const Duration(seconds: 77))),
        ['qrd_hint_fps_lowered']);
  });

  test('resolution and path hints', () {
    final d = QrdDegradeDetector();
    final t0 = DateTime(2026, 1, 1);
    d.feed(
        const QrdQualitySample(
            frame: (2560, 1440), display: (2560, 1440), path: 'direct'),
        t0);
    expect(
        d.feed(
            const QrdQualitySample(
                frame: (1280, 720), display: (2560, 1440), path: 'relay'),
            t0.add(const Duration(seconds: 1))),
        ['qrd_hint_res_lowered', 'qrd_hint_path_relay']);
  });

  test('parsers', () {
    expect(qrdParseSpeed('12.50kB/s'), 12.5);
    expect(qrdParseSpeed(null), 0);
    expect(qrdParseFps('30 25'), 25);
    expect(qrdParseFps(''), null);
  });

  test('host-reported reasons replace the guess (D2)', () {
    final d = QrdDegradeDetector();
    final t0 = DateTime(2026, 1, 1);
    QrdQualitySample at(String? e, {int fps = 30}) => QrdQualitySample(
        delayMs: 20, fps: fps, speedKBs: 500, targetFps: 30, hostEvent: e);
    expect(d.feed(at(null), t0), isEmpty);
    expect(d.feed(at('2|fps|down|15'), t0.add(const Duration(seconds: 1))),
        ['qrd_hint_host_fps|15']);
    // Same event repeated every second: once.
    expect(d.feed(at('2|fps|down|15'), t0.add(const Duration(seconds: 2))),
        isEmpty);
    // The guessed low-fps hint does not follow it.
    for (var i = 3; i < 12; i++) {
      expect(d.feed(at('2|fps|down|15', fps: 10), t0.add(Duration(seconds: i))),
          isEmpty);
    }
    expect(
        d.feed(
            at('3|scale|down|1280x720'), t0.add(const Duration(seconds: 13))),
        ['qrd_hint_host_res|1280x720']);
    expect(
        d.feed(
            at('4|bandwidth|down|3000'), t0.add(const Duration(seconds: 14))),
        ['qrd_hint_host_bw|3000']);
    // Going back up is not worth a toast.
    expect(
        d.feed(at('5|scale|up|1920x1080'), t0.add(const Duration(seconds: 15))),
        isEmpty);
  });
}
