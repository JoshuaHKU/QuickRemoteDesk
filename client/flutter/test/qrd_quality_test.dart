import 'package:flutter_hbb/common/qrd_quality.dart';
import 'package:flutter_test/flutter_test.dart';

QrdQualityLevel qrdQualityLevel(QrdQualitySample s) => qrdLink(s).level;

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

  test('the reason, the most important one first', () {
    String why(QrdQualitySample s) => qrdLink(s).reason;
    const s1 = Duration(seconds: 1), s5 = Duration(seconds: 5);
    expect(qrdLink(const QrdQualitySample()), QrdLink.connecting);
    expect(why(const QrdQualitySample(delayMs: 20)), '');
    expect(
        qrdLink(const QrdQualitySample(delayMs: 20, delayAge: s5, dataAge: s5)),
        const QrdLink(
            QrdQualityLevel.bad, 'qrd_link_lost', 'qrd_link_r_silent|5'));
    final late =
        qrdLink(const QrdQualitySample(delayMs: 20, delayAge: s5, dataAge: s1));
    expect((late.level, late.reason),
        (QrdQualityLevel.warn, 'qrd_link_r_no_delay'));
    // The last one was bad already: it has not become better since.
    expect(
        qrdQualityLevel(
            const QrdQualitySample(delayMs: 2000, delayAge: s5, dataAge: s1)),
        QrdQualityLevel.bad);
    // Silent before the first delay; still waiting when nothing came at all.
    expect(qrdLink(const QrdQualitySample(dataAge: s5, heard: true)).title,
        'qrd_link_lost');
    expect(qrdLink(const QrdQualitySample(dataAge: s5)), QrdLink.connecting);
    // A short dip, and a file being pasted while the picture is still.
    for (final s in const [
      QrdQualitySample(delayMs: 20, fps: 3, speedKBs: active, fpsHeld: false),
      QrdQualitySample(delayMs: 20, fps: 0, speedKBs: 9000),
    ]) {
      expect(qrdQualityLevel(s), QrdQualityLevel.good);
    }
    expect(why(const QrdQualitySample(delayMs: 151, fps: 2, speedKBs: active)),
        'qrd_link_r_delay');
    expect(why(const QrdQualitySample(delayMs: 99, fps: 4, speedKBs: active)),
        'qrd_link_r_fps_bad');
    expect(
        why(const QrdQualitySample(
            delayMs: 99,
            fps: 10,
            speedKBs: active,
            frame: (960, 540),
            display: (1920, 1080))),
        'qrd_hint_res_lowered');
    expect(why(const QrdQualitySample(delayMs: 99, fps: 10, speedKBs: active)),
        'qrd_link_r_fps');
    expect(why(const QrdQualitySample(delayMs: 99)), 'qrd_link_r_delay');
  });

  test('a gap under 4 s is normal', () {
    const s = QrdQualitySample(
        delayMs: 20,
        delayAge: Duration(milliseconds: 3900),
        dataAge: Duration(milliseconds: 3900));
    expect(qrdQualityLevel(s), QrdQualityLevel.good);
    expect(s.delayStale, false);
  });

  test('both rates in Mbps', () {
    expect(qrdMbps(2400), '20 Mbps');
    expect(qrdMbps(500), '4.1 Mbps');
    expect(qrdMbps(0), '0.0 Mbps');
    expect(qrdTargetMbps('12000'), '12 Mbps');
    expect(qrdTargetMbps('750'), '0.8 Mbps');
    expect(qrdTargetMbps('0'), null);
    expect(qrdTargetMbps(null), null);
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

  test('limited by the graphics card is not a slow link (doc 98)', () {
    QrdQualitySample at((int, int) frame,
            {(int, int)? view,
            List<(int, int)> cards = const [(3072, 1728)],
            int delay = 20}) =>
        QrdQualitySample(
            delayMs: delay,
            fps: 30,
            speedKBs: active,
            frame: frame,
            display: (5120, 2880),
            viewSize: view,
            cardSizes: cards);
    const text = 'qrd_card_limit|3072x1728';
    expect(qrdLink(at((3072, 1728))),
        const QrdLink(QrdQualityLevel.good, 'qrd_link_good', text));
    // A decoder gives whole blocks.
    expect(qrdLink(at((3072, 1744), view: (3840, 2160))).reason, text);
    // The link has the say about its own state.
    expect(qrdLink(at((3072, 1728), delay: 99)).reason, 'qrd_link_r_delay');
    // An old host, and a size that has another reason.
    for (final s in [
      at((3072, 1728), cards: const []),
      at((1536, 864)),
    ]) {
      expect(qrdLink(s).reason, 'qrd_hint_res_lowered');
    }
    // As large as the window: nothing to say.
    expect(qrdLink(at((3072, 1728), view: (3000, 1688))).reason, '');

    final d = QrdDegradeDetector();
    final t0 = DateTime(2026, 1, 1);
    DateTime t(int s) => t0.add(Duration(seconds: s));
    expect(d.feed(at((5120, 2880)), t(0)), isEmpty);
    expect(d.feed(at((3072, 1728)), t(1)), [text]);
    expect(d.feed(at((3072, 1728)), t(2)), isEmpty);
    expect(d.feed(at((3072, 1728)), t(200)), isEmpty);
    const both = [(3072, 1728), (2560, 1440)];
    expect(d.feed(at((2560, 1440), cards: both), t(201)),
        ['qrd_card_limit|2560x1440']);
    // Up again, though not all the way.
    expect(d.feed(at((3072, 1728), cards: both), t(300)), isEmpty);
    // The event alone, of a host that names a reason not known here.
    final u = QrdDegradeDetector();
    for (final reason in ['gpu', 'later']) {
      expect(
          u.feed(
              QrdQualitySample(
                  delayMs: 20, hostEvent: '$reason|scale|$reason|9x9'),
              t(0)),
          isEmpty);
    }
  });

  test('when the host hears of another view size', () {
    int size(int w, int h) => w << 16 | h;
    bool sent(int old, int v, {bool first = false}) =>
        qrdViewSizeChanged(old, v, first: first);
    expect(sent(-1, -1), false);
    // Another window of the connection may have asked for less.
    expect(sent(-1, -1, first: true), true);
    expect(sent(-2, -1), true);
    expect(sent(-1, size(1600, 900)), true);
    expect(sent(size(1600, 900), -1), true);
    expect(sent(size(1600, 900), size(1640, 922)), false);
    expect(sent(size(1600, 900), size(1700, 956)), true);
    // 16:9 to 16:10 in the same window.
    expect(sent(size(1600, 900), size(1600, 1000)), true);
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
