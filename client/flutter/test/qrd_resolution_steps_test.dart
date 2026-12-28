import 'package:flutter_hbb/common/qrd_resolution_steps.dart';
import 'package:flutter_test/flutter_test.dart';

Map<int, String> _any(int w, int h) =>
    {for (final s in qrdAnySizeStops(QrdSize(w, h))) s.percent: '${s.size}'};

void main() {
  test('4K: the table of design 63 item 21', () {
    expect(_any(3840, 2160), {
      40: '1536x864',
      45: '1728x972',
      50: '1920x1080',
      55: '2112x1188',
      60: '2304x1296',
      65: '2496x1404',
      70: '2688x1512',
      75: '2880x1620',
      80: '3072x1728',
      85: '3264x1836',
      90: '3456x1944',
      95: '3648x2052',
      100: '3840x2160',
    });
  });

  test('1080p stops at 75%, 5K at 30%', () {
    expect(_any(1920, 1080).keys, [75, 80, 85, 90, 95, 100]);
    expect(_any(1920, 1080)[75], '1440x810');
    final fiveK = _any(5120, 2880);
    expect(fiveK.keys.first, 30);
    expect(fiveK[30], '1536x864');
    expect(fiveK[50], '2560x1440');
    expect(fiveK[100], '5120x2880');
  });

  test('8K ends at the largest virtual mode', () {
    expect(_any(7680, 4320).keys.last, 80);
    expect(_any(7680, 4320)[80], '6144x3456');
  });

  test('100% is not rounded; a screen under the floor has no stops', () {
    expect(_any(1366, 768), {100: '1366x768'});
    expect(_any(1280, 720), isEmpty);
    expect(_any(0, 0), isEmpty);
  });

  test('every stop is even, keeps the shape and is within the limits', () {
    const screens = [
      [3840, 2160], [2560, 1440], [1920, 1200], [3440, 1440], [3024, 1964], //
      [2880, 1864], [5120, 2880], [6016, 3384], [1080, 1920], [2256, 1504],
    ];
    for (final s in screens) {
      final local = QrdSize(s[0], s[1]);
      var last = 0;
      for (final stop in qrdAnySizeStops(local)) {
        final size = stop.size;
        expect(size.width, greaterThan(last));
        last = size.width;
        expect(size.isTooSmall, isFalse);
        expect(size.fitsIn(kQrdMaxVirtualResolution), isTrue);
        if (stop.percent == 100) {
          expect(size, local);
          continue;
        }
        expect(size.width % 8, 0);
        expect(size.height % 2, 0);
        final exact = size.width * local.height / local.width;
        expect((size.height - exact).abs(), lessThanOrEqualTo(1),
            reason: '$local $stop');
      }
    }
  });

  group('real display', () {
    const local = QrdSize(3840, 2160);
    const modes = [
      QrdSize(5120, 2880),
      QrdSize(3840, 2160),
      QrdSize(2560, 1440),
      QrdSize(1920, 1200),
      QrdSize(1920, 1080),
      QrdSize(1920, 1080),
      QrdSize(1366, 768),
      QrdSize(1280, 720),
      QrdSize(800, 600),
    ];

    test('stops only at listed modes of the same shape, real percentages', () {
      expect(qrdModeStops(local, modes).map((s) => '$s'), [
        '36% 1366x768',
        '50% 1920x1080',
        '67% 2560x1440',
        '100% 3840x2160',
      ]);
    });

    test('fewer than three stops: no slider', () {
      expect(
          qrdModeStops(local, const [
            QrdSize(3840, 2160),
            QrdSize(1920, 1080),
            QrdSize(1600, 1200),
          ]),
          isEmpty);
    });

    test('the rest goes to the list; small sizes only if in use', () {
      final stops = qrdModeStops(local, modes);
      expect(qrdOtherSizes(modes: modes, stops: stops).map((s) => '$s'),
          ['5120x2880', '1920x1200']);
      expect(
          qrdOtherSizes(
            modes: modes,
            stops: stops,
            current: const QrdSize(800, 600),
            original: const QrdSize(1280, 720),
          ).map((s) => '$s'),
          ['5120x2880', '1920x1200', '1280x720', '800x600']);
      // Without a slider the list has everything above the floor, once.
      expect(qrdOtherSizes(modes: modes, stops: []).length, 6);
    });
  });

  test('the thumb goes to the nearest stop', () {
    final stops = qrdAnySizeStops(const QrdSize(3840, 2160));
    expect(stops[qrdNearestStop(stops, const QrdSize(1920, 1080))].percent, 50);
    expect(stops[qrdNearestStop(stops, const QrdSize(800, 600))].percent, 40);
    expect(stops[qrdNearestStop(stops, const QrdSize(9999, 99))].percent, 100);
  });

  test('HiDPI picture size', () {
    expect(qrdPictureSize(const QrdSize(1920, 1080), hidpi: true),
        const QrdSize(3840, 2160));
    expect(qrdPictureSize(const QrdSize(1920, 1080), hidpi: false),
        const QrdSize(1920, 1080));
    // Over the cap: the host turns HiDPI off.
    expect(qrdPictureSize(const QrdSize(3840, 2160), hidpi: true),
        const QrdSize(3840, 2160));
  });

  group('tracker', () {
    test('reaching the size ends it, host rounding included', () {
      final t = QrdResolutionTracker();
      final r = t.start(0, const QrdSize(1367, 769));
      expect(t.onSize(1, const QrdSize(1366, 768)), isFalse);
      expect(t.onSize(0, const QrdSize(1920, 1080)), isFalse);
      expect(t.isPendingFor(0), isTrue);
      expect(t.onSize(0, const QrdSize(1366, 768)), isTrue);
      expect(t.onTimeout(r), isFalse);
    });

    test('only the newest request can fail', () {
      final t = QrdResolutionTracker();
      final first = t.start(0, const QrdSize(1920, 1080));
      final second = t.start(0, const QrdSize(2560, 1440));
      expect(t.onTimeout(first), isFalse);
      expect(t.isPendingFor(0), isTrue);
      expect(t.onTimeout(second), isTrue);
      expect(t.pending, isNull);
    });
  });
}
