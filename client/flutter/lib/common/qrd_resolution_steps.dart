// The remote resolution slider: which sizes it stops at, relative to the
// screen the session window is on. Pure calculation, no Flutter widgets.
// Design 63, item 21.
//
// Two kinds of remote display:
//  - a virtual one (macOS, GNOME) takes any size: a stop every 5%;
//  - a real one takes only the modes its host lists: a stop at each listed
//    mode of the local screen's shape, labelled with its real percentage.

/// Sizes below this are not offered, except the current and the original one.
const kQrdMinResolution = QrdSize(1024, 768);

/// The largest mode a virtual display accepts (`PIXEL_CAP` in vdisplay).
const kQrdMaxVirtualResolution = QrdSize(6144, 3840);

/// With fewer real modes than this a slider says less than a list.
const kQrdMinModeStops = 3;

/// The host rounds sizes down to even numbers.
const _kSizeTolerance = 1;

class QrdSize {
  final int width;
  final int height;
  const QrdSize(this.width, this.height);

  bool get isTooSmall =>
      width < kQrdMinResolution.width || height < kQrdMinResolution.height;

  bool fitsIn(QrdSize o) => width <= o.width && height <= o.height;

  /// Equal, give or take the host's rounding.
  bool isAbout(QrdSize o) =>
      (width - o.width).abs() <= _kSizeTolerance &&
      (height - o.height).abs() <= _kSizeTolerance;

  @override
  bool operator ==(Object other) =>
      other is QrdSize && other.width == width && other.height == height;

  @override
  int get hashCode => Object.hash(width, height);

  @override
  String toString() => '${width}x$height';
}

class QrdResolutionStop {
  final int percent;
  final QrdSize size;
  const QrdResolutionStop(this.percent, this.size);

  @override
  bool operator ==(Object other) =>
      other is QrdResolutionStop &&
      other.percent == percent &&
      other.size == size;

  @override
  int get hashCode => Object.hash(percent, size);

  @override
  String toString() => '$percent% $size';
}

/// How wide [size] is compared with the local screen.
int qrdPercentOfLocal(QrdSize size, QrdSize local) =>
    local.width <= 0 ? 0 : (size.width * 100 / local.width).round();

/// Stops for a display that takes any size, smallest first.
///
/// 100% is the local size as it is. The others are rounded: the width to a
/// multiple of 8, the height to an even number after the local shape.
List<QrdResolutionStop> qrdAnySizeStops(QrdSize local) {
  if (local.width <= 0 || local.height <= 0) return [];
  final stops = <QrdResolutionStop>[];
  for (var p = 5; p <= 100; p += 5) {
    final size = p == 100 ? local : _scaled(local, p);
    if (!size.isTooSmall && size.fitsIn(kQrdMaxVirtualResolution)) {
      stops.add(QrdResolutionStop(p, size));
    }
  }
  return stops;
}

QrdSize _scaled(QrdSize local, int percent) {
  final w = (local.width * percent + 400) ~/ 800 * 8;
  // Nearest even number to w * local.height / local.width, in integers.
  final h = (w * local.height + local.width) ~/ (2 * local.width) * 2;
  return QrdSize(w, h);
}

/// Stops for a real display, smallest first; empty when there are too few.
List<QrdResolutionStop> qrdModeStops(QrdSize local, Iterable<QrdSize> modes) {
  if (local.width <= 0 || local.height <= 0) return [];
  final sizes = modes
      .where((m) => !m.isTooSmall && m.fitsIn(local) && _sameShape(m, local))
      .toSet()
      .toList()
    ..sort((a, b) => a.width != b.width
        ? a.width.compareTo(b.width)
        : a.height.compareTo(b.height));
  if (sizes.length < kQrdMinModeStops) return [];
  return [
    for (final s in sizes) QrdResolutionStop(qrdPercentOfLocal(s, local), s)
  ];
}

/// The height is within one pixel of what the local shape gives.
bool _sameShape(QrdSize m, QrdSize local) =>
    (m.width * local.height - m.height * local.width).abs() <= local.width;

/// What the list below the slider shows, in the host's order: every listed
/// size that is big enough and not a stop, and always the current and the
/// original size.
List<QrdSize> qrdOtherSizes({
  required Iterable<QrdSize> modes,
  required List<QrdResolutionStop> stops,
  QrdSize? current,
  QrdSize? original,
}) {
  final onSlider = stops.map((s) => s.size).toSet();
  final seen = <QrdSize>{};
  return [
    for (final m in modes)
      if (seen.add(m) &&
          (m == current ||
              m == original ||
              (!m.isTooSmall && !onSlider.contains(m))))
        m
  ];
}

/// Where the thumb goes for [size]: the stop with the nearest width.
int qrdNearestStop(List<QrdResolutionStop> stops, QrdSize size) {
  var best = 0;
  for (var i = 1; i < stops.length; i++) {
    if ((stops[i].size.width - size.width).abs() <
        (stops[best].size.width - size.width).abs()) {
      best = i;
    }
  }
  return best;
}

/// The picture a macOS virtual display sends for a desktop of [desktop]:
/// twice the size with HiDPI, unless that is over the largest mode.
QrdSize qrdPictureSize(QrdSize desktop, {required bool hidpi}) {
  final twice = QrdSize(desktop.width * 2, desktop.height * 2);
  return hidpi && twice.fitsIn(kQrdMaxVirtualResolution) ? twice : desktop;
}

/// One requested change. The host reports a failure only in its own log, so
/// the controller compares what it sees after a while with what it asked for.
class QrdResolutionRequest {
  final int display;
  final QrdSize target;
  const QrdResolutionRequest(this.display, this.target);
}

/// Follows the newest request; earlier ones no longer count.
class QrdResolutionTracker {
  QrdResolutionRequest? _pending;

  QrdResolutionRequest? get pending => _pending;

  bool isPendingFor(int display) => _pending?.display == display;

  QrdResolutionRequest start(int display, QrdSize target) =>
      _pending = QrdResolutionRequest(display, target);

  /// The display now has [actual]. True when that ends the pending request.
  bool onSize(int display, QrdSize actual) {
    final p = _pending;
    if (p == null || p.display != display || !p.target.isAbout(actual)) {
      return false;
    }
    _pending = null;
    return true;
  }

  /// [request] has had its time. True when it is still the pending one, that
  /// is, the change did not happen.
  bool onTimeout(QrdResolutionRequest request) {
    if (!identical(_pending, request)) return false;
    _pending = null;
    return true;
  }
}
