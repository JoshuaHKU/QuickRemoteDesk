// The session's quality badge colour and the
// degradation hints. Pure logic, fed one sample a second from
// `QualityMonitorModel`. The host names the cause when it can
// (`Misc.qrd_quality_event`); otherwise the viewer guesses from what it sees.

/// One second of what the viewer knows about the stream.
class QrdQualitySample {
  /// Round-trip delay the session reports, in ms; null when unknown.
  final int? delayMs;

  /// Lowest frame rate over the displays shown, null when unknown.
  final int? fps;

  /// Received kB/s.
  final double speedKBs;

  /// The frame rate the image-quality setting asks for.
  final int targetFps;

  /// Received frame size, display size and the size the window asked the
  /// host to encode at (`qrd_view_size`; null = no limit).
  final (int, int)? frame;
  final (int, int)? display;
  final (int, int)? viewSize;

  /// direct | private | relay | ipv6, or '' while connecting.
  final String path;

  /// The host's latest quality event, "seq|kind|reason|value", or null.
  final String? hostEvent;

  const QrdQualitySample({
    this.delayMs,
    this.fps,
    this.speedKBs = 0,
    this.targetFps = 30,
    this.frame,
    this.display,
    this.viewSize,
    this.path = '',
    this.hostEvent,
  });

  /// A static screen sends next to nothing and its frame rate drops to ~0 by
  /// design; only judge the frame rate while real video is flowing.
  bool get videoActive => speedKBs >= kQrdActiveKBs;
}

/// Below this the stream counts as idle (cursor blink, static screen).
const double kQrdActiveKBs = 50;

/// Quality badge colour; [unknown] until there is enough data.
enum QrdQualityLevel { unknown, good, warn, bad }

/// The host lowered the resolution because of the link, not because the
/// viewer's window is small (compares with the requested view size, not with
/// the display).
bool qrdBandwidthDownscaled(
    (int, int)? frame, (int, int)? display, (int, int)? viewSize) {
  if (frame == null || display == null) return false;
  final smallerThanDisplay =
      frame.$1 < display.$1 * 0.95 && frame.$2 < display.$2 * 0.95;
  if (!smallerThanDisplay) return false;
  if (viewSize == null) return true;
  return frame.$1 < viewSize.$1 * 0.9 && frame.$2 < viewSize.$2 * 0.9;
}

/// Green: < 60 ms and nothing lowered. Yellow: frame rate under the target,
/// resolution lowered for bandwidth, or 60–150 ms. Red: > 150 ms, or under
/// 5 fps while video is flowing.
QrdQualityLevel qrdQualityLevel(QrdQualitySample s) {
  final d = s.delayMs;
  if (d == null) return QrdQualityLevel.unknown;
  final fps = s.fps;
  final active = s.videoActive && fps != null;
  if (d > 150 || (active && fps < 5)) return QrdQualityLevel.bad;
  final lowFps = active && fps < s.targetFps * 0.8;
  final downscaled = qrdBandwidthDownscaled(s.frame, s.display, s.viewSize);
  if (lowFps || downscaled || d >= 60) return QrdQualityLevel.warn;
  return QrdQualityLevel.good;
}

/// Turns the stream of samples into hint keys (translation keys), at most one
/// of each kind a minute.
class QrdDegradeDetector {
  /// How long the frame rate must stay low before the hint is given.
  static const lowFpsHold = Duration(seconds: 5);

  /// Each kind of hint at most once per this long.
  static const throttle = Duration(seconds: 60);

  DateTime? _lowSince;
  bool _lowReported = false;
  (int, int)? _lastFrame;
  String _lastPath = '';
  String _lastHostSeq = '';
  final Map<String, DateTime> _shown = {};

  /// Keys to translate; "key|value" when the text has a `{v}` placeholder.
  List<String> feed(QrdQualitySample s, DateTime now) {
    final out = <String>[];
    void hint(String kind, String key) {
      final last = _shown[kind];
      if (last != null && now.difference(last) < throttle) return;
      _shown[kind] = now;
      out.add(key);
    }

    // A reason from the host beats a guess, and claims its kind for the
    // throttle window so the guess does not follow it.
    final he = s.hostEvent?.split('|');
    if (he != null && he.length == 4 && he[0] != _lastHostSeq) {
      _lastHostSeq = he[0];
      if (he[2] == 'down') {
        switch (he[1]) {
          case 'fps':
            hint('fps', 'qrd_hint_host_fps|${he[3]}');
            _lowReported = true;
          case 'scale':
            hint('res', 'qrd_hint_host_res|${he[3]}');
            _lastFrame = null;
          case 'bandwidth':
            hint('bw', 'qrd_hint_host_bw|${he[3]}');
        }
      }
    }

    // Frame rate under 70% of the target for 5 s, while video is flowing.
    final fps = s.fps;
    if (s.videoActive && fps != null && fps < s.targetFps * 0.7) {
      _lowSince ??= now;
      if (!_lowReported && now.difference(_lowSince!) >= lowFpsHold) {
        _lowReported = true;
        hint('fps', 'qrd_hint_fps_lowered');
      }
    } else {
      _lowSince = null;
      _lowReported = false;
    }

    // Received resolution got smaller.
    final f = s.frame;
    final lf = _lastFrame;
    if (f != null) {
      if (lf != null && f.$1 < lf.$1 * 0.95) {
        if (qrdBandwidthDownscaled(f, s.display, s.viewSize)) {
          hint('res', 'qrd_hint_res_lowered');
        } else if (s.viewSize != null) {
          hint('res', 'qrd_hint_res_window');
        }
      }
      _lastFrame = f;
    }

    // Path changed after the session was up.
    if (s.path.isNotEmpty) {
      if (_lastPath.isNotEmpty && s.path != _lastPath) {
        hint('path', 'qrd_hint_path_${s.path}');
      }
      _lastPath = s.path;
    }
    return out;
  }
}

/// "12.34kB/s" -> 12.34.
double qrdParseSpeed(String? s) {
  if (s == null) return 0;
  final m = RegExp(r'([0-9.]+)').firstMatch(s);
  return m == null ? 0 : double.tryParse(m.group(1)!) ?? 0;
}

/// "30" or "30 25" (all displays) -> the lowest, null when empty.
int? qrdParseFps(String? s) {
  if (s == null || s.trim().isEmpty) return null;
  final v = s
      .trim()
      .split(RegExp(r'\s+'))
      .map(int.tryParse)
      .whereType<int>()
      .toList();
  if (v.isEmpty) return null;
  v.sort();
  return v.first;
}
