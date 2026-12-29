// The session's quality badge colour and the
// degradation hints. Pure logic, fed one sample a second from
// `QualityMonitorModel`. The host names the cause when it can
// (`Misc.qrd_quality_event`); otherwise the viewer guesses from what it sees.

import 'dart:math' as math;
import 'dart:ui';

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

  /// Picture sizes that the host gave its graphics card as the reason for.
  final List<(int, int)> cardSizes;

  /// Since the delay was last reported, and since anything last came in.
  final Duration delayAge;
  final Duration dataAge;

  /// Anything came in at all; not yet while a question about the host is open.
  final bool heard;

  /// The frame rate has been low for [kQrdLowFpsHold]: a short dip says nothing.
  final bool fpsHeld;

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
    this.cardSizes = const [],
    this.delayAge = Duration.zero,
    this.dataAge = Duration.zero,
    this.heard = false,
    this.fpsHeld = true,
  });

  /// The delay shown is old: the host asks for it every 1-2 s.
  bool get delayStale => delayMs != null && delayAge >= kQrdStaleAfter;

  /// A static screen sends next to nothing and its frame rate drops to ~0 by
  /// design; only judge the frame rate while real video is flowing.
  bool get videoActive => speedKBs >= kQrdActiveKBs;

  /// No picture at all is not a low frame rate: the bytes are something else
  /// then, such as a file being pasted.
  bool get fpsLow => videoActive && (fps ?? 0) > 0 && fps! < targetFps * 0.8;

  /// The picture is smaller than the window could show.
  bool get _lowered => qrdBandwidthDownscaled(frame, display, viewSize);

  (int, int)? get cardLimited =>
      qrdCardLimited(frame, display, viewSize, cardSizes);

  /// Smaller because of the link, as far as one can tell.
  bool get linkLowered => _lowered && cardLimited == null;
}

/// Below this the stream counts as idle (cursor blink, static screen).
const double kQrdActiveKBs = 50;

/// A break of the link shows before the session gives up (8 s, io_loop.rs).
const Duration kQrdStaleAfter = Duration(seconds: 4);

/// The frame rate has to be low for this long before it counts.
const Duration kQrdLowFpsHold = Duration(seconds: 3);

/// Quality badge colour; [unknown] until there is enough data.
enum QrdQualityLevel { unknown, good, warn, bad }

/// The host lowered the resolution for another reason than that the viewer's
/// window is small (compares with the requested view size, not with the
/// display): the link, unless the host names its graphics card.
bool qrdBandwidthDownscaled(
    (int, int)? frame, (int, int)? display, (int, int)? viewSize) {
  if (frame == null || display == null) return false;
  final smallerThanDisplay =
      frame.$1 < display.$1 * 0.95 && frame.$2 < display.$2 * 0.95;
  if (!smallerThanDisplay) return false;
  if (viewSize == null) return true;
  return frame.$1 < viewSize.$1 * 0.9 && frame.$2 < viewSize.$2 * 0.9;
}

/// The size of the pictures when they are smaller than the window could show
/// and the host's graphics card is the reason, null otherwise. A decoder may
/// round the size up to whole blocks.
(int, int)? qrdCardLimited((int, int)? frame, (int, int)? display,
    (int, int)? viewSize, List<(int, int)> cardSizes) {
  if (!qrdBandwidthDownscaled(frame, display, viewSize)) return null;
  for (final c in cardSizes) {
    if ((frame!.$1 - c.$1).abs() <= 16 && (frame.$2 - c.$2).abs() <= 16) {
      return c;
    }
  }
  return null;
}

/// Whether the host has to hear of the view size [v] after [old] (both
/// `w << 16 | h`, -1 = no limit, -2 = not known what it has). The [first]
/// report of a window always goes out: another window of the same connection
/// may have asked for less. Both sides count, since another shape of the
/// display can change only one of them.
bool qrdViewSizeChanged(int old, int v, {required bool first}) {
  if (first) return true;
  if (v <= 0 || old <= 0) return v != old;
  bool far(int a, int b) => (a - b).abs() > a * 0.05;
  return far(old >> 16, v >> 16) || far(old & 0xffff, v & 0xffff);
}

/// What the status button and the panel say about the link (doc 41 §6.3).
class QrdLink {
  final QrdQualityLevel level;

  /// Translation keys; [reason] is '' when there is nothing to explain, and
  /// "key|value" when the text has a `{v}` placeholder.
  final String title;
  final String reason;
  const QrdLink(this.level, this.title, [this.reason = '']);

  static const connecting = QrdLink(QrdQualityLevel.unknown, 'Connecting...');

  @override
  bool operator ==(Object other) =>
      other is QrdLink &&
      other.level == level &&
      other.title == title &&
      other.reason == reason;

  @override
  int get hashCode => Object.hash(level, title, reason);
}

/// Green: < 60 ms and nothing lowered. Yellow: frame rate under the target,
/// resolution lowered for bandwidth, 60–150 ms, or no delay reported. Red:
/// > 150 ms, under 5 fps while video is flowing, or nothing comes in.
QrdLink qrdLink(QrdQualitySample s) {
  const bad = QrdQualityLevel.bad, warn = QrdQualityLevel.warn;
  final d = s.delayMs;
  if ((s.delayStale || (d == null && s.heard)) && s.dataAge >= kQrdStaleAfter) {
    return QrdLink(
        bad, 'qrd_link_lost', 'qrd_link_r_silent|${s.dataAge.inSeconds}');
  }
  if (d == null) return QrdLink.connecting;
  final fps = s.fps ?? 0;
  final low = s.fpsLow && s.fpsHeld;
  // Also when that was the last one before they stopped: the host sends the
  // next one only after the answer, which a worse link holds up even longer.
  if (d > 150) return const QrdLink(bad, 'qrd_link_poor', 'qrd_link_r_delay');
  if (low && fps < 5) {
    return const QrdLink(bad, 'qrd_link_poor', 'qrd_link_r_fps_bad');
  }
  if (s.delayStale) {
    return const QrdLink(warn, 'qrd_link_fair', 'qrd_link_r_no_delay');
  }
  if (s.linkLowered) {
    return const QrdLink(warn, 'qrd_link_fair', 'qrd_hint_res_lowered');
  }
  if (low) {
    return const QrdLink(warn, 'qrd_link_fair', 'qrd_link_r_fps');
  }
  if (d >= 60) return const QrdLink(warn, 'qrd_link_fair', 'qrd_link_r_delay');
  // Worth knowing, but nothing is wrong with the link.
  final c = s.cardLimited;
  return QrdLink(QrdQualityLevel.good, 'qrd_link_good',
      c == null ? '' : 'qrd_card_limit|${c.$1}x${c.$2}');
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
  (int, int)? _lastCard;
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

    // Limited by the host's graphics card, or more so than before.
    final card = s.cardLimited;
    if (card != null) {
      if (_lastCard == null || card.$1 < _lastCard!.$1) {
        hint('res', 'qrd_card_limit|${card.$1}x${card.$2}');
      }
      _lastCard = card;
    }

    // Received resolution got smaller.
    final f = s.frame;
    final lf = _lastFrame;
    if (f != null) {
      if (lf != null && f.$1 < lf.$1 * 0.95) {
        if (s.linkLowered) {
          hint('res', 'qrd_hint_res_lowered');
        } else if (s.viewSize != null && card == null) {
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

/// "19.7 Mbps"; kB/s counts 1024 bytes (io_loop.rs).
String qrdMbps(double kBs) => _mbps(kBs * 8.192 / 1000);

/// The target the host reports, in kbit/s; null when not known.
String? qrdTargetMbps(String? kbps) {
  final v = double.tryParse(kbps ?? '');
  return v == null || v <= 0 ? null : _mbps(v / 1000);
}

String _mbps(double v) => '${v.toStringAsFixed(v < 9.95 ? 1 : 0)} Mbps';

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

// ---------------------------------------------------------------------------
// Diagnostics panel (doc 38 A). Pure, fed the JSON of `qrd-diag`
// (client/src/qrd_diag.rs).

/// Above this many ms a stage is marked.
const Map<String, double> kQrdStageLimits = {
  'qrd_diag_cap_wait': 20,
  'qrd_diag_conv': 10,
  'qrd_diag_enc': 25,
  'qrd_diag_enc_old': 35,
  'qrd_diag_queue': 10,
  'qrd_diag_net': 75,
  'qrd_diag_recv': 10,
  'qrd_q_decode': 20,
};

/// Input round trips above this (ms) are marked.
const double kQrdInputLimit = 150;

/// No new frame for this long is worth a remark.
const int kQrdFrameAgeRemarkMs = 5000;

/// One part of a frame's way to the viewer; [ms] is null when not known.
class QrdStage {
  final String key;
  final double? ms;
  const QrdStage(this.key, this.ms);

  bool get high => (ms ?? 0) > (kQrdStageLimits[key] ?? double.infinity);
}

/// One answer of `qrd_diag` from the Rust side, with the latency shown next to it.
class QrdDiag {
  final Map<String, dynamic> raw;
  final int? delayMs;
  const QrdDiag(this.raw, this.delayMs);

  static double? _ms(dynamic us) => us is num ? us / 1000 : null;

  Map get _host => raw['host'] is Map ? raw['host'] : const {};

  bool get oldHost => _host['old'] == true;
  bool get still => _host['still'] == true;
  String get capture => _host['capture'] ?? '';
  bool? get hardware => _host['hw'];
  int? get frameAgeMs => raw['frame_age_ms'];
  Map? get echo => raw['echo'];
  Map? get path => raw['path'];
  List<Map> get spares => List<Map>.from(raw['spares'] ?? const []);
  List<Map> get log => List<Map>.from(raw['log'] ?? const []);

  List<QrdStage> get stages => [
        QrdStage('qrd_diag_cap_wait', _ms(_host['cap_wait_us'])),
        QrdStage('qrd_diag_conv', _ms(_host['conv_us'])),
        // A host without the details only tells the sum.
        if (oldHost)
          QrdStage('qrd_diag_enc_old', _ms(_host['avg_us']))
        else ...[
          QrdStage('qrd_diag_enc', _ms(_host['enc_us'])),
          QrdStage('qrd_diag_queue', _ms(_host['queue_us'])),
        ],
        QrdStage('qrd_diag_net', delayMs == null ? null : delayMs! / 2),
        QrdStage('qrd_diag_recv', _ms(raw['recv_us'])),
        QrdStage('qrd_q_decode', _ms(raw['decode_us'])),
      ];

  double get totalMs => stages.fold(0, (a, s) => a + (s.ms ?? 0));

  /// The host did not answer within two seconds: its input hangs.
  bool get echoLost => echo?['lost'] == true;
  double? get echoMs => _ms(echo?['rtt_us']);
  String get echoText => echoLost ? '> 2000 ms' : qrdMs(echoMs);
  double? get echoQueueMs => _ms(echo?['queue_us']);
  double? get echoInjectMs => _ms(echo?['inject_us']);
  bool get echoHandedOver => echo?['handed_over'] == true;
}

String qrdMs(double? ms) => ms == null ? '—' : '${ms.toStringAsFixed(1)} ms';

/// "LAN · 10.1.2.3:4000 · 12 ms · 85.0 Mbps". The address is cut unless [full];
/// a relay's is left out then.
String qrdPathLine(Map p, {required bool full}) => [
      p['label'] ?? '',
      (full ? p['addr'] : p['masked']) ?? '',
      if (p['rtt_ms'] is num) '${(p['rtt_ms'] as num).round()} ms',
      if (p['bw_bps'] is num)
        '${((p['bw_bps'] as num) / 1e6).toStringAsFixed(1)} Mbps',
    ].where((s) => s.toString().isNotEmpty).join(' · ');

/// "Relay-UDP → LAN", with what is known of the new path.
String qrdPathEventLine(Map e, String Function(String) tr) => [
      tr('qrd_diag_ev_${e['kind']}'),
      [e['from'] ?? '', e['to'] ?? '']
          .where((s) => s.toString().isNotEmpty)
          .join(' → '),
      if ((e['why'] ?? '').toString().isNotEmpty) tr(e['why']),
      if (e['rtt_ms'] is num) '${(e['rtt_ms'] as num).round()} ms',
      if (e['bw_bps'] is num)
        '${((e['bw_bps'] as num) / 1e6).toStringAsFixed(1)} Mbps',
    ].where((s) => s.isNotEmpty).join(' · ');

/// The panel as text, for a report. [info] comes first (codec, sizes ...).
String qrdDiagText(
    QrdDiag d, List<(String, String)> info, String Function(String) tr,
    {required bool full}) {
  final b = StringBuffer();
  for (final (k, v) in info) {
    b.writeln('${tr(k)}: $v');
  }
  for (final s in d.stages) {
    b.writeln('${tr(s.key)}: ${qrdMs(s.ms)}');
  }
  b.writeln('${tr('qrd_diag_total')}: ${qrdMs(d.totalMs)}');
  b.writeln('${tr('qrd_diag_input')}: ${d.echoText}'
      ' (${qrdMs(d.echoQueueMs)} / ${qrdMs(d.echoInjectMs)})');
  final p = d.path;
  if (p != null) {
    b.writeln('${tr('qrd_q_path')}: ${qrdPathLine(p, full: full)}');
  }
  for (final s in d.spares) {
    b.writeln('${tr('qrd_diag_spare')}: ${qrdPathLine(s, full: full)}');
  }
  for (final e in d.log) {
    b.writeln('-${((e['age_ms'] ?? 0) as num) ~/ 1000} s '
        '${qrdPathEventLine(e, tr)}');
  }
  return b.toString();
}

// ---------------------------------------------------------------------------
// Where the panel goes (doc 41 §7). All in the coordinates of the session's area.

enum QrdPanelState { closed, popup, pinned }

/// The side of the session window that the toolbar is docked to.
enum QrdEdge { top, right, bottom, left }

const double kQrdPanelWidth = 360;
const double _kMargin = 12;
const double _kGap = 6;

/// Less than this is of no use; then the panel covers the toolbar's side.
const double _kMinRoom = 80;

/// What the panel keeps clear of.
class QrdToolbarGeometry {
  final QrdEdge edge;

  /// The whole toolbar with its handle.
  final Rect bar;

  /// The status button; null while only the handle shows.
  final Rect? button;
  const QrdToolbarGeometry(this.edge, this.bar, this.button);

  QrdToolbarGeometry shift(Offset by) =>
      QrdToolbarGeometry(edge, bar.shift(by), button?.shift(by));

  @override
  bool operator ==(Object other) =>
      other is QrdToolbarGeometry &&
      other.edge == edge &&
      other.bar == bar &&
      other.button == button;

  @override
  int get hashCode => Object.hash(edge, bar, button);
}

/// The top of the AI bar: clear of a toolbar at the top, whatever its height.
double qrdAgentBarTop(QrdToolbarGeometry? t) =>
    t != null && t.edge == QrdEdge.top ? t.bar.bottom + _kGap : _kMargin;

/// The space the popup may take.
Rect qrdPopupRoom(Size area, QrdToolbarGeometry? t, Rect? agent) {
  var l = _kMargin, r = area.width - _kMargin;
  var top = _kMargin, b = area.height - _kMargin;
  if (agent != null) top = math.max(top, agent.bottom + _kGap);
  switch (t?.edge) {
    case QrdEdge.top:
      top = math.max(top, t!.bar.bottom + _kGap);
    case QrdEdge.bottom:
      b = math.min(b, t!.bar.top - _kGap);
    case QrdEdge.left:
      l = math.max(l, t!.bar.right + _kGap);
    case QrdEdge.right:
      r = math.min(r, t!.bar.left - _kGap);
    case null:
  }
  if (b - top < _kMinRoom) {
    top = math.max(0, math.min(top, area.height - _kMinRoom));
    b = math.min(area.height, top + _kMinRoom);
  }
  return Rect.fromLTRB(math.min(l, r), top, r, b);
}

/// Where a popup of [size] goes inside [room].
Offset qrdPopupOffset(Rect room, QrdToolbarGeometry? t, Size size) {
  final at = (t?.button ?? t?.bar)?.center ?? room.topCenter;
  double fit(double v, double lo, double hi) =>
      math.max(lo, math.min(v, math.max(lo, hi)));
  final right = room.right - size.width, bottom = room.bottom - size.height;
  return switch (t?.edge) {
    QrdEdge.left => Offset(room.left, fit(at.dy - 24, room.top, bottom)),
    QrdEdge.right =>
      Offset(math.max(room.left, right), fit(at.dy - 24, room.top, bottom)),
    QrdEdge.bottom => Offset(fit(at.dx - size.width / 2, room.left, right),
        math.max(room.top, bottom)),
    _ => Offset(fit(at.dx - size.width / 2, room.left, right), room.top),
  };
}

/// A pinned panel's place as parts of the space it leaves free, and back.
Offset qrdPinnedShare(Size area, Size size, Offset at) {
  double f(double v, double free) => free <= 0 ? 0 : (v / free).clamp(0.0, 1.0);
  return Offset(
      f(at.dx, area.width - size.width), f(at.dy, area.height - size.height));
}

Offset qrdPinnedOffset(Size area, Size size, Offset share) => Offset(
    math.max(0, area.width - size.width) * share.dx,
    math.max(0, area.height - size.height) * share.dy);
