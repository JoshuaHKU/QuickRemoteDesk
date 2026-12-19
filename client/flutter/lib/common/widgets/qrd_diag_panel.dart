// The connection panel (doc 41): how the link is doing, and folded into it the
// diagnostics (doc 38 A.5). A popup under the toolbar's status button, or pinned
// anywhere. Not a window of its own: on Wayland those can neither be placed nor
// kept on top.

import 'dart:async';
import 'dart:convert';
import 'dart:math' as math;

import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/common/qrd_quality.dart';
import 'package:flutter_hbb/common/widgets/overlay.dart';
import 'package:flutter_hbb/models/model.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:get/get.dart';

/// LocalConfig: "x,y", the panel's place as parts of the free space.
const _kOptPos = 'qrd-diag-pos';
const _kLabel = TextStyle(color: Color(0xFFB8C0CC), fontSize: 12);
const _kValue = TextStyle(color: Colors.white, fontSize: 12);
const _kLink = TextStyle(fontSize: 12, color: Color(0xFF8AB4FF));

const _kStageColors = {
  'qrd_diag_cap_wait': Color(0xFF6EA8FE),
  'qrd_diag_conv': Color(0xFF9B8AFB),
  'qrd_diag_enc': Color(0xFF2ED3B7),
  'qrd_diag_enc_old': Color(0xFF2ED3B7),
  'qrd_diag_queue': Color(0xFFFAC515),
  'qrd_diag_net': Color(0xFF98A2B3),
  'qrd_diag_recv': Color(0xFFF670C7),
  'qrd_q_decode': Color(0xFFFD853A),
};

/// Calls back after a frame in which [child] was laid out.
class QrdLayoutReporter extends SingleChildRenderObjectWidget {
  final VoidCallback onLayout;
  const QrdLayoutReporter({Key? key, required this.onLayout, Widget? child})
      : super(key: key, child: child);

  @override
  RenderObject createRenderObject(BuildContext context) =>
      _RenderLayoutReporter(onLayout);

  @override
  void updateRenderObject(
          BuildContext context, covariant _RenderLayoutReporter r) =>
      r.onLayout = onLayout;
}

/// Reports every layout, so that the pinned panel can follow a change of size.
class _RenderLayoutReporter extends RenderProxyBox {
  VoidCallback onLayout;
  _RenderLayoutReporter(this.onLayout);

  @override
  void performLayout() {
    super.performLayout();
    WidgetsBinding.instance.addPostFrameCallback((_) => onLayout());
  }
}

/// The place of [key]'s widget inside [area], null when not laid out.
Rect? qrdRectIn(GlobalKey key, RenderObject? area) {
  final r = key.currentContext?.findRenderObject();
  if (r is! RenderBox || !r.attached || !r.hasSize) return null;
  if (area == null || !area.attached) return null;
  return r.localToGlobal(Offset.zero, ancestor: area) & r.size;
}

/// Delay as shown: "—" when there is none, or only an old one.
/// Text that the other device sent, as shown and copied here (doc 46 DG-01):
/// no control or text-direction characters, at most [max] characters.
String qrdPeerText(String s, {int max = 80}) {
  bool shown(int c) =>
      c >= 0x20 &&
      !(c >= 0x7f && c <= 0x9f) &&
      !(c >= 0x200b && c <= 0x200f) &&
      !(c >= 0x2028 && c <= 0x202e) &&
      !(c >= 0x2066 && c <= 0x2069) &&
      c != 0xfeff;
  final r = s.runes.where(shown).take(max);
  return String.fromCharCodes(r).trim();
}

String qrdDelayText(QualityMonitorModel m) {
  final s = m.sample();
  return s.delayMs == null || s.delayStale ? '—' : '${s.delayMs} ms';
}

String qrdLinkReason(QrdLink l) {
  if (l.reason.isEmpty) return '';
  final p = l.reason.split('|');
  return translate(p[0]).replaceAll('{v}', p.length > 1 ? p[1] : '');
}

/// "23 ms · direct"
String qrdLinkSummary(QualityMonitorModel m) => [
      qrdDelayText(m),
      if (m.path.isNotEmpty) translate('qrd_path_${m.path}'),
    ].join(' · ');

/// Fills the session's area; only the panel itself takes pointer events.
/// Under the AI bar and the toolbar, so that it can cover neither.
class QrdPanelLayer extends StatelessWidget {
  final FFI ffi;
  const QrdPanelLayer({Key? key, required this.ffi}) : super(key: key);

  @override
  Widget build(BuildContext context) {
    final m = ffi.qualityMonitorModel;
    return ListenableBuilder(
        listenable: m,
        builder: (context, _) => m.panel == QrdPanelState.closed
            ? const SizedBox.shrink()
            // Here clicks belong to the remote picture, wherever they land.
            : Obx(() => IgnorePointer(
                ignoring: ffi.inputModel.relativeMouseMode.value,
                child: _QrdPanel(ffi: ffi))));
  }
}

/// Places the panel: pinned at [share] of the free area, else next to the toolbar button.
class _PanelPlace extends SingleChildLayoutDelegate {
  final bool pinned;
  final Offset share;
  final QrdToolbarGeometry? toolbar;
  final Rect? agent;
  const _PanelPlace(this.pinned, this.share, this.toolbar, this.agent);

  @override
  BoxConstraints getConstraintsForChild(BoxConstraints box) {
    final room = pinned
        ? Size(math.max(0, box.maxWidth - 24), math.max(0, box.maxHeight - 24))
        : qrdPopupRoom(box.biggest, toolbar, agent).size;
    return BoxConstraints(
        minWidth: math.min(kQrdPanelWidth, room.width),
        maxWidth: math.min(kQrdPanelWidth, room.width),
        maxHeight: room.height);
  }

  @override
  Offset getPositionForChild(Size size, Size child) => pinned
      ? qrdPinnedOffset(size, child, share)
      : qrdPopupOffset(qrdPopupRoom(size, toolbar, agent), toolbar, child);

  @override
  bool shouldRelayout(_PanelPlace old) =>
      old.pinned != pinned ||
      old.share != share ||
      old.toolbar != toolbar ||
      old.agent != agent;
}

class _QrdPanel extends StatefulWidget {
  final FFI ffi;
  const _QrdPanel({Key? key, required this.ffi}) : super(key: key);

  @override
  State<_QrdPanel> createState() => _QrdPanelState();
}

class _QrdPanelState extends State<_QrdPanel> {
  Timer? _timer;
  Map<String, dynamic> _raw = {};
  final _panelKey = GlobalKey();

  Offset? get _share => _m.panelShare;
  set _share(Offset? v) => _m.panelShare = v;

  QualityMonitorModel get _m => widget.ffi.qualityMonitorModel;
  bool get _pinned => _m.panel == QrdPanelState.pinned;

  /// The web client has no `qrd-diag`.
  bool get _diag => !isWeb && _m.diagExpanded;

  @override
  void initState() {
    super.initState();
    if (_share != null) return;
    final p = bind
        .mainGetLocalOption(key: _kOptPos)
        .split(',')
        .map(double.tryParse)
        .whereType<double>()
        .toList();
    if (p.length == 2) {
      _share = Offset(p[0].clamp(0.0, 1.0), p[1].clamp(0.0, 1.0));
    }
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  /// The host measures only while this asks (qrd_diag.rs OPEN_FOR).
  void _syncPoll() {
    if (_diag == (_timer != null)) return;
    _timer?.cancel();
    _timer = null;
    _raw = {};
    if (!_diag) return;
    _poll();
    _timer = Timer.periodic(const Duration(seconds: 1), (_) {
      if (mounted) setState(_poll);
    });
  }

  void _poll() {
    try {
      final s = bind.sessionGetCommonSync(
          sessionId: widget.ffi.sessionId, key: 'qrd-diag', param: '');
      if (s != null && s.isNotEmpty) _raw = jsonDecode(s);
    } catch (e) {
      debugPrint('qrd-diag: $e');
    }
  }

  /// Only with the diagnostics open, like everything else that needs the poll.
  List<(String, String)> _info(QrdDiag d) {
    final desktop = widget.ffi.ffiModel.pi.platformAdditions['qrd_desktop'];
    final ttff = _m.data.ttffMs;
    return [
      (
        'qrd_diag_capture',
        [
          d.capture.isEmpty ? '—' : d.capture,
          // Doc 46 DG-01: the desktop name is the peer's text; cleaned and cut.
          if (desktop is String && qrdPeerText(desktop).isNotEmpty)
            qrdPeerText(desktop),
        ].join(' · ')
      ),
      ('qrd_diag_last_frame', d.frameAgeMs == null ? '—' : _ago(d.frameAgeMs!)),
      (
        'qrd_q_ttff',
        ttff == null ? '—' : '${(ttff / 1000).toStringAsFixed(2)} s'
      ),
    ];
  }

  /// Label, value, remark. Nothing is shown as 0 that is not known.
  List<(String, String, String)> _overview(QrdDiag d) {
    final data = _m.data;
    final s = _m.sample();
    final lost = _m.link.title == 'qrd_link_lost';
    final target = qrdTargetMbps(data.targetBitrate);
    String aim(String v) => translate('qrd_link_target').replaceAll('{v}', v);
    final size = _m.frameSizeText();
    final hw = d.hardware;
    final codec = [
      if (data.codecFormat != null) data.codecFormat!,
      if (data.chroma != null && data.chroma != '-') data.chroma!,
    ].join(' · ');
    return [
      ('qrd_q_delay', qrdDelayText(_m), translate('qrd_link_rtt')),
      (
        'qrd_q_fps',
        s.fps == null || lost ? '—' : '${s.fps}',
        s.fps == null || lost
            ? ''
            : s.videoActive || s.fps! >= 5
                ? aim('${s.targetFps}')
                : translate('qrd_diag_still')
      ),
      (
        'qrd_link_rate',
        data.speed == null || lost ? '—' : qrdMbps(s.speedKBs),
        target == null ? '' : aim(target)
      ),
      (
        'qrd_q_path',
        _m.path.isEmpty ? '—' : translate('qrd_path_${_m.path}'),
        ''
      ),
      ('qrd_frame_size', size == '-' ? '—' : size, ''),
      (
        'qrd_q_codec',
        codec.isEmpty ? '—' : codec,
        hw == null ? '' : translate(hw ? 'qrd_diag_enc_hw' : 'qrd_diag_enc_sw')
      ),
    ];
  }

  String _ago(int ms) => translate('qrd_diag_ago')
      .replaceAll('{v}', (ms / 1000).toStringAsFixed(ms < 10000 ? 1 : 0));

  void _copy(QrdDiag d, bool full) {
    Clipboard.setData(ClipboardData(
        text: qrdDiagText(
            d,
            [
              for (final (k, v, sub) in _overview(d))
                (k, sub.isEmpty ? v : '$v ($sub)'),
              ..._info(d),
            ],
            translate,
            full: full)));
    showToast(translate('Copied'));
  }

  void _close() => _m.setPanel(QrdPanelState.closed);

  /// The panel's place now, for going on from there.
  Offset _currentShare() {
    final area = context.findRenderObject();
    final r = qrdRectIn(_panelKey, area);
    if (r == null || area is! RenderBox) return _share ?? Offset.zero;
    return qrdPinnedShare(area.size, r.size, r.topLeft);
  }

  /// To where it was last put; the first time it stays.
  void _pin() {
    _share ??= _currentShare();
    _m.setPanel(QrdPanelState.pinned);
  }

  @override
  Widget build(BuildContext context) {
    _syncPoll();
    final s = _m.sample();
    final d = QrdDiag(_raw, s.delayStale ? null : s.delayMs);
    return ListenableBuilder(
      listenable: Listenable.merge([_m.toolbarGeometry, _m.agentRect]),
      builder: (context, child) => CustomSingleChildLayout(
          delegate: _PanelPlace(_pinned, _share ?? Offset.zero,
              _m.toolbarGeometry.value, _m.agentRect.value),
          child: child),
      child: KeyedSubtree(
        key: _panelKey,
        child: TapRegion(
          groupId: _m,
          // The click still goes to whatever is there.
          onTapOutside: (_) => _m.closePopup(),
          child: TweenAnimationBuilder<double>(
            tween: Tween(begin: 0, end: 1),
            duration: const Duration(milliseconds: 120),
            builder: (context, v, child) => Opacity(opacity: v, child: child),
            // The keyboard stays with the remote picture.
            child: ExcludeFocus(
              child: Material(
                color: const Color(0xFF1B2230),
                elevation: 8,
                shape: RoundedRectangleBorder(
                    side: const BorderSide(color: Color(0xFF35425A)),
                    borderRadius: BorderRadius.circular(10)),
                clipBehavior: Clip.antiAlias,
                child: Theme(
                  // The app's light hover colour hides white text.
                  data: Theme.of(context).copyWith(
                      hoverColor: Colors.white12,
                      highlightColor: Colors.white12,
                      splashColor: Colors.white12),
                  child: MouseRegion(
                    cursor: SystemMouseCursors.basic,
                    child: Column(mainAxisSize: MainAxisSize.min, children: [
                      _title(),
                      Flexible(
                          child: SingleChildScrollView(
                              padding: const EdgeInsets.fromLTRB(12, 0, 12, 10),
                              child: _body(d))),
                    ]),
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget _title() => GestureDetector(
        behavior: HitTestBehavior.opaque,
        onPanStart: (_) {
          if (_pinned) return;
          _share = _currentShare();
          _m.setPanel(QrdPanelState.pinned);
        },
        onPanUpdate: (e) {
          final area = context.findRenderObject();
          final r = qrdRectIn(_panelKey, area);
          if (r == null || area is! RenderBox) return;
          setState(() => _share = qrdPinnedShare(
              area.size,
              r.size,
              qrdPinnedOffset(area.size, r.size, _share ?? Offset.zero) +
                  e.delta));
        },
        onPanEnd: (_) {
          final s = _share;
          if (s == null) return;
          bind.mainSetLocalOption(
              key: _kOptPos,
              value: '${s.dx.toStringAsFixed(3)},${s.dy.toStringAsFixed(3)}');
        },
        child: Padding(
          padding: const EdgeInsets.fromLTRB(12, 6, 4, 4),
          child: Row(children: [
            QrdQualityDot(level: _m.level),
            const SizedBox(width: 8),
            Expanded(
                child: Text(translate(_m.link.title),
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: _kValue.copyWith(
                        fontSize: 13, fontWeight: FontWeight.w600))),
            _button(_pinned ? Icons.push_pin : Icons.push_pin_outlined,
                _pinned ? 'Close' : 'qrd_link_pin', _pinned ? _close : _pin),
            _button(Icons.close, 'Close', _close),
          ]),
        ),
      );

  Widget _button(IconData icon, String tip, VoidCallback onPressed) =>
      IconButton(
        visualDensity: VisualDensity.compact,
        iconSize: 16,
        splashRadius: 16,
        color: Colors.white70,
        tooltip: translate(tip),
        icon: Icon(icon),
        onPressed: onPressed,
      );

  Widget _body(QrdDiag d) {
    final reason = qrdLinkReason(_m.link);
    final cells = _overview(d);
    const line = Divider(color: Colors.white24, height: 14);
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      if (reason.isNotEmpty)
        Padding(
          padding: const EdgeInsets.only(bottom: 4),
          child: Text(reason,
              style: _kValue.copyWith(color: qrdQualityColor(_m.level))),
        ),
      if (widget.ffi.ffiModel.qrdEncryption.value == 'old')
        Padding(
          padding: const EdgeInsets.only(bottom: 4),
          child: Text(translate('qrd_enc_old'), style: _kLabel),
        ),
      line,
      for (var i = 0; i < cells.length; i += 2)
        Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Expanded(child: _cell(cells[i])),
          const SizedBox(width: 12),
          Expanded(child: _cell(cells[i + 1])),
        ]),
      if (!isWeb) ...[
        line,
        Semantics(
          button: true,
          expanded: _diag,
          child: InkWell(
            onTap: _m.toggleDiag,
            child: Padding(
              padding: const EdgeInsets.symmetric(vertical: 4),
              child: Row(children: [
                Icon(_diag ? Icons.expand_less : Icons.expand_more,
                    size: 16, color: Colors.white70),
                const SizedBox(width: 4),
                Expanded(
                    child: Text(translate('qrd_diag_title'), style: _kValue)),
              ]),
            ),
          ),
        ),
      ],
      if (_diag) _content(d),
    ]);
  }

  Widget _cell((String, String, String) c) => Padding(
        padding: const EdgeInsets.symmetric(vertical: 4),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text(translate(c.$1), style: _kLabel),
          Text(c.$2,
              style: _kValue.copyWith(
                  fontSize: 14,
                  fontWeight: FontWeight.w600,
                  fontFeatures: const [FontFeature.tabularFigures()])),
          if (c.$3.isNotEmpty) Text(c.$3, style: _kLabel),
        ]),
      );

  Widget _heading(String key) => Padding(
      padding: const EdgeInsets.only(top: 10, bottom: 4),
      child: Text(translate(key),
          style: _kLabel.copyWith(fontWeight: FontWeight.w600)));

  Widget _row(String label, Widget value, {Color? mark}) => Padding(
      padding: const EdgeInsets.symmetric(vertical: 2),
      child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
        if (mark != null)
          Container(
              width: 8,
              height: 8,
              margin: const EdgeInsets.only(right: 6, top: 4),
              decoration: BoxDecoration(
                  color: mark, borderRadius: BorderRadius.circular(2))),
        Expanded(flex: 5, child: Text(label, style: _kLabel)),
        Expanded(flex: 6, child: value),
      ]));

  Widget _ms(double? ms, bool high, {String? nullText}) => ms == null
      ? Tooltip(
          message: translate('qrd_diag_na_tip'),
          child: Text(nullText ?? '—', style: _kLabel))
      : Text(qrdMs(ms),
          style: high
              ? _kValue.copyWith(
                  color: qrdQualityColor(QrdQualityLevel.warn),
                  fontWeight: FontWeight.w600)
              : _kValue);

  Widget _content(QrdDiag d) {
    final stages = d.stages;
    final total = d.totalMs;
    final age = d.frameAgeMs;
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      if (total > 0)
        ClipRRect(
          borderRadius: BorderRadius.circular(3),
          child: SizedBox(
            height: 10,
            child: Row(children: [
              for (final s in stages)
                if ((s.ms ?? 0) > 0)
                  Expanded(
                      flex: (s.ms! * 100).round().clamp(1, 1 << 30),
                      child: Tooltip(
                          message: '${translate(s.key)} ${qrdMs(s.ms)}',
                          child: Container(
                              margin: const EdgeInsets.only(right: 1),
                              color: _kStageColors[s.key]))),
            ]),
          ),
        ),
      const SizedBox(height: 4),
      for (final s in stages)
        _row(
            translate(s.key),
            _ms(s.ms, s.high,
                nullText: d.still &&
                        (s.key == 'qrd_diag_conv' ||
                            s.key == 'qrd_diag_cap_wait')
                    ? translate('qrd_diag_still')
                    : null),
            mark: _kStageColors[s.key]),
      _row(translate('qrd_diag_total'), Text(qrdMs(total), style: _kValue)),
      _row(
          translate('qrd_diag_input'),
          Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            if (d.echoLost)
              Text(d.echoText,
                  style: _kValue.copyWith(
                      color: qrdQualityColor(QrdQualityLevel.warn),
                      fontWeight: FontWeight.w600))
            else
              _ms(d.echoMs, (d.echoMs ?? 0) > kQrdInputLimit),
            if (d.echoMs != null)
              Text(
                  d.echoHandedOver
                      ? translate('qrd_diag_input_handed')
                      : translate('qrd_diag_input_detail')
                          .replaceAll('{q}', qrdMs(d.echoQueueMs))
                          .replaceAll('{i}', qrdMs(d.echoInjectMs)),
                  style: _kLabel),
          ])),
      const Divider(color: Colors.white24, height: 14),
      for (final (k, v) in _info(d))
        _row(translate(k), Text(v, style: _kValue)),
      if (age != null && age > kQrdFrameAgeRemarkMs)
        Row(children: [
          Expanded(child: Text(translate('qrd_diag_no_frame'), style: _kLabel)),
          TextButton(
              onPressed: () => sessionRefreshVideo(
                  widget.ffi.sessionId, widget.ffi.ffiModel.pi),
              child: Text(translate('qrd_diag_refresh'), style: _kLink)),
        ]),
      if (d.path != null || _m.path.isNotEmpty) ...[
        _heading('qrd_diag_paths'),
        // The kind as everywhere else: by address, a connection by IP would be
        // "private" here and "direct" on the button.
        _path('qrd_diag_current',
            {...?d.path, if (_m.path.isNotEmpty) 'class': _m.path}),
        for (final s in d.spares) _path('qrd_diag_spare', s),
      ],
      if (d.log.isNotEmpty) ...[
        _heading('qrd_diag_log'),
        for (final e in d.log)
          Padding(
              padding: const EdgeInsets.symmetric(vertical: 2),
              child: Text.rich(TextSpan(children: [
                TextSpan(text: '${_ago(e['age_ms'] ?? 0)}  ', style: _kLabel),
                TextSpan(text: qrdPathEventLine(e, translate), style: _kValue),
              ]))),
      ],
      const SizedBox(height: 6),
      Wrap(children: [
        TextButton(
            onPressed: () => _copy(d, false),
            child: Text(translate('qrd_diag_copy'), style: _kLink)),
        TextButton(
            onPressed: () => _copy(d, true),
            child: Text(translate('qrd_diag_copy_full'), style: _kLink)),
      ]),
    ]);
  }

  Widget _path(String key, Map p) => _row(
      '${translate(key)} · ${translate('qrd_path_${p['class']}')}',
      Tooltip(
          message: p['age_ms'] is int ? _ago(p['age_ms']) : '',
          child: Text(qrdPathLine(p, full: true), style: _kValue)));
}
