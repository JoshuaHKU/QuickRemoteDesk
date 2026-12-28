// How a restart or shutdown is going (doc 72 §7.7): under the row in the list,
// above the buttons of a card.
//
// 重启、关机的进度（文档 72 §7.7）：列表里在该行下面，卡片里在按钮上方。

import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/semantics.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/common/qrd/qrd_power.dart';

/// Nothing at all when nothing is going on with [id].
class QrdPowerProgress extends StatefulWidget {
  final QrdPowerModel model;
  final String id;

  /// One line with the present step only; the others are in its tooltip.
  final bool card;
  final String Function(String) tr;

  const QrdPowerProgress(
      {Key? key,
      required this.model,
      required this.id,
      required this.card,
      this.tr = translate})
      : super(key: key);

  @override
  State<QrdPowerProgress> createState() => _QrdPowerProgressState();
}

class _QrdPowerProgressState extends State<QrdPowerProgress> {
  Timer? _clock;
  String _said = '';

  QrdPowerModel get _model => widget.model;

  @override
  void initState() {
    super.initState();
    _model.addListener(_changed);
    _said = _model.shown(widget.id)?.sentence(widget.tr) ?? '';
    _tick();
  }

  @override
  void didUpdateWidget(QrdPowerProgress old) {
    super.didUpdateWidget(old);
    if (old.model != _model) {
      old.model.removeListener(_changed);
      _model.addListener(_changed);
    }
    _tick();
  }

  @override
  void dispose() {
    _model.removeListener(_changed);
    _clock?.cancel();
    super.dispose();
  }

  void _changed() {
    if (!mounted) return;
    final text = _model.shown(widget.id)?.sentence(widget.tr) ?? '';
    if (text.isNotEmpty && text != _said) {
      SemanticsService.announce(text, Directionality.of(context));
    }
    _said = text;
    setState(_tick);
  }

  /// The time runs only while something is.
  void _tick() {
    final runs = _model.shown(widget.id)?.inProgress == true;
    if (!runs) {
      _clock?.cancel();
      _clock = null;
    } else {
      _clock ??= Timer.periodic(
          const Duration(seconds: 1), (_) => mounted ? setState(() {}) : null);
    }
  }

  @override
  Widget build(BuildContext context) {
    final s = _model.shown(widget.id);
    if (s == null) return const SizedBox.shrink();
    return widget.card ? _card(context, s) : _row(context, s);
  }

  String t(String key) => widget.tr(key);

  /// Never by colour alone: there is always an icon and the text.
  (IconData, Color) _look(BuildContext context, QrdPowerState s) {
    if (s.phase == QrdPowerPhase.refused || s.phase == QrdPowerPhase.failed) {
      return (Icons.error_outline, Theme.of(context).colorScheme.error);
    }
    if (s.phase == QrdPowerPhase.gaveUp ||
        s.phase == QrdPowerPhase.backUnsure ||
        (!s.phase.isEnd &&
            (s.unknown || s.blind || s.cancel != QrdPowerCancel.no))) {
      return (Icons.warning_amber_rounded, Colors.orange.shade800);
    }
    if (s.phase == QrdPowerPhase.cancelled) {
      return (Icons.block, Theme.of(context).hintColor);
    }
    if (s.phase.isEnd) return (Icons.check_circle_outline, Colors.green);
    return (
      s.restart ? Icons.restart_alt : Icons.power_settings_new,
      MyTheme.accent
    );
  }

  String _title(QrdPowerState s) =>
      t(s.restart ? 'qrd_power_restart' : 'qrd_power_shutdown');

  /// Each step with the time it was reached.
  List<(bool, String)> _steps(QrdPowerState s) {
    String at(String key, int ms) =>
        ms > 0 ? '${t(key)} ${qrdPowerTime(ms)}' : t(key);
    return [
      (
        s.stepsDone > 0,
        at('qrd_power_step_accepted', s.unknown ? 0 : s.acceptedAt)
      ),
      (
        s.stepsDone > 1 && s.offlineAt > 0,
        at('qrd_power_step_offline', s.offlineAt)
      ),
      if (s.restart)
        (
          s.stepsDone > 2,
          at('qrd_power_step_back', s.stepsDone > 2 ? s.endedAt : 0)
        ),
    ];
  }

  Widget _button(QrdPowerState s) {
    final (key, f) = switch (s.phase) {
      _ when s.canCancel => ('Cancel', () => _model.cancel(s.id)),
      // Until the device has answered there is nothing else to do.
      _ when !s.phase.isEnd && s.cancel == QrdPowerCancel.asked => (
          'Cancel',
          null
        ),
      QrdPowerPhase.gaveUp => ('qrd_power_again', () => _model.again(s.id)),
      _ when s.phase.isEnd => ('Close', () => _model.dismiss(s.id)),
      _ => ('qrd_power_stop_watching', () => _model.dismiss(s.id)),
    };
    return TextButton(
      style: TextButton.styleFrom(
          minimumSize: const Size(0, 26),
          tapTargetSize: MaterialTapTargetSize.shrinkWrap,
          padding: const EdgeInsets.symmetric(horizontal: 8)),
      onPressed: f,
      child: Text(t(key),
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: const TextStyle(fontSize: 12)),
    );
  }

  /// After it gave up there is "Check again" and still a way to be rid of it.
  Widget _close(QrdPowerState s) => SizedBox(
        width: 26,
        height: 26,
        child: IconButton(
          padding: EdgeInsets.zero,
          iconSize: 15,
          tooltip: t('Close'),
          icon: const Icon(Icons.close),
          onPressed: () => _model.dismiss(s.id),
        ),
      );

  Widget _clockText(QrdPowerState s) => Text(
      qrdPowerClock(s.elapsed(_model.nowMs)),
      style: TextStyle(
          fontSize: 12,
          color: Theme.of(context).hintColor,
          fontFeatures: const [FontFeature.tabularFigures()]));

  Widget _row(BuildContext context, QrdPowerState s) {
    final (icon, color) = _look(context, s);
    const small = TextStyle(fontSize: 12);
    final hint = Theme.of(context).hintColor;
    final steps = _steps(s);
    // While all is well the steps say enough; otherwise what is the matter.
    final plain = !s.unknown &&
        !s.blind &&
        (s.cancel == QrdPowerCancel.no || s.phase == QrdPowerPhase.offline) &&
        (s.phase == QrdPowerPhase.running ||
            s.phase == QrdPowerPhase.offline ||
            s.phase == QrdPowerPhase.back);
    return Semantics(
      container: true,
      label: '${_title(s)}: ${s.sentence(widget.tr)}',
      child: Padding(
        padding: const EdgeInsets.only(left: 15, top: 2, bottom: 2),
        child: Row(children: [
          Icon(icon, size: 15, color: color),
          const SizedBox(width: 6),
          Expanded(
            child: ExcludeSemantics(
              child: Wrap(
                spacing: 6,
                runSpacing: 2,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  Text(_title(s),
                      style: small.copyWith(fontWeight: FontWeight.w600)),
                  for (final (i, (done, label)) in steps.indexed) ...[
                    if (i > 0) Text('→', style: small.copyWith(color: hint)),
                    Row(mainAxisSize: MainAxisSize.min, children: [
                      Icon(done ? Icons.check : Icons.radio_button_unchecked,
                          size: 13, color: done ? Colors.green : hint),
                      const SizedBox(width: 3),
                      Flexible(
                          child: Text(label,
                              overflow: TextOverflow.ellipsis,
                              style:
                                  done ? small : small.copyWith(color: hint))),
                    ]),
                  ],
                  if (!plain)
                    Text(s.text(widget.tr, _model.nowMs),
                        style: small.copyWith(color: color)),
                ],
              ),
            ),
          ),
          const SizedBox(width: 6),
          if (s.phase != QrdPowerPhase.cancelled) _clockText(s),
          _button(s),
          if (s.phase == QrdPowerPhase.gaveUp) _close(s),
        ]),
      ),
    );
  }

  Widget _card(BuildContext context, QrdPowerState s) {
    final (icon, color) = _look(context, s);
    final all = [
      _title(s),
      for (final (done, label) in _steps(s)) '${done ? '✓' : '○'} $label',
      s.text(widget.tr, _model.nowMs),
    ].join('\n');
    return Padding(
      padding: const EdgeInsets.only(top: 8),
      child: Row(children: [
        Expanded(
          child: Tooltip(
            message: all,
            triggerMode: TooltipTriggerMode.tap,
            excludeFromSemantics: true,
            child: Semantics(
              container: true,
              label: '${_title(s)}: ${s.sentence(widget.tr)}',
              excludeSemantics: true,
              child: Row(children: [
                Icon(icon, size: 15, color: color),
                const SizedBox(width: 6),
                Flexible(
                  child: Text(
                    '${_title(s)} ${s.stepsDone}/${s.steps}  '
                    '${s.text(widget.tr, _model.nowMs)}',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(fontSize: 12, color: color),
                  ),
                ),
              ]),
            ),
          ),
        ),
        const SizedBox(width: 6),
        if (s.phase != QrdPowerPhase.cancelled &&
            s.phase != QrdPowerPhase.counting)
          _clockText(s),
        ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 110),
            child: _button(s)),
        if (s.phase == QrdPowerPhase.gaveUp) _close(s),
      ]),
    );
  }
}

/// "1 device is restarting" in the header, when the search hides its row.
class QrdPowerHidden extends StatelessWidget {
  final QrdPowerModel model;
  final bool Function(String id) isVisible;
  final VoidCallback onTap;
  final String Function(String) tr;

  const QrdPowerHidden(
      {Key? key,
      required this.model,
      required this.isVisible,
      required this.onTap,
      this.tr = translate})
      : super(key: key);

  @override
  Widget build(BuildContext context) => AnimatedBuilder(
        animation: model,
        builder: (context, _) {
          final hidden =
              model.all.where((s) => s.inProgress && !isVisible(s.id)).toList();
          if (hidden.isEmpty) return const SizedBox.shrink();
          final key = hidden.every((s) => s.restart)
              ? 'qrd_power_hidden_restart'
              : hidden.every((s) => !s.restart)
                  ? 'qrd_power_hidden_shutdown'
                  : 'qrd_power_hidden_both';
          return Align(
            alignment: Alignment.centerLeft,
            child: TextButton.icon(
              onPressed: onTap,
              icon: const Icon(Icons.restart_alt, size: 15),
              label: Text(tr(key).replaceAll('{}', '${hidden.length}'),
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(fontSize: 12)),
            ),
          );
        },
      );
}
