// The slider of the resolution menu. Design 63, item 21.

import 'dart:async';

import 'package:flutter/material.dart';

import '../qrd_resolution_steps.dart';

/// Keyboard steps are sent after this pause.
const kQrdResolutionKeyPause = Duration(milliseconds: 600);

/// The remote desktop's size as a percentage of the local screen. Dragging
/// only changes the text; the size is sent on release, or for the keyboard
/// after a short pause, because every switch makes the host rebuild its
/// capture. Greyed out until the host has switched (or has not in time).
class QrdResolutionSlider extends StatefulWidget {
  final QrdSize local;
  final List<QrdResolutionStop> stops;
  final QrdSize current;
  final QrdSize? pending;

  /// A macOS virtual display that is HiDPI now: the picture is larger than
  /// the desktop, so both sizes are shown.
  final bool hidpi;

  /// Also called right after the slider is gone, with a size chosen just before.
  final ValueChanged<QrdSize> onPicked;

  /// Translated texts: the line above the slider, and the picture size.
  final String title;
  final String Function(QrdSize) pictureText;

  const QrdResolutionSlider({
    Key? key,
    required this.local,
    required this.stops,
    required this.current,
    required this.pending,
    required this.hidpi,
    required this.onPicked,
    required this.title,
    required this.pictureText,
  }) : super(key: key);

  @override
  State<QrdResolutionSlider> createState() => _QrdResolutionSliderState();
}

class _QrdResolutionSliderState extends State<QrdResolutionSlider> {
  /// The stop under the thumb while it is being moved.
  int? _moving;
  bool _byPointer = false;
  Timer? _keyPause;

  @override
  void didUpdateWidget(QrdResolutionSlider old) {
    super.didUpdateWidget(old);
    // The stops may be others now (another screen, another display).
    if (_moving != null && _moving! >= widget.stops.length) _reset();
  }

  @override
  void dispose() {
    // The menu closed, or shows another display, during the pause after a key.
    final i = _moving;
    if (i != null && (_keyPause?.isActive ?? false)) {
      final size = widget.stops[i].size;
      final onPicked = widget.onPicked;
      if (!size.isAbout(widget.current)) {
        // Not while the tree is being taken down.
        scheduleMicrotask(() => onPicked(size));
      }
    }
    _keyPause?.cancel();
    super.dispose();
  }

  void _reset() {
    _keyPause?.cancel();
    _moving = null;
  }

  void _onChanged(double value) {
    setState(() => _moving = value.round());
    if (!_byPointer) _armKeyPause();
  }

  void _onChangeEnd(double value) {
    // Not only from `_onChanged`: the slider skips that call when the value is
    // back where it was at the last frame.
    setState(() => _moving = value.round());
    if (_byPointer) {
      _byPointer = false;
      _send();
    } else {
      _armKeyPause();
    }
  }

  void _armKeyPause() {
    _keyPause?.cancel();
    _keyPause = Timer(kQrdResolutionKeyPause, _send);
  }

  void _send() {
    final i = _moving;
    if (!mounted || i == null) return;
    setState(_reset);
    final size = widget.stops[i].size;
    if (!size.isAbout(widget.current)) widget.onPicked(size);
  }

  @override
  Widget build(BuildContext context) {
    final stops = widget.stops;
    final moving = _moving;
    final shown =
        moving != null ? stops[moving].size : widget.pending ?? widget.current;
    final picture = qrdPictureSize(shown, hidpi: widget.hidpi);
    final small = Theme.of(context).textTheme.bodySmall;
    return SizedBox(
      width: 280,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Padding(
            padding: EdgeInsets.only(left: 12, right: 12, top: 6),
            child: Text(widget.title, style: small),
          ),
          Listener(
            onPointerDown: (_) {
              _keyPause?.cancel();
              _byPointer = true;
            },
            // After the slider's own handling of the same event.
            onPointerUp: (_) => Future(() => _byPointer = false),
            onPointerCancel: (_) => _byPointer = false,
            child: Slider(
              value: (moving ?? qrdNearestStop(stops, shown)).toDouble(),
              min: 0,
              max: (stops.length - 1).toDouble(),
              divisions: stops.length - 1,
              semanticFormatterCallback: (v) => '${stops[v.round()]}',
              onChanged: widget.pending == null ? _onChanged : null,
              onChangeEnd: widget.pending == null ? _onChangeEnd : null,
            ),
          ),
          Padding(
            padding: EdgeInsets.symmetric(horizontal: 12),
            child: Text('${qrdPercentOfLocal(shown, widget.local)}%  $shown'),
          ),
          if (picture != shown)
            Padding(
              padding: EdgeInsets.symmetric(horizontal: 12),
              child: Text(widget.pictureText(picture), style: small),
            ),
          SizedBox(height: 6),
        ],
      ),
    );
  }
}
