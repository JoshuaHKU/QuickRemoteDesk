import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:get/get.dart';

/// Values of `FfiModel.qrdPicture`, from client/src/qrd_pause.rs.
const kQrdPictureLive = 'live';
const kQrdPicturePaused = 'paused';
const kQrdPictureResuming = 'resuming';

/// A new picture that takes longer than this is worth a word.
const kQrdPictureHintAfter = Duration(seconds: 1);

/// "Updating…" over the last picture until a new one comes (doc 70 §5).
class QrdPictureHint extends StatefulWidget {
  final RxString picture;
  const QrdPictureHint({Key? key, required this.picture}) : super(key: key);

  @override
  State<QrdPictureHint> createState() => _QrdPictureHintState();
}

class _QrdPictureHintState extends State<QrdPictureHint> {
  StreamSubscription<String>? _sub;
  Timer? _timer;
  bool _show = false;

  @override
  void initState() {
    super.initState();
    _sub = widget.picture.listen(_changed);
    _changed(widget.picture.value);
  }

  void _changed(String v) {
    if (v == kQrdPictureResuming) {
      _timer ??= Timer(kQrdPictureHintAfter, () {
        if (mounted) setState(() => _show = true);
      });
      return;
    }
    _timer?.cancel();
    _timer = null;
    if (_show && mounted) setState(() => _show = false);
  }

  @override
  void dispose() {
    _sub?.cancel();
    _timer?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    if (!_show) return const SizedBox.shrink();
    return IgnorePointer(
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
        decoration: BoxDecoration(
            color: Colors.black54, borderRadius: BorderRadius.circular(4)),
        child: Text(translate('qrd_picture_updating'),
            style: const TextStyle(color: Colors.white, fontSize: 12)),
      ),
    );
  }
}
