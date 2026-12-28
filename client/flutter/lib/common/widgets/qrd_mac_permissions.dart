// One macOS permission checklist instead of three
// separate home-page cards. Uses the same checks and "open System Settings"
// prompts as before; the dialog re-reads the state every 2 seconds.

import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/models/platform_model.dart';

/// One macOS permission: its translation [key] and a [check] that can also
/// prompt the user.
class QrdMacPermission {
  final String key; // qrd_perm_<key>, qrd_perm_<key>_desc
  /// Whether it is granted; with `prompt: true` macOS may also ask the user.
  final bool Function({required bool prompt}) check;
  const QrdMacPermission(this.key, this.check);
}

/// The permissions this build needs. A controller-only build needs input
/// monitoring alone (for keyboard capture in sessions).
List<QrdMacPermission> qrdMacPermissions() {
  final outgoingOnly = bind.isOutgoingOnly();
  return [
    if (!outgoingOnly)
      QrdMacPermission(
          'screen',
          ({required bool prompt}) =>
              bind.mainIsCanScreenRecording(prompt: prompt)),
    if (!outgoingOnly)
      QrdMacPermission(
          'accessibility',
          ({required bool prompt}) =>
              bind.mainIsProcessTrusted(prompt: prompt)),
    QrdMacPermission(
        'input',
        ({required bool prompt}) =>
            bind.mainIsCanInputMonitoring(prompt: prompt)),
  ];
}

/// How many of the needed permissions are missing (0 off macOS).
int qrdMacMissingPermissions() {
  if (!isMacOS) return 0;
  return qrdMacPermissions().where((p) => !p.check(prompt: false)).length;
}

/// How often the state is read again while something is missing.
const kQrdPermissionEvery = Duration(seconds: 2);

/// The home page's card about missing permissions: [card] while [missing] says that some are.
/// It looks again every two seconds, as the dialog does, but only while there is something to
/// wait for and [shown] says that the card is on screen. [wake]: what may change that.
class QrdMacPermissionCard extends StatefulWidget {
  final int Function() missing;
  final bool Function() shown;
  final Listenable wake;
  final WidgetBuilder card;

  /// The last one was granted.
  final VoidCallback? onComplete;
  const QrdMacPermissionCard(
      {Key? key,
      this.missing = qrdMacMissingPermissions,
      required this.shown,
      required this.wake,
      required this.card,
      this.onComplete})
      : super(key: key);

  @override
  State<QrdMacPermissionCard> createState() => _QrdMacPermissionCardState();
}

class _QrdMacPermissionCardState extends State<QrdMacPermissionCard> {
  Timer? _timer;
  late int _missing = widget.missing();

  @override
  void initState() {
    super.initState();
    widget.wake.addListener(_look);
    _setTimer();
  }

  @override
  void didUpdateWidget(QrdMacPermissionCard old) {
    super.didUpdateWidget(old);
    if (old.wake != widget.wake) {
      old.wake.removeListener(_look);
      widget.wake.addListener(_look);
    }
    // The page is being built anyway.
    if (widget.shown()) _missing = widget.missing();
    _setTimer();
  }

  @override
  void dispose() {
    _timer?.cancel();
    widget.wake.removeListener(_look);
    super.dispose();
  }

  void _look() {
    if (!mounted) return;
    if (widget.shown()) {
      final now = widget.missing();
      if (now != _missing) {
        setState(() => _missing = now);
        if (now == 0) widget.onComplete?.call();
      }
    }
    _setTimer();
  }

  void _setTimer() {
    if (_missing > 0 && widget.shown()) {
      _timer ??= Timer.periodic(kQrdPermissionEvery, (_) => _look());
    } else {
      _timer?.cancel();
      _timer = null;
    }
  }

  @override
  Widget build(BuildContext context) =>
      _missing > 0 ? widget.card(context) : const SizedBox.shrink();
}

/// The permission checklist; [onChanged] runs when a state changes.
void showQrdMacPermissionDialog({VoidCallback? onChanged}) {
  final perms = qrdMacPermissions();
  Timer? timer;
  // A click on the mask closes the dialog without onCancel (doc 29d [03]);
  // the Future of show() completes on every close, so the timer stops there.
  var closed = false;
  var states = perms.map((p) => p.check(prompt: false)).toList();
  gFFI.dialogManager.show((setState, close, context) {
    timer ??= Timer.periodic(kQrdPermissionEvery, (_) {
      if (closed) return;
      final now = perms.map((p) => p.check(prompt: false)).toList();
      if (now.join() != states.join()) {
        setState(() => states = now);
        onChanged?.call();
      }
    });
    void done() {
      timer?.cancel();
      close();
    }

    Widget row(int i) {
      final p = perms[i];
      final ok = states[i];
      return Padding(
        padding: const EdgeInsets.symmetric(vertical: 6),
        child: Row(children: [
          Icon(ok ? Icons.check_circle : Icons.error_outline,
              color: ok ? Colors.green : Colors.orange, size: 22),
          const SizedBox(width: 10),
          Expanded(
            child:
                Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Text(translate('qrd_perm_${p.key}'),
                  style: const TextStyle(fontWeight: FontWeight.w500)),
              Text(translate('qrd_perm_${p.key}_desc'),
                  style: TextStyle(
                      fontSize: 12,
                      color: Theme.of(context).textTheme.bodySmall?.color)),
            ]),
          ),
          const SizedBox(width: 8),
          ok
              ? Text(translate('qrd_perm_granted'),
                  style: const TextStyle(color: Colors.green))
              : OutlinedButton(
                  onPressed: () => p.check(prompt: true),
                  child: Text(translate('qrd_perm_open'))),
        ]),
      );
    }

    return CustomAlertDialog(
      title: Text(translate('qrd_perm_title')),
      content: ConstrainedBox(
        constraints: const BoxConstraints(minWidth: 440, maxWidth: 500),
        child: Column(mainAxisSize: MainAxisSize.min, children: [
          for (var i = 0; i < perms.length; i++) row(i),
          const SizedBox(height: 6),
          Text(translate('qrd_perm_restart_hint'),
              style: TextStyle(
                  fontSize: 12,
                  color: Theme.of(context).textTheme.bodySmall?.color)),
        ]),
      ),
      actions: [dialogButton('Close', onPressed: done)],
      onCancel: done,
    );
  }, backDismiss: true, clickMaskDismiss: true).whenComplete(() {
    closed = true;
    timer?.cancel();
  });
}
