// Doc 36 §5.3: the Linux counterpart of qrd_mac_permissions.dart. One home-page
// card when something needs attention, and a checklist dialog: background
// service, how the screen is captured, hardware video encoding. Only hints; it
// never stops anyone from using the app.

import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/models/platform_model.dart';

/// What `main_get_common("qrd-linux-status")` reports.
class QrdLinuxStatus {
  final bool service;
  final String capture; // mutter | portal | x11
  /// Hardware encoder names; null until the first probe has run.
  final List<String>? hwenc;
  const QrdLinuxStatus(this.service, this.capture, this.hwenc);

  static QrdLinuxStatus? parse(String s) {
    try {
      final m = jsonDecode(s) as Map<String, dynamic>;
      final hw = m['hwenc'];
      return QrdLinuxStatus(
        m['service'] == true,
        (m['capture'] ?? '').toString(),
        hw is List ? hw.map((e) => e.toString()).toList() : null,
      );
    } catch (_) {
      return null;
    }
  }

  bool get serviceOk => service;
  bool get captureOk => capture != 'portal';
  bool get hwencOk => hwenc == null || hwenc!.isNotEmpty;
  int get issues => [serviceOk, captureOk, hwencOk].where((ok) => !ok).length;
}

QrdLinuxStatus? _last;
Timer? _poller;

/// The last known status (null until the first read); refreshed every 10 s in
/// the background, so the home page never waits for `systemctl`.
QrdLinuxStatus? qrdLinuxStatus({VoidCallback? onChanged}) {
  if (!isLinux) return null;
  Future<void> read() async {
    final s =
        QrdLinuxStatus.parse(await bind.mainGetCommon(key: 'qrd-linux-status'));
    if (s == null) return;
    final changed = _last == null ||
        _last!.issues != s.issues ||
        _last!.capture != s.capture;
    _last = s;
    if (changed) onChanged?.call();
  }

  if (_poller == null) {
    read();
    _poller = Timer.periodic(const Duration(seconds: 10), (_) => read());
  }
  return _last;
}

void showQrdLinuxSetupDialog() {
  var st = _last;
  Timer? timer;
  var closed = false;
  gFFI.dialogManager.show((setState, close, context) {
    timer ??= Timer.periodic(const Duration(seconds: 2), (_) async {
      if (closed) return;
      final s = QrdLinuxStatus.parse(
          await bind.mainGetCommon(key: 'qrd-linux-status'));
      if (s != null && !closed) setState(() => st = s);
    });
    void done() {
      timer?.cancel();
      close();
    }

    final small = TextStyle(
        fontSize: 12, color: Theme.of(context).textTheme.bodySmall?.color);
    Widget row(String title, bool ok, String desc) => Padding(
          padding: const EdgeInsets.symmetric(vertical: 6),
          child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Icon(ok ? Icons.check_circle : Icons.error_outline,
                color: ok ? Colors.green : Colors.orange, size: 22),
            const SizedBox(width: 10),
            Expanded(
              child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(translate(title),
                        style: const TextStyle(fontWeight: FontWeight.w500)),
                    SelectableText(desc, style: small),
                  ]),
            ),
          ]),
        );

    final s = st;
    return CustomAlertDialog(
      title: Text(translate('qrd_lnx_title')),
      content: ConstrainedBox(
        constraints: const BoxConstraints(minWidth: 440, maxWidth: 520),
        child: s == null
            ? const Padding(
                padding: EdgeInsets.all(20),
                child: Center(child: CircularProgressIndicator()))
            : Column(mainAxisSize: MainAxisSize.min, children: [
                row(
                    'qrd_lnx_service',
                    s.serviceOk,
                    translate(s.serviceOk
                        ? 'qrd_lnx_service_ok'
                        : 'qrd_lnx_service_off')),
                row('qrd_lnx_capture', s.captureOk,
                    translate('qrd_lnx_capture_${s.capture}')),
                row(
                    'qrd_lnx_hwenc',
                    s.hwencOk,
                    s.hwenc == null
                        ? '…'
                        : s.hwenc!.isEmpty
                            ? translate('qrd_lnx_hwenc_none')
                            : s.hwenc!.join(', ')),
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
