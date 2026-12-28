// "This computer restarts in 30 s", in the connection window of the computer
// itself (doc 72 §7.5), with a way to stop it. No connection belongs to it, so
// the window has to stay open for it although its list may be empty.
//
// 本机连接窗口里的“30 秒后重启”（文档 72 §7.5），可以取消。它不属于任何一条连接，
// 所以连接列表是空的，窗口也要为它留着。

import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:get/get.dart';

import '../../common.dart';
import '../../models/platform_model.dart';

class QrdPowerNotice {
  final bool restart;

  /// The device that asked for it.
  final String device;
  final DateTime until;

  const QrdPowerNotice(this.restart, this.device, this.until);

  /// Null: there is none (any more).
  static QrdPowerNotice? parse(String json) {
    if (json.isEmpty) return null;
    try {
      final v = jsonDecode(json) as Map<String, dynamic>;
      final name = '${v['name'] ?? ''}';
      return QrdPowerNotice(
          v['restart'] == true,
          name.isEmpty ? '${v['id'] ?? ''}' : name,
          DateTime.fromMillisecondsSinceEpoch(v['until_ms'] as int));
    } catch (e) {
      debugPrint('qrd power notice: $e');
      return null;
    }
  }

  int secondsLeft(DateTime now) {
    final ms = until.difference(now).inMilliseconds;
    return ms <= 0 ? 0 : (ms / 1000).ceil();
  }
}

final Rxn<QrdPowerNotice> qrdPowerNotice = Rxn<QrdPowerNotice>();

/// While this is shown the window neither hides nor makes way.
bool get qrdPowerNoticeShown => qrdPowerNotice.value != null;

/// Above the connections, or alone when there are none.
class QrdPowerNoticeBanner extends StatefulWidget {
  final QrdPowerNotice notice;
  final VoidCallback? onStop;

  const QrdPowerNoticeBanner({Key? key, required this.notice, this.onStop})
      : super(key: key);

  @override
  State<QrdPowerNoticeBanner> createState() => _QrdPowerNoticeBannerState();
}

class _QrdPowerNoticeBannerState extends State<QrdPowerNoticeBanner> {
  late final Timer _timer;

  @override
  void initState() {
    super.initState();
    _timer = Timer.periodic(
        const Duration(milliseconds: 500), (_) => setState(() {}));
  }

  @override
  void dispose() {
    _timer.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final n = widget.notice;
    final left = n.secondsLeft(DateTime.now());
    final text = translate(n.restart
            ? 'qrd_power_notice_restart'
            : 'qrd_power_notice_shutdown')
        .replaceAll('{device}', n.device)
        .replaceAll('{n}', '$left');
    final color = Theme.of(context).colorScheme.error;
    return Container(
      margin: const EdgeInsets.all(8),
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: color.withOpacity(0.08),
        border: Border.all(color: color),
        borderRadius: BorderRadius.circular(8),
      ),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Icon(n.restart ? Icons.restart_alt : Icons.power_settings_new,
                color: color, size: 20),
            const SizedBox(width: 8),
            Expanded(child: Text(text, softWrap: true)),
          ]),
          const SizedBox(height: 10),
          ElevatedButton(
            // Too late: it has been handed to the system.
            onPressed: left > 0 ? (widget.onStop ?? _stop) : null,
            child: Text(translate('Cancel')),
          ),
        ],
      ),
    );
  }

  void _stop() => bind.mainSetCommon(key: 'qrd-power-stop', value: '');
}
