// "Last: Office PC, remote control 42 min, yesterday 21:10" below this device on the home page
// (doc 75b §4.1). From the server's access records, so only while signed in. The records hold
// the visitor's IP address; it is not taken over from them.

import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/common/formatter/id_formatter.dart';
import 'package:flutter_hbb/common/qrd/qrd_api.dart';
import 'package:flutter_hbb/common/widgets/qrd_features.dart';
import 'package:flutter_hbb/desktop/pages/home/nav_rail.dart';
import 'package:get/get.dart';

/// A connection to this device that is over.
class QrdLastVisit {
  final String who;

  /// 0 remote control, 1 files, 2 port forwarding, 3 camera, 4 terminal.
  final int type;
  final DateTime start;

  /// Null when the end was never recorded.
  final Duration? length;
  const QrdLastVisit(
      {required this.who,
      required this.type,
      required this.start,
      required this.length});
}

/// The latest one in [items] (newest first, as the server sends them). Without `auth_at` somebody
/// only tried to connect: not a visit. One that is still going on is not the last one either.
///
/// [items] 里最近的一次（服务端按新到旧给出）。没有 `auth_at` 的只是尝试过，没有连上，不算；
/// 还在进行的也不算“上次”。
QrdLastVisit? qrdLastVisitOf(dynamic items) {
  if (items is! List) return null;
  for (final x in items) {
    if (x is! Map || x['auth_at'] == null || x['live'] == true) continue;
    final start = DateTime.tryParse('${x['start'] ?? x['auth_at']}');
    if (start == null) continue;
    final name = '${x['peer_name'] ?? ''}'.trim();
    // Of another server's device it is `<id>@<server>`, and the server may be an address.
    final id = '${x['peer_id'] ?? ''}'.split('@').first.trim();
    if (name.isEmpty && id.isEmpty) continue;
    final end = DateTime.tryParse('${x['end'] ?? ''}');
    final type = x['type'];
    return QrdLastVisit(
        who: name.isNotEmpty ? name : formatID(id),
        type: type is int ? type : 0,
        start: start.toLocal(),
        length:
            end == null || end.isBefore(start) ? null : end.difference(start));
  }
  return null;
}

String _length(Duration d) {
  final m = d.inMinutes;
  if (m < 1) return translate('qrd_dur_lt1');
  if (m < 60) return translate('qrd_dur_min').replaceAll('{m}', '$m');
  return translate('qrd_dur_hm')
      .replaceAll('{h}', '${m ~/ 60}')
      .replaceAll('{m}', '${m % 60}');
}

String _when(DateTime t, DateTime now) {
  String two(int n) => n.toString().padLeft(2, '0');
  final time = '${two(t.hour)}:${two(t.minute)}';
  bool on(DateTime d) =>
      t.year == d.year && t.month == d.month && t.day == d.day;
  if (on(now)) return time;
  if (on(DateTime(now.year, now.month, now.day - 1))) {
    return translate('qrd_yesterday_at').replaceAll('{t}', time);
  }
  final date = '${two(t.month)}-${two(t.day)}';
  return t.year == now.year ? '$date $time' : '${t.year}-$date';
}

String qrdLastVisitText(QrdLastVisit v, DateTime now) {
  final what = translate(switch (v.type) {
    1 => 'Transfer file',
    2 => 'TCP tunneling',
    3 => 'View camera',
    4 => 'Terminal',
    _ => 'qrd_visit_remote',
  });
  final length = v.length;
  // The name last: it comes from outside and may contain anything.
  return translate('qrd_last_visit')
      .replaceAll('{what}', length == null ? what : '$what ${_length(length)}')
      .replaceAll('{when}', _when(v.start, now))
      .replaceAll('{who}', v.who);
}

/// The line itself; nothing while there is nothing to say.
class QrdLastVisitLine extends StatefulWidget {
  /// The ID of this device; empty before it has one.
  final String Function() selfId;

  /// Tells that [selfId] may have changed.
  final Listenable idChanged;

  /// Whether the window can be seen; nothing is asked for while it cannot.
  final ValueListenable<bool> seen;
  const QrdLastVisitLine(
      {Key? key,
      required this.selfId,
      required this.idChanged,
      required this.seen})
      : super(key: key);

  @override
  State<QrdLastVisitLine> createState() => _QrdLastVisitLineState();
}

class _QrdLastVisitLineState extends State<QrdLastVisitLine> {
  static const _every = Duration(minutes: 5);
  static const _atMostEvery = Duration(minutes: 1);

  QrdLastVisit? _visit;
  DateTime? _askedAt;
  String _askedFor = '';
  Timer? _timer;
  final _workers = <Worker>[];

  String get _user => gFFI.userModel.userName.value;

  @override
  void initState() {
    super.initState();
    _workers.add(ever(gFFI.userModel.userName, (_) => _load()));
    _workers.add(ever(qrdNav, (_) => _load()));
    widget.idChanged.addListener(_load);
    widget.seen.addListener(_seenChanged);
    _seenChanged();
  }

  /// Back in view, it looks at once, unless what it has is less than a minute old.
  void _seenChanged() {
    _timer?.cancel();
    _timer = widget.seen.value ? Timer.periodic(_every, (_) => _load()) : null;
    _load();
  }

  @override
  void dispose() {
    for (final w in _workers) {
      w.dispose();
    }
    widget.idChanged.removeListener(_load);
    widget.seen.removeListener(_seenChanged);
    _timer?.cancel();
    super.dispose();
  }

  Future<void> _load() async {
    final user = _user;
    if (user != _askedFor) {
      // Another account, or none: what is shown is not its business.
      _askedFor = user;
      _askedAt = null;
      if (_visit != null) setState(() => _visit = null);
    }
    if (user.isEmpty || !widget.seen.value || qrdNav.value != QrdNav.home) {
      return;
    }
    if (!qrdFeatureAvailable(QrdFeature.accessRecords)) return;
    final id = widget.selfId();
    final now = DateTime.now();
    final last = _askedAt;
    if (id.isEmpty || last != null && now.difference(last) < _atMostEvery) {
      return;
    }
    _askedAt = now;
    final r = parseQrdAnswer(await qrdUserApi(
        'GET',
        '/api/qrd/audit?kind=conn&limit=50'
            '&device=${Uri.encodeQueryComponent(id)}'));
    if (!mounted || user != _user) return;
    final body = r.data;
    if (!r.ok || body is! Map) return;
    final visit = qrdLastVisitOf(body['items']);
    setState(() => _visit = visit);
  }

  @override
  Widget build(BuildContext context) => Obx(() {
        final visit = _visit;
        if (_user.isEmpty || visit == null) return const SizedBox.shrink();
        final text = qrdLastVisitText(visit, DateTime.now());
        return Padding(
          padding: const EdgeInsets.only(
              left: 20, right: QrdTokens.space12, top: QrdTokens.space8),
          child: Row(children: [
            Expanded(
              child: Tooltip(
                message: text,
                waitDuration: QrdTokens.tooltipWait,
                excludeFromSemantics: true,
                child: Text(text,
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                        fontSize: QrdTokens.textNote,
                        color: Theme.of(context).textTheme.bodySmall?.color)),
              ),
            ),
            TextButton(
              onPressed: () =>
                  showAccessRecordsDialog(deviceId: widget.selfId()),
              child: Row(mainAxisSize: MainAxisSize.min, children: [
                Text(translate('qrd_access_records'),
                    style: const TextStyle(fontSize: QrdTokens.textNote)),
                const Icon(Icons.chevron_right, size: 14),
              ]),
            ),
          ]),
        );
      });
}
