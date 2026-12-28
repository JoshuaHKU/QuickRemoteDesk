// Whether a device is online: the dot next to its name, and the states behind
// the recent connections on the home page.

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';

/// How often the home page asks for the state of its devices.
const kQrdHomeAskEvery = Duration(seconds: 30);

/// An answer older than this says nothing any more: two rounds were missed.
const kQrdOnlineStale = Duration(seconds: 75);

/// Green online, grey offline, hollow when nobody knows ([online] null).
class QrdOnlineDot extends StatelessWidget {
  final bool? online;
  const QrdOnlineDot(this.online, {Key? key}) : super(key: key);

  @override
  Widget build(BuildContext context) {
    const grey = QrdTokens.offline;
    return Container(
      width: 8,
      height: 8,
      margin: const EdgeInsets.only(right: 7),
      decoration: BoxDecoration(
          shape: BoxShape.circle,
          color: switch (online) {
            true => QrdTokens.online,
            false => grey,
            null => null,
          },
          border: online == null ? Border.all(color: grey, width: 1.5) : null),
    );
  }
}

/// Translation key of a state.
String qrdOnlineKey(bool? online) => switch (online) {
      true => 'Online',
      false => 'Offline',
      null => 'qrd_status_unknown',
    };

/// The answers to the online query, and when they came.
class QrdOnlineAnswers {
  final _at = <String, (bool, DateTime)>{};
  bool _failed = false;

  /// Takes a `callback_query_onlines` event. `failed` says that the server
  /// could not be asked; its "offline" is a guess then, and what we knew stays
  /// until it is too old.
  void take(Map<String, dynamic> evt, DateTime now) {
    _failed = evt['failed'] == 'Y';
    if (_failed) return;
    for (final (key, online) in const [
      ('onlines', true),
      ('offlines', false)
    ]) {
      for (final id in '${evt[key] ?? ''}'.split(',')) {
        if (id.isNotEmpty) _at[id] = (online, now);
      }
    }
  }

  /// The state of [id], null when unknown. [roster]: what the account's device
  /// list says, null when it is not there. That list is only read every ten
  /// minutes, so it just fills in until there is an answer.
  bool? of(String id, DateTime now, {required bool? roster}) {
    final a = _at[id];
    if (a != null) return now.difference(a.$2) < kQrdOnlineStale ? a.$1 : null;
    return _failed ? null : roster;
  }
}
