// What tests of the main window's pages share: a bridge that answers nothing in particular,
// and the global model on top of it.
import 'dart:async';

import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/generated_bridge.dart';
import 'package:flutter_hbb/models/platform_model.dart';

/// Texts stay keys, but for those in [texts]. Override [common] for more.
class QrdFakeBind implements RustdeskImpl {
  final Map<String, String> texts;
  QrdFakeBind([this.texts = const {}]);

  /// The answer to `mainGetCommon`. The account's devices never come: see `debugSetPeers`.
  Future<String> common(String key) =>
      key == 'server-peers' ? Completer<String>().future : Future.value('{}');

  /// Local options.
  final local = <String, String>{};

  @override
  dynamic noSuchMethod(Invocation i) {
    final a = i.namedArguments;
    switch (i.memberName) {
      case #translate:
        return texts[a[#name]] ?? a[#name];
      case #mainGetCommon:
        return common(a[#key]);
      case #mainGetLocalOption:
        return local[a[#key]] ?? '';
      case #mainGetCommonSync:
      case #getLocalFlutterOption:
      case #mainGetPeerOptionSync:
      case #mainGetOptionSync:
      case #mainGetBuildinOption:
        return '';
      case #isDisableAb:
      case #isDisableAccount:
      case #isDisableGroupPanel:
      case #isIncomingOnly:
      case #isOutgoingOnly:
        return false;
    }
    return super.noSuchMethod(i);
  }
}

class _NoTimer implements Timer {
  @override
  bool get isActive => false;
  @override
  int get tick => 0;
  @override
  void cancel() {}
}

/// Runs [make] without timers: those of a new model would ask the core for ever.
T qrdWithoutTimers<T>(T Function() make) => runZoned(make,
    zoneSpecification: ZoneSpecification(
        createTimer: (_, __, ___, ____, _____) => _NoTimer(),
        createPeriodicTimer: (_, __, ___, ____, _____) => _NoTimer()));

/// Makes `gFFI`.
void qrdFakeGlobalFFI() {
  platformFFI.ffiBind = QrdFakeBind();
  qrdWithoutTimers(() {
    initGlobalFFI();
    // Started here, once and for all, instead of by a page.
    gFFI.serverPeersModel.ensureAutoRefresh();
  });
}
