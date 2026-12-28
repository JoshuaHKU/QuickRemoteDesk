// The Home page.
//
// Banners on top, then this device (name, ID, one-time password) beside the
// connect box, then the three most recent connections.

import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/common/formatter/id_formatter.dart';
import 'package:flutter_hbb/common/widgets/qrd_features.dart';
import 'package:flutter_hbb/common/widgets/qrd_power.dart';
import 'package:flutter_hbb/common/widgets/qrd_power_progress.dart';
import 'package:flutter_hbb/desktop/pages/connection_page.dart';
import 'package:flutter_hbb/desktop/pages/home/last_visit.dart';
import 'package:flutter_hbb/desktop/pages/home/my_devices_view.dart';
import 'package:flutter_hbb/desktop/pages/home/nav_rail.dart';
import 'package:flutter_hbb/desktop/pages/home/online_state.dart';
import 'package:flutter_hbb/models/peer_model.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:flutter_hbb/models/server_peers_model.dart';
import 'package:get/get.dart';
import 'package:provider/provider.dart';
import 'package:window_manager/window_manager.dart';

/// The "Home" page of the main window (see the file comment for its layout).
class HomeView extends StatefulWidget {
  /// Update banner, help cards and the like; built by the home page, which
  /// owns their state.
  final Widget banners;

  /// This device: name, ID and password boards.
  final Widget localCard;

  /// Whether the window can be seen.
  final ValueListenable<bool> seen;

  const HomeView(
      {Key? key,
      required this.banners,
      required this.localCard,
      required this.seen})
      : super(key: key);

  @override
  State<HomeView> createState() => _HomeViewState();
}

class _HomeViewState extends State<HomeView> with WindowListener {
  @override
  void initState() {
    super.initState();
    platformFFI.registerEventHandler(_kOnlines, _kHandler, (evt) async {
      _answers.take(evt, DateTime.now());
      if (mounted) setState(() {});
    }, replace: true);
    gFFI.recentPeersModel.addListener(_recentChanged);
    windowManager.addListener(this);
    _navSub = qrdNav.listen((_) => _ask());
    _askTimer = Timer.periodic(kQrdHomeAskEvery, (_) => _ask());
    bind.mainLoadRecentPeers();
  }

  @override
  void dispose() {
    _askTimer?.cancel();
    _navSub?.cancel();
    windowManager.removeListener(this);
    gFFI.recentPeersModel.removeListener(_recentChanged);
    platformFFI.unregisterEventHandler(_kOnlines, _kHandler);
    super.dispose();
  }

  // ------------------------------------------------------- online or not

  static const _kOnlines = 'callback_query_onlines';
  static const _kHandler = 'home-view';
  final _answers = QrdOnlineAnswers();
  Timer? _askTimer;
  StreamSubscription? _navSub;
  Set<String> _asked = {};
  DateTime? _askedAt;

  List<Peer> get _shown => gFFI.recentPeersModel.peers.take(3).toList();

  @override
  void onWindowRestore() => _ask();

  /// Focus comes and goes, so not each time.
  @override
  void onWindowFocus() {
    final last = _askedAt;
    if (last == null ||
        DateTime.now().difference(last) > const Duration(seconds: 5)) {
      _ask();
    }
  }

  void _recentChanged() {
    if (_shown.any((p) => !_asked.contains(p.id))) _ask();
  }

  /// Asks for the devices shown, but not while nobody can see them.
  Future<void> _ask() async {
    final ids = _shown.map((p) => p.id).toList();
    if (ids.isEmpty || qrdNav.value != QrdNav.home) return;
    _asked = ids.toSet();
    try {
      if (!await windowManager.isVisible() ||
          await windowManager.isMinimized()) {
        _asked = {};
        return;
      }
    } catch (_) {
      // No window to ask about: the query is cheap.
    }
    _askedAt = DateTime.now();
    try {
      await bind.queryOnlines(ids: ids);
    } catch (e) {
      debugPrint('online states: $e');
    }
    // Also shows that an old answer no longer counts.
    if (mounted) setState(() {});
  }

  Widget _row(Peer p) {
    final own =
        gFFI.serverPeersModel.peers.firstWhereOrNull((x) => x.id == p.id);
    return QrdRecentRow(
        peer: p,
        online: _answers.of(p.id, DateTime.now(), roster: own?.online),
        own: gFFI.userModel.userName.value.isEmpty ? null : own);
  }

  static String _selfId() {
    final c = gFFI.serverModel.serverId;
    // Until the ID is there, the field holds words that say so.
    if (c is! IDTextEditingController ||
        c.text == translate('Generating ...')) {
      return '';
    }
    return c.id;
  }

  @override
  Widget build(BuildContext context) {
    final outgoingOnly = bind.isOutgoingOnly();
    return SingleChildScrollView(
      padding: const EdgeInsets.fromLTRB(20, 14, 20, 20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          widget.banners,
          Wrap(
            spacing: 16,
            runSpacing: 16,
            crossAxisAlignment: WrapCrossAlignment.start,
            children: [
              if (!outgoingOnly)
                _card(
                    context,
                    translate('qrd_home_this_device'),
                    SizedBox(
                        width: 300,
                        child: Column(
                            mainAxisSize: MainAxisSize.min,
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              widget.localCard,
                              QrdLastVisitLine(
                                  selfId: _selfId,
                                  idChanged: gFFI.serverModel.serverId,
                                  seen: widget.seen),
                            ]))),
              _card(context, null, const ConnectionPage(compact: true),
                  pad: false),
            ],
          ),
          const SizedBox(height: 20),
          _recent(context),
        ],
      ),
    );
  }

  Widget _card(BuildContext context, String? title, Widget child,
          {bool pad = true}) =>
      Container(
        padding: pad
            ? const EdgeInsets.fromLTRB(4, 12, 8, 12)
            : const EdgeInsets.all(0),
        decoration: BoxDecoration(
          color: Theme.of(context).cardColor,
          border: Border.all(color: Theme.of(context).dividerColor),
          borderRadius: BorderRadius.circular(QrdTokens.radiusCard),
        ),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            if (title != null)
              Text(title,
                      style: const TextStyle(
                          fontSize: QrdTokens.textHeading,
                          fontWeight: FontWeight.w600))
                  .marginOnly(left: 20, bottom: 4),
            child,
          ],
        ),
      );

  Widget _recent(BuildContext context) {
    return MultiProvider(
      providers: [
        ChangeNotifierProvider.value(value: gFFI.recentPeersModel),
        ChangeNotifierProvider.value(value: gFFI.serverPeersModel),
      ],
      child: Consumer2<Peers, ServerPeersModel>(builder: (context, _, __, ___) {
        final list = _shown;
        if (list.isEmpty) return const SizedBox.shrink();
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(children: [
              Text(translate('qrd_home_recent'),
                  style: const TextStyle(
                      fontSize: QrdTokens.textHeading,
                      fontWeight: FontWeight.w600)),
              const Spacer(),
              TextButton(
                  onPressed: () => qrdSelectNav(QrdNav.recent),
                  child: Text(translate('qrd_home_see_all'))),
            ]),
            ...list.map(_row),
          ],
        );
      }),
    );
  }
}

/// A recent connection on the home page. [online] null: unknown, which is not
/// called offline; connecting is possible either way.
class QrdRecentRow extends StatelessWidget {
  final Peer peer;
  final bool? online;

  /// This device in the list of the account; null when it is not in it, or nobody is signed in.
  final ServerPeer? own;
  const QrdRecentRow(
      {Key? key, required this.peer, required this.online, this.own})
      : super(key: key);

  @override
  Widget build(BuildContext context) {
    final p = peer;
    final name = p.alias.isNotEmpty
        ? p.alias
        : (p.hostname.isNotEmpty ? p.hostname : formatID(p.id));
    final own = this.own;
    final wake = online == false && own != null && qrdWakeable(own);
    final ago = online == false && own != null ? qrdAgo(own.lastRegMs) : '';
    final state = ago.isEmpty
        ? translate(qrdOnlineKey(online))
        : translate('qrd_online_ago').replaceAll('{ago}', ago);
    void go() =>
        wake ? showRemoteWakeDialog(p.id, name) : connect(context, p.id);
    return Container(
      margin: const EdgeInsets.only(bottom: QrdTokens.space8),
      padding: const EdgeInsets.symmetric(
          horizontal: QrdTokens.space12, vertical: QrdTokens.space8),
      decoration: BoxDecoration(
        color: Theme.of(context).cardColor,
        border: Border.all(color: Theme.of(context).dividerColor),
        borderRadius: BorderRadius.circular(QrdTokens.radiusRow),
      ),
      child: Column(mainAxisSize: MainAxisSize.min, children: [
        _line(context, name, state, wake, go),
        // The menu restarts and shuts down here too, so "Cancel" has to be here.
        // 这里的菜单也能重启和关机，所以这里也要有“取消”。
        if (own != null)
          QrdPowerProgress(model: qrdPower, id: p.id, card: true),
      ]),
    );
  }

  Widget _line(BuildContext context, String name, String state, bool wake,
          VoidCallback go) =>
      Row(children: [
        Icon(qrdPlatformIcon(peer.platform), size: 18),
        const SizedBox(width: QrdTokens.space8),
        QrdOnlineDot(online),
        Expanded(
          child: Text.rich(
            TextSpan(children: [
              TextSpan(
                  text: name,
                  style: const TextStyle(fontWeight: FontWeight.w500)),
              TextSpan(
                  text: '   ${formatID(peer.id)}   $state',
                  style: TextStyle(
                      fontSize: QrdTokens.textNote,
                      color: Theme.of(context).textTheme.bodySmall?.color)),
            ]),
            overflow: TextOverflow.ellipsis,
          ),
        ),
        qrdSay(
          wake ? 'qrd_say_wake' : 'qrd_say_connect',
          name,
          go,
          SizedBox(
            height: QrdTokens.iconButton,
            child: OutlinedButton(
              onPressed: go,
              child: Text(translate(wake ? 'qrd_wake' : 'Connect'),
                  style: const TextStyle(fontSize: QrdTokens.textNote)),
            ),
          ),
        ),
        const SizedBox(width: QrdTokens.space4),
        QrdDeviceMenuButton(
            peer: _forMenu(name), compact: true, own: own != null),
      ]);

  /// For the menu, which is made for devices of the account. The state is the one shown here:
  /// the account's list is older. Unknown is not offline, so connecting stays possible.
  ServerPeer _forMenu(String name) => ServerPeer(
      id: peer.id,
      online: online != false,
      ip: own?.ip ?? '',
      lastRegMs: own?.lastRegMs ?? -1,
      hostname: own?.hostname ?? peer.hostname,
      platform: own?.platform ?? peer.platform,
      name: own == null ? name : own!.name,
      build: own?.build ?? 0,
      macs: own?.macs ?? const [],
      subnets: own?.subnets ?? const [],
      wakeable: own?.wakeable ?? false,
      alias: own?.alias ?? peer.alias);
}
