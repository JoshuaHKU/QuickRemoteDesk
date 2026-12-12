// The Home page.
//
// Banners on top, then this device (name, ID, one-time password) beside the
// connect box, then the three most recent connections.

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/common/formatter/id_formatter.dart';
import 'package:flutter_hbb/desktop/pages/connection_page.dart';
import 'package:flutter_hbb/desktop/pages/home/my_devices_view.dart';
import 'package:flutter_hbb/desktop/pages/home/nav_rail.dart';
import 'package:flutter_hbb/models/peer_model.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:get/get.dart';
import 'package:provider/provider.dart';

/// The "Home" page of the main window (see the file comment for its layout).
class HomeView extends StatefulWidget {
  /// Update banner, help cards and the like; built by the home page, which
  /// owns their state.
  final Widget banners;

  /// This device: name, ID and password boards.
  final Widget localCard;

  const HomeView({Key? key, required this.banners, required this.localCard})
      : super(key: key);

  @override
  State<HomeView> createState() => _HomeViewState();
}

class _HomeViewState extends State<HomeView> {
  @override
  void initState() {
    super.initState();
    bind.mainLoadRecentPeers();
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
                _card(context, translate('qrd_home_this_device'),
                    SizedBox(width: 300, child: widget.localCard)),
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
          borderRadius: BorderRadius.circular(13),
        ),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            if (title != null)
              Text(title,
                      style: const TextStyle(
                          fontSize: 13, fontWeight: FontWeight.w600))
                  .marginOnly(left: 20, bottom: 4),
            child,
          ],
        ),
      );

  Widget _recent(BuildContext context) {
    return ChangeNotifierProvider.value(
      value: gFFI.recentPeersModel,
      child: Consumer<Peers>(builder: (context, model, _) {
        final list = model.peers.take(3).toList();
        if (list.isEmpty) return const SizedBox.shrink();
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(children: [
              Text(translate('qrd_home_recent'),
                  style: const TextStyle(
                      fontSize: 13, fontWeight: FontWeight.w600)),
              const Spacer(),
              TextButton(
                  onPressed: () => qrdSelectNav(QrdNav.recent),
                  child: Text(translate('qrd_home_see_all'))),
            ]),
            ...list.map((p) => _recentRow(context, p)),
          ],
        );
      }),
    );
  }

  Widget _recentRow(BuildContext context, Peer p) {
    final name = p.alias.isNotEmpty
        ? p.alias
        : (p.hostname.isNotEmpty ? p.hostname : formatID(p.id));
    return Container(
      margin: const EdgeInsets.only(bottom: 6),
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
      decoration: BoxDecoration(
        color: Theme.of(context).cardColor,
        border: Border.all(color: Theme.of(context).dividerColor),
        borderRadius: BorderRadius.circular(9),
      ),
      child: Row(children: [
        Icon(qrdPlatformIcon(p.platform), size: 18),
        const SizedBox(width: 10),
        Expanded(
          child: Text.rich(
            TextSpan(children: [
              TextSpan(
                  text: name,
                  style: const TextStyle(fontWeight: FontWeight.w500)),
              TextSpan(
                  text: '   ${formatID(p.id)}',
                  style: TextStyle(
                      fontSize: 12,
                      color: Theme.of(context).textTheme.bodySmall?.color)),
            ]),
            overflow: TextOverflow.ellipsis,
          ),
        ),
        SizedBox(
          height: 28,
          child: OutlinedButton(
            onPressed: () => connect(context, p.id),
            child: Text(translate('Connect'),
                style: const TextStyle(fontSize: 12)),
          ),
        ),
      ]),
    );
  }
}
