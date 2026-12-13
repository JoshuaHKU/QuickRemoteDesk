// The main window's left navigation.
//
// Home / My devices / Recent / Favorites / LAN, then Settings (opened as its
// own tab, as before). At the bottom: who is signed in and which server.

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/common/widgets/login.dart';
import 'package:flutter_hbb/common/widgets/qrd_features.dart';
import 'package:flutter_hbb/common/widgets/qrd_lan.dart';
import 'package:flutter_hbb/common/widgets/qrd_server_setup.dart';
import 'package:flutter_hbb/consts.dart';
import 'package:flutter_hbb/desktop/pages/desktop_tab_page.dart';
import 'package:flutter_hbb/models/peer_tab_model.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:get/get.dart';

/// The main window's pages, in rail order (Settings is a separate tab).
enum QrdNav { home, devices, recent, favorites, lan }

/// The selected page. Set by the rail, read by the home page's IndexedStack.
final Rx<QrdNav> qrdNav = QrdNav.home.obs;

/// QRDesk 1.0 b24: where the rail's update entry sits, so the home page can
/// draw it again above the remote-control mask (the rail is on every page).
final LayerLink qrdUpdatePillLink = LayerLink();

/// The peer-tab index behind the recent / favorites / LAN pages.
int? qrdNavPeerTab(QrdNav n) => switch (n) {
      QrdNav.recent => PeerTabIndex.recent.index,
      QrdNav.favorites => PeerTabIndex.fav.index,
      QrdNav.lan => PeerTabIndex.lan.index,
      _ => null,
    };

/// Shows page [n]. For the recent / favorites / LAN pages this also switches
/// (and remembers) the peer tab behind them; "My devices" re-reads the
/// roster quietly.
void qrdSelectNav(QrdNav n) {
  final t = qrdNavPeerTab(n);
  if (t != null && gFFI.peerTabModel.currentTab != t) {
    gFFI.peerTabModel.setCurrentTab(t);
    // Same key as before the rail: the last peer tab is remembered.
    bind.setLocalFlutterOption(k: kOptionPeerTabIndex, v: t.toString());
  }
  if (n == QrdNav.devices) gFFI.serverPeersModel.pull(quiet: true);
  qrdNav.value = n;
}

bool _navTouched = false;

/// Default page: signed in = My devices, otherwise Home. The account
/// may finish loading after the window shows: switch then, unless the user
/// has already picked a page.
void qrdSelectDefaultNav() {
  final signedIn = gFFI.userModel.userName.value.isNotEmpty;
  // Doc 30 (b50): LAN mode opens on the LAN page.
  final lanMode = qrdRefreshLanMode();
  qrdSelectNav(qrdDefaultNavFor(lanMode: lanMode, signedIn: signedIn));
  if (!signedIn && !lanMode) {
    once(gFFI.userModel.userName, (String v) {
      if (!_navTouched &&
          v.isNotEmpty &&
          qrdNav.value == QrdNav.home &&
          !qrdLanMode.value) {
        qrdSelectNav(QrdNav.devices);
      }
    });
  }
}

/// The left navigation rail: page entries, the update entry, then the
/// signed-in account and server at the bottom.
class QrdNavRail extends StatelessWidget {
  const QrdNavRail({Key? key}) : super(key: key);

  static const double width = 178;

  @override
  Widget build(BuildContext context) {
    final lanEnabled = !isWeb &&
        bind.mainGetLocalOption(key: "disable-discovery-panel") != "Y";
    return Obx(() => _build(context, lanEnabled, qrdLanMode.value));
  }

  Widget _build(BuildContext context, bool lanPanel, bool lanMode) {
    final navs = qrdVisibleNavs(lanMode: lanMode, lanPanel: lanPanel);
    return Container(
      width: width,
      color: Theme.of(context).colorScheme.surfaceContainerLow,
      padding: const EdgeInsets.fromLTRB(10, 14, 10, 10),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(children: [
            SizedBox(width: 24, height: 24, child: loadIcon(24)),
            const SizedBox(width: 8),
            Text(appName,
                style:
                    const TextStyle(fontWeight: FontWeight.w700, fontSize: 15)),
          ]).paddingOnly(left: 8, bottom: 14),
          _item(context, QrdNav.home, Icons.home_outlined, Icons.home,
              'qrd_nav_home'),
          if (navs.contains(QrdNav.devices))
            _item(context, QrdNav.devices, Icons.devices_outlined,
                Icons.devices, 'qrd_nav_devices'),
          _item(context, QrdNav.recent, Icons.history, Icons.history,
              'Recent sessions'),
          _item(context, QrdNav.favorites, Icons.star_outline, Icons.star,
              'Favorites'),
          if (navs.contains(QrdNav.lan))
            _item(context, QrdNav.lan, Icons.lan_outlined, Icons.lan,
                'qrd_nav_lan'),
          const SizedBox(height: 4),
          _button(context, Icons.settings_outlined, 'Settings',
              () => DesktopTabPage.onAddSetting()),
          const Spacer(),
          // Updates come from the server: none in LAN mode.
          if (qrdShowServerUi(lanMode: lanMode))
            CompositedTransformTarget(
              link: qrdUpdatePillLink,
              child: const QrdUpdatePill(),
            ),
          const Divider(height: 1),
          const _AccountBox(),
        ],
      ),
    );
  }

  Widget _item(BuildContext context, QrdNav n, IconData icon, IconData on,
      String label) {
    return Obx(() {
      final selected = qrdNav.value == n;
      return _row(
        context,
        selected ? on : icon,
        label,
        () {
          _navTouched = true;
          qrdSelectNav(n);
        },
        selected: selected,
      );
    });
  }

  Widget _button(
          BuildContext context, IconData icon, String label, VoidCallback f) =>
      _row(context, icon, label, f);

  Widget _row(
      BuildContext context, IconData icon, String label, VoidCallback onTap,
      {bool selected = false}) {
    final fg = selected
        ? MyTheme.tintText(context)
        : Theme.of(context).textTheme.bodyMedium?.color;
    return Padding(
      padding: const EdgeInsets.only(bottom: 2),
      child: Material(
        color: selected ? MyTheme.tint(context) : Colors.transparent,
        borderRadius: BorderRadius.circular(8),
        child: InkWell(
          borderRadius: BorderRadius.circular(8),
          onTap: onTap,
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
            child: Row(children: [
              Icon(icon,
                  size: 18,
                  color: selected
                      ? MyTheme.accentFg(context)
                      : Colors.grey.shade500),
              const SizedBox(width: 10),
              Expanded(
                child: Text(translate(label),
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                        color: fg,
                        fontWeight:
                            selected ? FontWeight.w600 : FontWeight.normal)),
              ),
            ]),
          ),
        ),
      ),
    );
  }
}

/// "zhangsan · rd.example.com", or "Not signed in · Sign in".
class _AccountBox extends StatefulWidget {
  const _AccountBox();

  @override
  State<_AccountBox> createState() => _AccountBoxState();
}

class _AccountBoxState extends State<_AccountBox> {
  String _server = '';
  Worker? _serverWorker;

  @override
  void initState() {
    super.initState();
    _load();
    // 29d [12]: refresh after the wizard / settings save a server, instead
    // of calling FFI on every build.
    _serverWorker = ever(qrdServerConfigRev, (_) => _load());
  }

  @override
  void dispose() {
    _serverWorker?.dispose();
    super.dispose();
  }

  Future<void> _load() async {
    final s = await bind.mainGetOption(key: 'custom-rendezvous-server');
    final host = s.split(':').first;
    if (mounted && host != _server) setState(() => _server = host);
  }

  @override
  Widget build(BuildContext context) {
    final small = TextStyle(
        fontSize: 12, color: Theme.of(context).textTheme.bodySmall?.color);
    return Padding(
      padding: const EdgeInsets.fromLTRB(8, 10, 4, 0),
      child: Obx(() {
        final user = gFFI.userModel.userName.value;
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            if (user.isNotEmpty)
              Text(gFFI.userModel.displayNameOrUserName,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                      fontWeight: FontWeight.w600, fontSize: 13))
            else if (!bind.isDisableAccount() &&
                qrdShowServerUi(lanMode: qrdLanMode.value))
              InkWell(
                onTap: () => loginDialog(),
                child: Text(
                    '${translate('qrd_not_signed_in')} · ${translate('Login')}',
                    style: TextStyle(
                        fontSize: 13,
                        color: MyTheme.accentFg(context),
                        decoration: TextDecoration.underline)),
              ),
            Text(
                _server.isEmpty
                    ? qrdNoServerStatus()
                    : _server,
                overflow: TextOverflow.ellipsis,
                style: small),
          ],
        );
      }),
    );
  }
}
