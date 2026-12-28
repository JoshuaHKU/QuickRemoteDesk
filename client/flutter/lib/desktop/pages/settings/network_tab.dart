part of 'settings_page.dart';

class _Network extends StatefulWidget {
  const _Network({Key? key}) : super(key: key);

  @override
  State<_Network> createState() => _NetworkState();
}

class _NetworkState extends State<_Network>
    with AutomaticKeepAliveClientMixin, _FollowsOptions {
  @override
  bool get wantKeepAlive => true;
  bool locked = !isWeb && bind.mainIsInstalled();

  final scrollController = ScrollController();

  @override
  Widget build(BuildContext context) {
    super.build(context);
    return ListView(controller: scrollController, children: [
      _lock(locked, 'Unlock Network Settings', () {
        locked = false;
        setState(() => {});
      }),
      preventMouseKeyBuilder(
        block: locked,
        child: Column(children: [
          network(context),
        ]),
      ),
    ]).marginOnly(bottom: _kListViewBottomMargin);
  }

  Widget network(BuildContext context) {
    final hideServer =
        bind.mainGetBuildinOption(key: kOptionHideServerSetting) == 'Y';
    final hideProxy =
        isWeb || bind.mainGetBuildinOption(key: kOptionHideProxySetting) == 'Y';
    final webSocketRow = qrdWebSocketRow(
        isWeb: isWeb,
        hideOption: bind.mainGetBuildinOption(key: kOptionHideWebSocketSetting),
        on: mainGetBoolOptionSync(kOptionAllowWebSocket));
    final hideWebSocket = webSocketRow == QrdWebSocketRow.hidden;

    if (hideServer && hideProxy && hideWebSocket) {
      return Offstage();
    }

    // Helper function to create network setting ListTiles
    Widget listTile({
      required IconData icon,
      required String title,
      VoidCallback? onTap,
      Widget? trailing,
      bool showTooltip = false,
      String tooltipMessage = '',
    }) {
      final titleWidget = showTooltip
          ? Row(
              children: [
                Tooltip(
                  waitDuration: Duration(milliseconds: 1000),
                  message: translate(tooltipMessage),
                  child: Row(
                    children: [
                      Text(
                        translate(title),
                        style: TextStyle(fontSize: _kContentFontSize),
                      ),
                      SizedBox(width: 5),
                      Icon(
                        Icons.help_outline,
                        size: 14,
                        color: Theme.of(context)
                            .textTheme
                            .titleLarge
                            ?.color
                            ?.withOpacity(0.7),
                      ),
                    ],
                  ),
                ),
              ],
            )
          : Text(
              translate(title),
              style: TextStyle(fontSize: _kContentFontSize),
            );

      return ListTile(
        leading: Icon(icon, color: _accentColor),
        title: titleWidget,
        enabled: !locked,
        onTap: onTap,
        trailing: trailing,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(10),
        ),
        contentPadding: EdgeInsets.symmetric(horizontal: 16),
        minLeadingWidth: 0,
        horizontalTitleGap: 10,
      );
    }

    Widget switchWidget(IconData icon, String title, String tooltipMessage,
            String optionKey) =>
        listTile(
          icon: icon,
          title: title,
          showTooltip: true,
          tooltipMessage: tooltipMessage,
          trailing: Switch(
            value: mainGetBoolOptionSync(optionKey),
            onChanged: locked || isOptionFixed(optionKey)
                ? null
                : (value) {
                    mainSetBoolOption(optionKey, value);
                    setState(() {});
                  },
          ),
        );

    // Options of the controlling side live in the local config.
    Widget localSwitch(IconData icon, String title, String optionKey) =>
        listTile(
          icon: icon,
          title: title,
          trailing: Switch(
            value: mainGetLocalBoolOptionSync(optionKey),
            onChanged: isOptionFixed(optionKey)
                ? null
                : (value) {
                    mainSetLocalBoolOption(optionKey, value);
                    setState(() {});
                  },
          ),
        );

    final outgoingOnly = bind.isOutgoingOnly();

    final divider = const Divider(height: 1, indent: 16, endIndent: 16);
    final pathPrefer = bind.mainGetOptionSync(key: kOptionQrdPathPrefer);
    return Column(children: [
      // Doc 30 (b50): LAN mode switch.
      if (!isWeb && !hideServer)
        _QrdLanModeCard(onChanged: () => setState(() {})),
      _Card(
        title: 'Network',
        children: [
          Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              if (!hideServer)
                listTile(
                  icon: Icons.dns_outlined,
                  title: 'ID/Relay Server',
                  onTap: () => showServerSettings(gFFI.dialogManager, setState),
                ),
              if (!hideServer) divider,
              if (!hideServer && !isWeb)
                listTile(
                  icon: Icons.fact_check_outlined,
                  title: 'qrd_test_connection',
                  onTap: () => showQrdServerTestDialog(),
                ),
              if (!hideProxy && !hideServer) divider,
              if (!hideProxy)
                listTile(
                  icon: Icons.network_ping_outlined,
                  title: 'Socks5/Http(s) Proxy',
                  onTap: changeSocks5Proxy,
                ),
            ],
          ),
        ],
      ),
      // Paths, hole punching and IPv6 P2P need the server.
      if (!isWeb && qrdShowServerUi(lanMode: qrdLanMode.value))
        _Card(
          title: 'qrd_settings_network_advanced',
          children: [
            Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                if (!outgoingOnly)
                  listTile(
                    icon: Icons.alt_route_outlined,
                    title: 'qrd_path_prefer',
                    showTooltip: true,
                    tooltipMessage: 'qrd_path_prefer_tip',
                    trailing: DropdownButton<String>(
                      value: ['relay', 'private'].contains(pathPrefer)
                          ? pathPrefer
                          : 'auto',
                      underline: const SizedBox.shrink(),
                      onChanged: locked || isOptionFixed(kOptionQrdPathPrefer)
                          ? null
                          : (v) async {
                              await bind.mainSetOption(
                                  key: kOptionQrdPathPrefer,
                                  value: v == 'auto' ? '' : (v ?? ''));
                              setState(() {});
                            },
                      items: [
                        for (final v in ['auto', 'private', 'relay'])
                          DropdownMenuItem(
                              value: v,
                              child: Text(translate('qrd_path_prefer_$v'))),
                      ],
                    ),
                  ),
                if (!outgoingOnly) divider,
                if (webSocketRow == QrdWebSocketRow.notice)
                  QrdWebSocketNotice(
                    text: translate('qrd_ws_on_notice'),
                    buttonText: translate('Disable'),
                    onTurnOff: locked || isOptionFixed(kOptionAllowWebSocket)
                        ? null
                        : () async {
                            await mainSetBoolOption(
                                kOptionAllowWebSocket, false);
                            setState(() {});
                          },
                  ),
                if (webSocketRow == QrdWebSocketRow.toggle)
                  switchWidget(Icons.web_asset_outlined, 'Use WebSocket',
                      'qrd_websocket_tip', kOptionAllowWebSocket),
                if (!hideWebSocket) divider,
                if (!outgoingOnly)
                  listTile(
                    icon: Icons.lan_outlined,
                    title: 'Disable UDP',
                    showTooltip: true,
                    tooltipMessage: 'qrd_disable_udp_tip',
                    trailing: Switch(
                      value:
                          bind.mainGetOptionSync(key: kOptionDisableUdp) == 'Y',
                      onChanged: locked || isOptionFixed(kOptionDisableUdp)
                          ? null
                          : (value) async {
                              await bind.mainSetOption(
                                  key: kOptionDisableUdp,
                                  value: value ? 'Y' : 'N');
                              setState(() {});
                            },
                    ),
                  ),
                if (!outgoingOnly) divider,
                if (!bind.isIncomingOnly()) ...[
                  localSwitch(Icons.swap_horiz_outlined,
                      'Enable UDP hole punching', kOptionEnableUdpPunch),
                  divider,
                  localSwitch(Icons.language_outlined,
                      'Enable IPv6 P2P connection', kOptionEnableIpv6Punch),
                  divider,
                ],
                listTile(
                  icon: Icons.router_outlined,
                  title: 'qrd_port_map',
                  showTooltip: true,
                  tooltipMessage: 'qrd_port_map_tip',
                  trailing: Switch(
                    value:
                        bind.mainGetOptionSync(key: kOptionQrdPortMap) == 'Y',
                    onChanged: locked || isOptionFixed(kOptionQrdPortMap)
                        ? null
                        : (value) async {
                            await bind.mainSetOption(
                                key: kOptionQrdPortMap,
                                value: value ? 'Y' : '');
                            setState(() {});
                          },
                  ),
                ),
                divider,
                listTile(
                  icon: Icons.settings_ethernet_outlined,
                  title: 'qrd_udp_ports',
                  showTooltip: true,
                  tooltipMessage: 'qrd_udp_ports_tip',
                  trailing: Text(
                      bind.mainGetOptionSync(key: kOptionQrdUdpPorts),
                      style: const TextStyle(fontSize: _kContentFontSize)),
                  onTap: locked || isOptionFixed(kOptionQrdUdpPorts)
                      ? null
                      : () => _qrdEditUdpPorts(() => setState(() {})),
                ),
                divider,
                switchWidget(
                    Icons.no_encryption_outlined,
                    'Allow insecure TLS fallback',
                    'allow-insecure-tls-fallback-tip',
                    kOptionAllowInsecureTLSFallback),
              ],
            ),
          ],
        ),
    ]);
  }
}

//#region dialogs

/// Whether [s] is a port or a range `qrd_port_map::parse_ports` accepts.
bool qrdUdpPortsValid(String s) {
  final m = RegExp(r'^(\d{4,5})(?:\s*-\s*(\d{4,5}))?$').firstMatch(s.trim());
  if (m == null) return false;
  final a = int.parse(m[1]!);
  final b = int.parse(m[2] ?? m[1]!);
  return a >= 1024 && a <= b && b <= 65535 && b - a < 64;
}

/// Edits the UDP ports forwarded to this device; empty turns them off.
void _qrdEditUdpPorts(VoidCallback onChanged) {
  final controller = TextEditingController(
      text: bind.mainGetOptionSync(key: kOptionQrdUdpPorts));
  String? error;
  gFFI.dialogManager.show((setState, close, context) {
    submit() async {
      final v = controller.text.trim();
      if (v.isNotEmpty && !qrdUdpPortsValid(v)) {
        setState(() => error = translate('qrd_udp_ports_bad'));
        return;
      }
      await bind.mainSetOption(key: kOptionQrdUdpPorts, value: v);
      onChanged();
      close();
    }

    return CustomAlertDialog(
      title: Text(translate('qrd_udp_ports')),
      content: ConstrainedBox(
        constraints: const BoxConstraints(minWidth: 400, maxWidth: 500),
        child: TextField(
          controller: controller,
          autofocus: true,
          decoration: InputDecoration(
            hintText: '41130-41133',
            helperText: translate('qrd_udp_ports_tip'),
            helperMaxLines: 4,
            errorText: error,
            errorMaxLines: 3,
          ),
        ).workaroundFreezeLinuxMint(),
      ),
      actions: [
        dialogButton('Cancel', onPressed: close, isOutline: true),
        dialogButton('OK', onPressed: submit),
      ],
      onSubmit: submit,
      onCancel: close,
    );
  });
}

void changeSocks5Proxy() async {
  var socks = await bind.mainGetSocks();

  String proxy = '';
  String proxyMsg = '';
  String username = '';
  String password = '';
  if (socks.length == 3) {
    proxy = socks[0];
    username = socks[1];
    password = socks[2];
  }
  var proxyController = TextEditingController(text: proxy);
  var userController = TextEditingController(text: username);
  var pwdController = TextEditingController(text: password);
  RxBool obscure = true.obs;

  // proxy settings
  // The following option is a not real key, it is just used for custom client advanced settings.
  const String optionProxyUrl = "proxy-url";
  final isOptFixed = isOptionFixed(optionProxyUrl);

  var isInProgress = false;
  gFFI.dialogManager.show((setState, close, context) {
    submit() async {
      setState(() {
        proxyMsg = '';
        isInProgress = true;
      });
      cancel() {
        setState(() {
          isInProgress = false;
        });
      }

      proxy = proxyController.text.trim();
      username = userController.text.trim();
      password = pwdController.text.trim();

      if (proxy.isNotEmpty) {
        String domainPort = proxy;
        if (domainPort.contains('://')) {
          domainPort = domainPort.split('://')[1];
        }
        proxyMsg = translate(await bind.mainTestIfValidServer(
            server: domainPort, testWithProxy: false));
        if (proxyMsg.isEmpty) {
          // ignore
        } else {
          cancel();
          return;
        }
      }
      await bind.mainSetSocks(
          proxy: proxy, username: username, password: password);
      close();
    }

    return CustomAlertDialog(
      title: Text(translate('Socks5/Http(s) Proxy')),
      content: ConstrainedBox(
        constraints: const BoxConstraints(minWidth: 500),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                if (!isMobile)
                  ConstrainedBox(
                    constraints: const BoxConstraints(minWidth: 140),
                    child: Align(
                        alignment: Alignment.centerRight,
                        child: Row(
                          children: [
                            Text(
                              translate('Server'),
                            ).marginOnly(right: 4),
                            Tooltip(
                              waitDuration: Duration(milliseconds: 0),
                              message: translate("default_proxy_tip"),
                              child: Icon(
                                Icons.help_outline_outlined,
                                size: 16,
                                color: Theme.of(context)
                                    .textTheme
                                    .titleLarge
                                    ?.color
                                    ?.withOpacity(0.5),
                              ),
                            ),
                          ],
                        )).marginOnly(right: 10),
                  ),
                Expanded(
                  child: TextField(
                    decoration: InputDecoration(
                      errorText: proxyMsg.isNotEmpty ? proxyMsg : null,
                      labelText: isMobile ? translate('Server') : null,
                      helperText:
                          isMobile ? translate("default_proxy_tip") : null,
                      helperMaxLines: isMobile ? 3 : null,
                    ),
                    controller: proxyController,
                    autofocus: true,
                    enabled: !isOptFixed,
                  ).workaroundFreezeLinuxMint(),
                ),
              ],
            ).marginOnly(bottom: 8),
            Row(
              children: [
                if (!isMobile)
                  ConstrainedBox(
                      constraints: const BoxConstraints(minWidth: 140),
                      child: Text(
                        '${translate("Username")}:',
                        textAlign: TextAlign.right,
                      ).marginOnly(right: 10)),
                Expanded(
                  child: TextField(
                    controller: userController,
                    decoration: InputDecoration(
                      labelText: isMobile ? translate('Username') : null,
                    ),
                    enabled: !isOptFixed,
                  ).workaroundFreezeLinuxMint(),
                ),
              ],
            ).marginOnly(bottom: 8),
            Row(
              children: [
                if (!isMobile)
                  ConstrainedBox(
                      constraints: const BoxConstraints(minWidth: 140),
                      child: Text(
                        '${translate("Password")}:',
                        textAlign: TextAlign.right,
                      ).marginOnly(right: 10)),
                Expanded(
                  child: Obx(() => TextField(
                        obscureText: obscure.value,
                        decoration: InputDecoration(
                            labelText: isMobile ? translate('Password') : null,
                            suffixIcon: IconButton(
                                onPressed: () => obscure.value = !obscure.value,
                                icon: Icon(obscure.value
                                    ? Icons.visibility_off
                                    : Icons.visibility))),
                        controller: pwdController,
                        enabled: !isOptFixed,
                        maxLength: bind.mainMaxEncryptLen(),
                      ).workaroundFreezeLinuxMint()),
                ),
              ],
            ),
            // NOT use Offstage to wrap LinearProgressIndicator
            if (isInProgress)
              const LinearProgressIndicator().marginOnly(top: 8),
          ],
        ),
      ),
      actions: [
        dialogButton('Cancel', onPressed: close, isOutline: true),
        if (!isOptFixed) dialogButton('OK', onPressed: submit),
      ],
      onSubmit: submit,
      onCancel: close,
    );
  });
}

//#endregion
