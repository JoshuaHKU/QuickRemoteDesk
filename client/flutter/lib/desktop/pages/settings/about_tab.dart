part of 'settings_page.dart';

class _About extends StatefulWidget {
  const _About({Key? key}) : super(key: key);

  @override
  State<_About> createState() => _AboutState();
}

class _AboutState extends State<_About> {
  @override
  Widget build(BuildContext context) {
    return futureBuilder(future: () async {
      final license = await bind.mainGetLicense();
      final version = await bind.mainGetVersion();
      final buildDate = await bind.mainGetBuildDate();
      final fingerprint = await bind.mainGetFingerprint();
      final myId = await bind.mainGetMyId();
      final serverVersion = await bind.mainGetCommon(key: 'qrd-server-version');
      return {
        'serverVersion': serverVersion,
        'license': license,
        'version': version,
        'buildDate': buildDate,
        'fingerprint': fingerprint,
        'myId': myId
      };
    }(), hasData: (data) {
      final license = data['license'].toString();
      final version = data['version'].toString();
      final buildDate = data['buildDate'].toString();
      final fingerprint = data['fingerprint'].toString();
      final myId = data['myId'].toString();
      // 11 #9: the server this client works with, "QRDeskServer 1.0.0 ·
      // host" (the version once the caps answer has been read).
      final serverVersion = data['serverVersion'].toString();
      final serverHost =
          _qrdHostOnly(bind.mainGetOptionSync(key: 'custom-rendezvous-server'));
      final serverLine = [
        if (serverVersion.isNotEmpty) 'QRDeskServer $serverVersion',
        if (serverHost.isNotEmpty) serverHost,
      ].join(' · ');
      const linkStyle = TextStyle(decoration: TextDecoration.underline);
      final scrollController = ScrollController();
      return SingleChildScrollView(
        controller: scrollController,
        child: _Card(title: translate('About QRDesk'), children: [
          Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const SizedBox(
                height: 8.0,
              ),
              SelectionArea(
                  child: Text('${translate('Version')}: $version')
                      .marginSymmetric(vertical: 4.0)),
              SelectionArea(
                  child: Text('${translate('Build Date')}: $buildDate')
                      .marginSymmetric(vertical: 4.0)),
              if (!isWeb)
                SelectionArea(
                    child: Text('${translate('Fingerprint')}: $fingerprint')
                        .marginSymmetric(vertical: 4.0)),
              SelectionArea(
                  child: Text('${translate('ID')}: $myId')
                      .marginSymmetric(vertical: 4.0)),
              if (serverLine.isNotEmpty)
                SelectionArea(
                    child: Text('${translate('qrd_about_server')}: $serverLine')
                        .marginSymmetric(vertical: 4.0)),
              InkWell(
                  onTap: () {
                    launchUrlString(kQrdHomepage);
                  },
                  child: Text(
                    translate('Website'),
                    style: linkStyle,
                  ).marginSymmetric(vertical: 4.0)),
              InkWell(
                  onTap: () => _copyDiagnostics(version, myId),
                  child: Text(
                    translate('qrd_copy_diagnostics'),
                    style: linkStyle,
                  ).marginSymmetric(vertical: 4.0)),
              if (isDesktop)
                InkWell(
                    onTap: showQrdDiagPackDialog,
                    child: Text(
                      translate('qrd_diagpack_export'),
                      style: linkStyle,
                    ).marginSymmetric(vertical: 4.0)),
              Container(
                decoration: const BoxDecoration(color: MyTheme.accent),
                padding:
                    const EdgeInsets.symmetric(vertical: 24, horizontal: 8),
                child: SelectionArea(
                    child: Row(
                  children: [
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            translate('qrd_about_license'),
                            style: const TextStyle(
                                fontWeight: FontWeight.w600,
                                color: Colors.white),
                          ),
                          if (license.isNotEmpty)
                            Text(
                              license,
                              style: const TextStyle(color: Colors.white),
                            ),
                          // Doc 29 P1-2: the no-warranty notice, and where to find the licence and the
                          // source (AGPL).
                          //
                          // 29 号文档 P1-2：无担保声明与许可 / 源码入口（AGPL）。
                          InkWell(
                            onTap: () => launchUrlString(kQrdHomepage),
                            child: Text(
                              translate('qrd_about_warranty'),
                              style: const TextStyle(
                                  color: Colors.white,
                                  decoration: TextDecoration.underline,
                                  decorationColor: Colors.white),
                            ).marginOnly(top: 6),
                          ),
                        ],
                      ),
                    ),
                  ],
                )),
              ).marginSymmetric(vertical: 4.0)
            ],
          ).marginOnly(left: _kContentHMargin)
        ]),
      );
    });
  }
}

//#endregion

/// Host part of `host[:port]`; `[v6]:port` -> `v6`; a bare IPv6 stays.
String _qrdHostOnly(String s) {
  if (s.startsWith('[')) {
    final i = s.indexOf(']');
    return i > 0 ? s.substring(1, i) : s;
  }
  final p = s.split(':');
  return p.length == 2 ? p[0] : s;
}

/// Version, platform, server and connection state for a bug report. Never the
/// Key, passwords or tokens; IDs and addresses become codes, as in the package (doc 72 §4).
///
/// 供报告问题用的版本、平台、服务器和连接状态。绝不含 Key、密码和令牌；编号和地址换成代号，与诊断包
/// 相同（文档 72 §4）。
Future<void> _copyDiagnostics(String version, String myId) async {
  String opt(String k) => bind.mainGetOptionSync(key: k);
  final status = await bind.mainGetConnectStatus();
  final upd = await qrdUpdateCommand('state');
  final lines = <String>[
    '${bind.mainGetAppNameSync()} $version build ${upd['build'] ?? '?'}',
    'platform: ${Platform.operatingSystem} ${Platform.operatingSystemVersion}',
    'id: $myId',
    'id server: ${opt('custom-rendezvous-server').isEmpty ? '(not configured)' : opt('custom-rendezvous-server')}',
    'relay: ${opt('relay-server').isEmpty ? '(derived)' : opt('relay-server')}',
    'api: ${opt('api-server').isEmpty ? '(derived)' : opt('api-server')}',
    'key set: ${opt('key').isNotEmpty}',
    'status: $status',
    'websocket: ${opt(kOptionAllowWebSocket)} disable-udp: ${opt(kOptionDisableUdp)} path-prefer: ${opt(kOptionQrdPathPrefer)}',
    'service stopped: ${opt('stop-service')}',
  ];
  final copied = await qrdCopyScrubbed(
      lines.join('\n'),
      (text) => bind.mainGetCommon(key: 'qrd-diagpack-scrub-text:$text'),
      (text) => Clipboard.setData(ClipboardData(text: text)));
  showToast(translate(copied ? 'Copied' : 'Failed'));
}
