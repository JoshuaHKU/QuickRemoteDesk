// First-run wizard and "test connection".
//
// QRDesk has no built-in ID server. When `custom-rendezvous-server` is empty the
// main window opens the wizard: ① server (address, Key, paste a shared config,
// advanced relay / API) with a connection test, ② sign in (optional). The
// headless service never shows it; it only logs "no ID server configured".

import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/common/widgets/login.dart';
import 'package:flutter_hbb/common/widgets/qrd_lan.dart';
import 'package:flutter_hbb/consts.dart';
import 'package:flutter_hbb/desktop/pages/home/nav_rail.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:get/get.dart';

/// One row of a `qrd_test_server` result.
class QrdTestItem {
  final String name;
  final String state; // ok | warn | fail
  /// Reason code when not OK, shown as the translation `qrd_test_<reason>`.
  final String reason;

  /// Free-text detail (an address, a version); shown for OK rows only.
  final String detail;

  /// API row only (11 #9): the server's version and its certificate's days
  /// left (null when the server does not say).
  final String serverVersion;
  final int? certDays;

  /// API row only (b45): the server's relays as this device reaches them.
  final List<QrdRelayRow> relays;

  /// API row only (b47): "ca" or "key" (the server's certificate, accepted
  /// because it is bound to the Key: a server reached by IP address).
  final String tls;
  QrdTestItem(this.name, this.state, this.reason, this.detail,
      {this.serverVersion = '',
      this.certDays,
      this.relays = const [],
      this.tls = ''});

  /// "QRDeskServer 1.0.0 · certificate: 68 days left" for an OK API row.
  String get apiExtra {
    final parts = <String>[];
    if (serverVersion.isNotEmpty) parts.add('QRDeskServer $serverVersion');
    if (certDays != null) {
      parts.add(translate('qrd_test_cert_days')
          .replaceAll('{v}', certDays.toString()));
    }
    if (tls == 'key') parts.add(translate('qrd_test_tls_key'));
    return parts.join(' · ');
  }

  /// Under 30 days: the server's own warning threshold (`CERT_WARN_DAYS`).
  bool get certExpiring => certDays != null && certDays! < 30;
}

/// One relay of the server's list, measured from this device (read-only:
/// the list comes from the server).
class QrdRelayRow {
  final String name;
  final String addr;
  final int? ms;
  final bool udp;
  final String note; // '' | no_ipv6 | unreachable | bad_addr
  final bool best;
  QrdRelayRow(this.name, this.addr, this.ms, this.udp, this.note, this.best);

  /// Rows from the `relays` JSON list of a test result; anything malformed
  /// yields an empty list or is skipped.
  static List<QrdRelayRow> parseList(dynamic v) {
    if (v is! List) return const [];
    return v
        .whereType<Map>()
        .map((e) => QrdRelayRow(
              (e['name'] ?? '').toString(),
              (e['addr'] ?? '').toString(),
              e['ms'] is int ? e['ms'] as int : null,
              e['udp'] == true,
              (e['note'] ?? '').toString(),
              e['best'] == true,
            ))
        .toList();
  }

  /// "23 ms · UDP · fastest", or why it cannot be reached.
  String get summary {
    if (ms == null) {
      if (note == 'pending') return translate('qrd_relay_pending');
      return translate(
          note == 'no_ipv6' ? 'qrd_test_relay_no_ipv6' : 'qrd_test_relay_down');
    }
    return [
      '$ms ms',
      if (udp) 'UDP',
      if (best) translate('qrd_test_relay_best'),
    ].join(' · ');
  }
}

/// Settings › Network › ID/Relay Server (doc 17 §2.7, b50): the relays the
/// server lists, read-only, under the relay field: name, address, this
/// device's last measurement (or why there is none), UDP, the fastest
/// marked. Refreshed every few seconds while shown; hidden when the server
/// lists none (no server yet, or one before b45).
class QrdRelayListView extends StatefulWidget {
  const QrdRelayListView({Key? key}) : super(key: key);

  @override
  State<QrdRelayListView> createState() => _QrdRelayListViewState();
}

class _QrdRelayListViewState extends State<QrdRelayListView> {
  List<QrdRelayRow> _rows = const [];
  Timer? _timer;

  @override
  void initState() {
    super.initState();
    _load();
    _timer = Timer.periodic(const Duration(seconds: 5), (_) => _load());
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  Future<void> _load() async {
    List<QrdRelayRow> rows = const [];
    try {
      rows = QrdRelayRow.parseList(
          jsonDecode(await bind.mainGetCommon(key: 'qrd-relay-list')));
    } catch (_) {}
    if (mounted) setState(() => _rows = rows);
  }

  @override
  Widget build(BuildContext context) {
    if (_rows.isEmpty) return const SizedBox.shrink();
    final small = TextStyle(
        fontSize: 12, color: Theme.of(context).textTheme.bodySmall?.color);
    return Padding(
      padding: const EdgeInsets.only(top: 4, bottom: 4),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        mainAxisSize: MainAxisSize.min,
        children: [
          Text(translate('qrd_relay_list_title'),
              style:
                  const TextStyle(fontSize: 12.5, fontWeight: FontWeight.w500)),
          ..._rows.map((r) => Padding(
                padding: const EdgeInsets.only(left: 8, top: 2),
                child: Text.rich(TextSpan(children: [
                  TextSpan(
                      text: r.name.isEmpty ? '${r.addr}  ' : '${r.name}  ',
                      style: const TextStyle(fontSize: 12.5)),
                  if (r.name.isNotEmpty)
                    TextSpan(text: '${r.addr}  ', style: small),
                  TextSpan(
                      text: r.summary,
                      style: TextStyle(
                          fontSize: 12,
                          color: r.best ? Colors.green : null,
                          fontWeight: r.best ? FontWeight.w500 : null)),
                ])),
              )),
          Text(translate('qrd_relay_list_tip'), style: small)
              .marginOnly(top: 2),
        ],
      ),
    );
  }
}

/// Result of "test connection": overall [ok] and the individual checks.
class QrdTestResult {
  final bool ok;
  final List<QrdTestItem> items;
  QrdTestResult(this.ok, this.items);

  /// Parses the JSON from `qrdTestServer`; a failed result with no items when
  /// it does not parse.
  static QrdTestResult parse(String json) {
    try {
      final m = jsonDecode(json) as Map<String, dynamic>;
      final items = (m['items'] as List)
          .map((e) => QrdTestItem(
                (e['name'] ?? '').toString(),
                (e['state'] ?? 'fail').toString(),
                (e['reason'] ?? '').toString(),
                (e['detail'] ?? '').toString(),
                serverVersion: (e['server_version'] ?? '').toString(),
                certDays: e['cert_days'] is int ? e['cert_days'] as int : null,
                relays: QrdRelayRow.parseList(e['relays']),
                tls: (e['tls'] ?? '').toString(),
              ))
          .toList();
      return QrdTestResult(m['ok'] == true, items);
    } catch (_) {
      return QrdTestResult(false, []);
    }
  }
}

/// Runs the connection test against the servers in [c].
Future<QrdTestResult> qrdTestServer(ServerConfig c) async {
  final r = await bind.qrdTestServer(
      host: c.idServer.trim(),
      key: c.key.trim(),
      relay: c.relayServer.trim(),
      api: c.apiServer.trim());
  return QrdTestResult.parse(r);
}

/// The result list, one line per check with the reason when it is not OK.
class QrdTestResultView extends StatelessWidget {
  final QrdTestResult result;
  const QrdTestResultView({Key? key, required this.result}) : super(key: key);

  @override
  Widget build(BuildContext context) {
    Widget row(QrdTestItem it) {
      final (icon, color) = switch (it.state) {
        'ok' => (Icons.check_circle, Colors.green),
        'warn' => (Icons.warning_amber_rounded, Colors.orange),
        _ => (Icons.cancel, Colors.red),
      };
      return Padding(
        padding: const EdgeInsets.symmetric(vertical: 3),
        child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Icon(icon, color: color, size: 18),
          const SizedBox(width: 8),
          Expanded(
            child:
                Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Text(translate('qrd_test_item_${it.name}'),
                  style: const TextStyle(fontWeight: FontWeight.w500)),
              if (it.reason.isNotEmpty)
                Text(translate('qrd_test_${it.reason}'),
                    style: TextStyle(color: color, fontSize: 12)),
              if (it.detail.isNotEmpty && it.state == 'ok')
                Text(it.detail,
                    style: TextStyle(
                        fontSize: 12,
                        color: Theme.of(context).textTheme.bodySmall?.color)),
              if (it.state == 'ok' && it.apiExtra.isNotEmpty)
                Text(it.apiExtra,
                    style: TextStyle(
                        fontSize: 12,
                        color: it.certExpiring
                            ? Colors.orange
                            : Theme.of(context).textTheme.bodySmall?.color)),
            ]),
          ),
        ]),
      );
    }

    final relays = result.items.expand((e) => e.relays).toList();
    Widget relayRow(QrdRelayRow r) {
      final (icon, color) = r.ms == null
          ? (Icons.cancel_outlined, Colors.grey)
          : (Icons.check_circle_outline, Colors.green);
      return Padding(
        padding: const EdgeInsets.only(left: 26, top: 2, bottom: 2),
        child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Icon(icon, color: color, size: 15),
          const SizedBox(width: 6),
          Expanded(
            child: Text.rich(TextSpan(children: [
              TextSpan(
                  text: r.name.isEmpty ? r.addr : '${r.name}  ',
                  style: const TextStyle(fontSize: 12.5)),
              if (r.name.isNotEmpty)
                TextSpan(
                    text: '${r.addr}  ',
                    style: TextStyle(
                        fontSize: 12,
                        color: Theme.of(context).textTheme.bodySmall?.color)),
              TextSpan(
                  text: r.summary,
                  style: TextStyle(
                      fontSize: 12,
                      color: r.best ? Colors.green : null,
                      fontWeight: r.best ? FontWeight.w500 : null)),
            ])),
          ),
        ]),
      );
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      mainAxisSize: MainAxisSize.min,
      children: [
        ...result.items.map(row),
        if (relays.isNotEmpty) ...[
          Padding(
            padding: const EdgeInsets.only(top: 4, bottom: 2),
            child: Text(translate('qrd_test_item_relays'),
                style: const TextStyle(fontWeight: FontWeight.w500)),
          ),
          ...relays.map(relayRow),
        ],
        const SizedBox(height: 6),
        Text(
          translate(result.ok ? 'qrd_test_all_ok' : 'qrd_test_failed_summary'),
          style: TextStyle(
              color: result.ok ? Colors.green : Colors.red,
              fontWeight: FontWeight.w500),
        ),
      ],
    );
  }
}

/// Settings > Network > Test connection: test the saved configuration.
Future<void> showQrdServerTestDialog() async {
  Map<String, dynamic> options = {};
  try {
    options = jsonDecode(await bind.mainGetOptions());
  } catch (_) {}
  final config = ServerConfig.fromOptions(options);
  QrdTestResult? result;
  var running = true;
  var started = false;
  // A click on the mask closes without onCancel (doc 29d [03]); the Future
  // of show() completes on every close, so the late answer is dropped.
  var closed = false;
  gFFI.dialogManager.show((setState, close, context) {
    if (!started) {
      started = true;
      qrdTestServer(config).then((r) {
        if (closed) return;
        result = r;
        running = false;
        setState(() {});
      });
    }
    return CustomAlertDialog(
      title: Text(translate('qrd_test_connection')),
      content: ConstrainedBox(
        constraints: const BoxConstraints(minWidth: 420, maxWidth: 480),
        child: config.idServer.isEmpty
            ? Text(translate('qrd_server_not_configured_tip'))
            : running
                ? Row(children: [
                    const SizedBox(
                        width: 18,
                        height: 18,
                        child: CircularProgressIndicator(strokeWidth: 2)),
                    const SizedBox(width: 10),
                    Text(translate('qrd_test_running')),
                  ])
                : QrdTestResultView(result: result!),
      ),
      actions: [dialogButton('Close', onPressed: close)],
      onCancel: close,
    );
  },
      clickMaskDismiss: true,
      backDismiss: true).whenComplete(() => closed = true);
}

bool _wizardShown = false;

/// Status text when no ID server is configured: "LAN mode" when the user
/// chose it (doc 30, b50; the b49 "no server, IP only" choice became it).
String qrdNoServerStatus() => translate(
    qrdLanMode.value ? 'qrd_lan_mode_status' : 'qrd_server_not_configured');

/// Open the wizard once per launch when no ID server is configured, unless
/// the user chose LAN mode.
Future<void> maybeShowQrdFirstRunWizard() async {
  if (_wizardShown || isWeb) return;
  await qrdMigrateNoServer();
  if (bind.isDisableSettings() ||
      bind.mainGetBuildinOption(key: kOptionHideServerSetting) == 'Y') {
    return;
  }
  if (qrdLanMode.value) return;
  if (!await bind.mainIsUsingPublicServer()) return;
  showQrdFirstRunWizard();
}

/// First-run wizard for the server settings; shown at most once per run.
void showQrdFirstRunWizard() async {
  if (_wizardShown) return;
  _wizardShown = true;
  Map<String, dynamic> options = {};
  try {
    options = jsonDecode(await bind.mainGetOptions());
  } catch (_) {}
  final cur = ServerConfig.fromOptions(options);
  final hostCtrl = TextEditingController(text: cur.idServer);
  final keyCtrl = TextEditingController(text: cur.key);
  final relayCtrl = TextEditingController(text: cur.relayServer);
  final apiCtrl = TextEditingController(text: cur.apiServer);
  final errMsgs = [''.obs, ''.obs, ''.obs];
  var step = 0;
  var advanced = cur.relayServer.isNotEmpty || cur.apiServer.isNotEmpty;
  var busy = false;
  QrdTestResult? result;
  // Doc 29d [07]: editing a field clears the shown result and bumps testSeq,
  // so a test that was running when the field changed is discarded.
  var testSeq = 0;
  var closed = false;
  // S6b: backup ID servers from a pasted configuration (`ids`).
  List<Map<String, String>>? pastedIds;

  ServerConfig form() => ServerConfig(
      idServer: hostCtrl.text,
      relayServer: relayCtrl.text,
      apiServer: apiCtrl.text,
      key: keyCtrl.text,
      ids: pastedIds);

  gFFI.dialogManager.show((setState, close, context) {
    void finish() {
      _wizardShown = false;
      close();
      // Land on the default page (My devices when signed in, else
      // Home) whether or not the login step was skipped.
      if (isDesktop) qrdSelectDefaultNav();
    }

    Future<void> runTest() async {
      final seq = ++testSeq;
      setState(() {
        busy = true;
        result = null;
      });
      final r = await qrdTestServer(form());
      if (closed) return;
      setState(() {
        busy = false;
        if (seq == testSeq) result = r;
      });
    }

    void fieldChanged() {
      ++testSeq;
      if (result != null) setState(() => result = null);
    }

    Future<void> paste() async {
      final data = await Clipboard.getData(Clipboard.kTextPlain);
      final text = data?.text?.trim() ?? '';
      if (text.isEmpty) {
        showToast(translate('Clipboard is empty'));
        return;
      }
      try {
        final sc = ServerConfig.decode(text);
        if (sc.idServer.isEmpty) throw 'empty';
        ++testSeq;
        setState(() {
          hostCtrl.text = sc.idServer;
          keyCtrl.text = sc.key;
          relayCtrl.text = sc.relayServer;
          apiCtrl.text = sc.apiServer;
          pastedIds = sc.ids;
          advanced = sc.relayServer.isNotEmpty || sc.apiServer.isNotEmpty;
          result = null;
        });
      } catch (_) {
        showToast(translate('Invalid server configuration'));
      }
    }

    Future<void> saveAndNext() async {
      if (hostCtrl.text.trim().isEmpty) {
        setState(() => errMsgs[0].value = translate('qrd_test_no_host'));
        return;
      }
      if (result == null) {
        await runTest();
        // Closed, or a field changed while the test ran: nothing to save yet.
        if (closed || result == null) return;
      }
      if (!result!.ok) {
        final go = await gFFI.dialogManager
            .show<bool>((setState2, close2, context2) => CustomAlertDialog(
                  title: Text(translate('qrd_test_connection')),
                  content: Text(translate('qrd_wizard_save_untested')),
                  actions: [
                    dialogButton('Cancel',
                        onPressed: () => close2(false), isOutline: true),
                    dialogButton('OK', onPressed: () => close2(true)),
                  ],
                  onCancel: () => close2(false),
                ));
        if (go != true || closed) return;
      }
      setState(() => busy = true);
      final ok = await setServerConfig(null, errMsgs, form());
      if (closed) return;
      setState(() => busy = false);
      if (!ok) return;
      if (bind.isDisableAccount()) {
        finish();
        return;
      }
      setState(() => step = 1);
    }

    Widget field(String label, TextEditingController c,
        {String? hint, int err = -1, bool autofocus = false}) {
      return Padding(
        padding: const EdgeInsets.only(bottom: 10),
        child: err >= 0
            ? Obx(() => TextField(
                  controller: c,
                  autofocus: autofocus,
                  onChanged: (_) => fieldChanged(),
                  decoration: InputDecoration(
                    labelText: translate(label),
                    hintText: hint,
                    errorText:
                        errMsgs[err].value.isEmpty ? null : errMsgs[err].value,
                    isDense: true,
                  ),
                ).workaroundFreezeLinuxMint())
            : TextField(
                controller: c,
                onChanged: (_) => fieldChanged(),
                decoration: InputDecoration(
                    labelText: translate(label), hintText: hint, isDense: true),
              ).workaroundFreezeLinuxMint(),
      );
    }

    final serverStep = Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(translate('qrd_wizard_server_intro')),
        const SizedBox(height: 12),
        field('qrd_wizard_host', hostCtrl,
            hint: translate('qrd_wizard_host_hint'), err: 0, autofocus: true),
        field('Key', keyCtrl),
        Row(children: [
          TextButton.icon(
            onPressed: busy ? null : paste,
            icon: const Icon(Icons.content_paste, size: 16),
            label: Text(translate('qrd_wizard_paste')),
          ),
          const Spacer(),
          TextButton(
            onPressed: () => setState(() => advanced = !advanced),
            child: Row(mainAxisSize: MainAxisSize.min, children: [
              Text(translate('qrd_wizard_advanced')),
              Icon(advanced ? Icons.expand_less : Icons.expand_more, size: 18),
            ]),
          ),
        ]),
        if (advanced) ...[
          field('Relay Server', relayCtrl, err: 1),
          field('API Server', apiCtrl, err: 2),
        ],
        if (busy) const LinearProgressIndicator().marginOnly(top: 4),
        if (result != null)
          QrdTestResultView(result: result!).marginOnly(top: 8),
        const SizedBox(height: 8),
        TextButton(
          onPressed: busy
              ? null
              : () async {
                  if (!await qrdConfirmLanMode()) return;
                  await qrdSetLanMode(true);
                  if (!closed) finish();
                },
          child: Text(translate('qrd_lan_choice')),
        ),
      ],
    );

    final loginStep = Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(translate('qrd_wizard_login_intro')),
      ],
    );

    return CustomAlertDialog(
      title: Text(translate(step == 0 ? 'qrd_wizard_title' : 'Login')),
      content: ConstrainedBox(
        constraints: const BoxConstraints(minWidth: 460, maxWidth: 500),
        child: step == 0 ? serverStep : loginStep,
      ),
      actions: step == 0
          ? [
              dialogButton('qrd_wizard_later',
                  onPressed: finish, isOutline: true),
              dialogButton('qrd_test_connection',
                  onPressed: busy ? null : runTest, isOutline: true),
              dialogButton('qrd_wizard_next',
                  onPressed: busy ? null : saveAndNext),
            ]
          : [
              dialogButton('qrd_wizard_skip',
                  onPressed: finish, isOutline: true),
              dialogButton('Login', onPressed: () async {
                close();
                _wizardShown = false;
                await loginDialog();
              }),
            ],
      onCancel: finish,
    );
  }).whenComplete(() => closed = true);
}
