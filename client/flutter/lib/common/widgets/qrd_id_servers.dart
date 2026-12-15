// S6b (doc 17 §3.3): backup ID servers in Settings > ID/Relay Server.
//
// The primary is the "ID Server" field above; this lists the backups (from
// the server's signed caps, marked "from the server", or added here with "+")
// with whether each answers. A backup is added only after the connection
// test verified it with the same Key as the primary.

import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/common/widgets/qrd_server_setup.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:get/get.dart';

/// One backup ID server as listed in the editor: its signalling [addr], API
/// base [api] (empty: derived), [name], whether it came from the server's
/// caps ([fromServer]) and the last TCP check in [ms].
class QrdIdServerRow {
  final String addr;
  final String api;
  final String name;
  final bool fromServer;
  final int? ms; // null: not checked yet, -1: unreachable
  QrdIdServerRow(this.addr, this.api, this.name, this.fromServer, this.ms);
}

/// The backup ID server list under the ID server field: shows each backup
/// with whether it answers, and adds one only after it passed the connection
/// test with the dialog's Key.
class QrdIdServersEditor extends StatefulWidget {
  /// The Key field of the dialog: a new backup is tested against it.
  final TextEditingController keyCtrl;
  const QrdIdServersEditor({Key? key, required this.keyCtrl}) : super(key: key);

  @override
  State<QrdIdServersEditor> createState() => _QrdIdServersEditorState();
}

class _QrdIdServersEditorState extends State<QrdIdServersEditor> {
  List<QrdIdServerRow> _rows = [];
  String? _activeApi;
  bool _loading = true;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<List<QrdIdServerRow>> _stored() async {
    try {
      final raw = await bind.mainGetOption(key: kOptionQrdIdServers);
      if (raw.isEmpty) return [];
      return (jsonDecode(raw) as List)
          .whereType<Map>()
          .map((e) => QrdIdServerRow(
              (e['addr'] ?? '').toString(),
              (e['api'] ?? '').toString(),
              (e['name'] ?? '').toString(),
              e['src'] == 's',
              null))
          .where((r) => r.addr.isNotEmpty)
          .toList();
    } catch (_) {
      return [];
    }
  }

  Future<void> _load() async {
    final rows = await _stored();
    if (!mounted) return;
    setState(() {
      _rows = rows;
      _loading = rows.isNotEmpty;
    });
    if (rows.isEmpty) return;
    // TCP check of each, done by the Rust side (3 s at most).
    try {
      final st =
          jsonDecode(await bind.mainGetCommon(key: 'qrd-id-servers-status'))
              as Map;
      final ms = <String, int>{};
      for (final e in (st['items'] as List? ?? []).whereType<Map>()) {
        ms[(e['addr'] ?? '').toString()] = e['ms'] is int ? e['ms'] as int : -1;
      }
      if (!mounted) return;
      setState(() {
        _activeApi = st['active_api']?.toString();
        _rows = rows
            .map((r) =>
                QrdIdServerRow(r.addr, r.api, r.name, r.fromServer, ms[r.addr]))
            .toList();
        _loading = false;
      });
    } catch (_) {
      if (mounted) setState(() => _loading = false);
    }
  }

  Future<void> _save(List<QrdIdServerRow> manual) async {
    await qrdSaveIdServers(manual
        .where((r) => !r.fromServer)
        .map((r) => {'host': r.addr, 'api': r.api})
        .toList());
    await _load();
  }

  Future<void> _remove(QrdIdServerRow r) async {
    await _save(_rows.where((x) => x.addr != r.addr).toList());
  }

  Future<void> _add() async {
    final addrCtrl = TextEditingController();
    final apiCtrl = TextEditingController();
    var busy = false;
    String err = '';
    QrdTestResult? result;
    await gFFI.dialogManager.show((setState, close, context) {
      Future<void> submit() async {
        final addr = addrCtrl.text.trim();
        if (addr.isEmpty) return;
        setState(() {
          busy = true;
          err = '';
          result = null;
        });
        final r = await qrdTestServer(ServerConfig(
            idServer: addr,
            apiServer: apiCtrl.text.trim(),
            key: widget.keyCtrl.text.trim()));
        // The API answer must be signed with the Key: same server key.
        final apiOk = r.items.any((it) => it.name == 'api' && it.state == 'ok');
        if (!apiOk) {
          setState(() {
            busy = false;
            result = r;
            err = translate('qrd_idsrv_test_failed');
          });
          return;
        }
        close();
        await _save([
          ..._rows,
          QrdIdServerRow(addr, apiCtrl.text.trim(), '', false, null)
        ]);
      }

      return CustomAlertDialog(
        title: Text(translate('qrd_idsrv_add')),
        content: ConstrainedBox(
          constraints: const BoxConstraints(minWidth: 420, maxWidth: 480),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              TextField(
                controller: addrCtrl,
                autofocus: true,
                decoration: InputDecoration(
                    labelText: translate('qrd_idsrv_addr'), isDense: true),
              ),
              const SizedBox(height: 8),
              TextField(
                controller: apiCtrl,
                decoration: InputDecoration(
                    labelText: translate('qrd_idsrv_api'), isDense: true),
              ),
              if (busy) const LinearProgressIndicator().marginOnly(top: 8),
              if (err.isNotEmpty)
                Text(err, style: const TextStyle(color: Colors.red))
                    .marginOnly(top: 8),
              if (result != null)
                QrdTestResultView(result: result!).marginOnly(top: 8),
            ],
          ),
        ),
        actions: [
          dialogButton('Cancel', onPressed: close, isOutline: true),
          dialogButton('qrd_test_connection', onPressed: busy ? null : submit),
        ],
        onCancel: close,
        onSubmit: busy ? null : submit,
      );
    });
  }

  @override
  Widget build(BuildContext context) {
    final small = TextStyle(
        fontSize: 12, color: Theme.of(context).textTheme.bodySmall?.color);
    Widget row(QrdIdServerRow r) {
      final state = r.ms == null
          ? ''
          : r.ms! >= 0
              ? '${translate('qrd_idsrv_reachable')} · ${r.ms} ms'
              : translate('qrd_idsrv_unreachable');
      final inUse = _activeApi != null && _activeApi == r.api;
      return Row(children: [
        Icon(
            r.ms == null
                ? Icons.dns_outlined
                : r.ms! >= 0
                    ? Icons.check_circle_outline
                    : Icons.cancel_outlined,
            size: 16,
            color: r.ms == null
                ? null
                : r.ms! >= 0
                    ? Colors.green
                    : Colors.grey),
        const SizedBox(width: 6),
        Expanded(
          child:
              Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text(r.name.isEmpty ? r.addr : '${r.name}  ${r.addr}',
                style: const TextStyle(fontSize: 13)),
            Text(
                [
                  if (r.fromServer) translate('qrd_idsrv_from_server'),
                  if (state.isNotEmpty) state,
                  if (inUse) translate('qrd_idsrv_in_use'),
                ].join(' · '),
                style: small),
          ]),
        ),
        if (!r.fromServer)
          IconButton(
            tooltip: translate('qrd_idsrv_remove'),
            icon: const Icon(Icons.delete_outline, size: 18),
            onPressed: () => _remove(r),
          ),
      ]).marginOnly(top: 4);
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      mainAxisSize: MainAxisSize.min,
      children: [
        Row(children: [
          Expanded(child: Text(translate('qrd_idsrv_title'))),
          IconButton(
            tooltip: translate('qrd_idsrv_add'),
            icon: const Icon(Icons.add),
            onPressed: _add,
          ),
        ]),
        Text(translate('qrd_idsrv_tip'), style: small),
        if (_loading) const LinearProgressIndicator().marginOnly(top: 4),
        ..._rows.map(row),
      ],
    );
  }
}
