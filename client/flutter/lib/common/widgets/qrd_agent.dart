// AI assistants that operate a session (doc 38 B.9): the question and the bar
// in the session window, the question in the main window, and the settings.
// Everything is decided in src/qrd_mcp/hub.rs; this only shows and asks.

import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/common/qrd/qrd_app_lock.dart';
import 'package:flutter_hbb/common/qrd_quality.dart';
import 'package:flutter_hbb/common/widgets/qrd_diag_panel.dart';
import 'package:flutter_hbb/models/model.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:get/get.dart';

/// LocalConfig, off by default (hub.rs).
const kOptQrdMcpEnable = 'qrd-mcp-enable';

/// Config of the controlled side, "N" = off (host.rs).
const kOptQrdAllowAgent = 'qrd-allow-agent';

const _kOrange = Color(0xFFB54708);

/// What hub.rs `Entry::json` says about a session.
class QrdAgentState {
  /// "" none, asking, active, yielding, reconnecting, login.
  final String state;

  /// The AI client this is about (hub.rs `Grant::client`); 0 when unknown.
  final int client;
  final String program;
  final int pid;
  final int actions;

  /// The other device neither shows nor records that an AI operates it.
  final bool oldHost;

  /// Newest first: age in seconds, and what was done.
  final List<(int, String)> log;

  const QrdAgentState(
      {this.state = '',
      this.client = 0,
      this.program = '',
      this.pid = 0,
      this.actions = 0,
      this.oldHost = false,
      this.log = const []});

  factory QrdAgentState.parse(String? s) {
    try {
      final v = jsonDecode(s ?? '') as Map<String, dynamic>;
      return QrdAgentState(
        state: v['state'] ?? '',
        client: v['client'] ?? 0,
        program: v['program'] ?? '',
        pid: v['pid'] ?? 0,
        actions: v['actions'] ?? 0,
        oldHost: v['old_host'] == true,
        log: [
          for (final e in (v['log'] as List? ?? const []))
            (e['age'] as int, e['text'] as String)
        ],
      );
    } catch (_) {
      return const QrdAgentState();
    }
  }
}

/// Program as shown: the AI client may be one that we could not look at.
String qrdAgentProgram(String path, int pid) => path.isEmpty
    ? translate('qrd_agent_unknown')
    : '$path${pid > 0 ? ' (PID $pid)' : ''}';

String qrdAgentCommand(SessionID sessionId, String cmd) =>
    bind.sessionGetCommonSync(
        sessionId: sessionId, key: 'qrd-agent', param: cmd) ??
    '';

/// Not ready for a moment: the question comes by itself, and a click that was
/// meant for something else must not answer it.
class QrdAgentDelay extends StatefulWidget {
  final Widget Function(bool ready) builder;
  const QrdAgentDelay({Key? key, required this.builder}) : super(key: key);

  @override
  State<QrdAgentDelay> createState() => _QrdAgentDelayState();
}

class _QrdAgentDelayState extends State<QrdAgentDelay> {
  late final Timer _timer;
  bool _ready = false;

  @override
  void initState() {
    super.initState();
    _timer =
        Timer(const Duration(seconds: 1), () => setState(() => _ready = true));
  }

  @override
  void dispose() {
    _timer.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => widget.builder(_ready);
}

/// Fills the session's area; only the question and the bar take pointer events.
class QrdAgentLayer extends StatefulWidget {
  final FFI ffi;

  /// Brings the session's tab to the front.
  final VoidCallback? onAsking;
  const QrdAgentLayer({Key? key, required this.ffi, this.onAsking})
      : super(key: key);

  @override
  State<QrdAgentLayer> createState() => _QrdAgentLayerState();
}

class _QrdAgentLayerState extends State<QrdAgentLayer> {
  bool _log = false;

  late final Worker _asking;
  final _barKey = GlobalKey();

  QualityMonitorModel get _m => widget.ffi.qualityMonitorModel;

  /// Also when the bar goes away, or moves without a new layout.
  void _reportLater() =>
      WidgetsBinding.instance.addPostFrameCallback((_) => _report());

  void _report() {
    if (!mounted) return;
    _m.agentRect.value = qrdRectIn(_barKey, context.findRenderObject());
  }

  Rx<String> get _v => widget.ffi.ffiModel.qrdAgent;

  @override
  void initState() {
    super.initState();
    var asking = false;
    _asking = ever(_v, (_) {
      final was = asking;
      asking = widget.ffi.ffiModel.qrdAgentAsking;
      if (asking && !was) widget.onAsking?.call();
    });
    // The tab may have moved here from another window.
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) _v.value = qrdAgentCommand(widget.ffi.sessionId, '');
    });
  }

  @override
  void dispose() {
    _asking.dispose();
    super.dispose();
  }

  void _do(String cmd) => qrdAgentCommand(widget.ffi.sessionId, cmd);

  @override
  Widget build(BuildContext context) => Obx(() {
        final s = QrdAgentState.parse(_v.value);
        _reportLater();
        if (s.state.isEmpty) return const SizedBox.shrink();
        return ValueListenableBuilder(
          valueListenable: _m.toolbarGeometry,
          builder: (context, toolbar, child) {
            _reportLater();
            return Align(
              alignment: Alignment.topCenter,
              child: Padding(
                padding: EdgeInsets.only(
                    top: qrdAgentBarTop(toolbar), left: 12, right: 12),
                child: child,
              ),
            );
          },
          child: ConstrainedBox(
            key: _barKey,
            constraints: const BoxConstraints(maxWidth: 520),
            child: QrdLayoutReporter(
                onLayout: _report,
                child: s.state == 'asking' ? _question(s) : _bar(s)),
          ),
        );
      });

  Widget _question(QrdAgentState s) {
    final pi = widget.ffi.ffiModel.pi;
    final name = pi.hostname.isEmpty ? widget.ffi.id : pi.hostname;
    return Material(
      // Another client's question is a new question: its delay starts again.
      key: ValueKey('qrd-agent-ask-${s.client}'),
      elevation: 8,
      borderRadius: BorderRadius.circular(10),
      color: Theme.of(context).colorScheme.background,
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(children: [
              const Icon(Icons.smart_toy_outlined, color: _kOrange, size: 20),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                    translate('qrd_agent_ask_title').replaceAll('{d}', name),
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                        fontSize: 15, fontWeight: FontWeight.w600)),
              ),
            ]),
            const SizedBox(height: 8),
            Text(translate('qrd_agent_ask_body')),
            const SizedBox(height: 6),
            Text(qrdAgentProgram(s.program, s.pid),
                maxLines: 3,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(fontSize: 12, color: MyTheme.darkGray)),
            if (s.oldHost)
              Padding(
                padding: const EdgeInsets.only(top: 6),
                child: Text(translate('qrd_agent_old_host'),
                    style: const TextStyle(color: _kOrange)),
              ),
            const SizedBox(height: 12),
            Row(mainAxisAlignment: MainAxisAlignment.end, children: [
              dialogButton('qrd_agent_deny',
                  onPressed: () => _do('deny'), isOutline: true),
              const SizedBox(width: 8),
              QrdAgentDelay(
                  builder: (ready) => dialogButton('qrd_agent_allow',
                      // Doc 46 FL-06: the allow names this client, so a
                      // click cannot grant a session to another one.
                      onPressed:
                          ready ? () => _do('allow:${s.client}') : null)),
            ]),
          ],
        ),
      ),
    );
  }

  Widget _bar(QrdAgentState s) {
    const white = TextStyle(color: Colors.white, fontSize: 13);
    final text = switch (s.state) {
      'yielding' => translate('qrd_agent_yielding'),
      'reconnecting' => translate('qrd_agent_reconnecting'),
      'login' => translate('qrd_agent_login'),
      _ => translate('qrd_agent_active').replaceAll('{n}', '${s.actions}'),
    };
    return Material(
      elevation: 4,
      borderRadius: BorderRadius.circular(8),
      color: _kOrange,
      child: Padding(
        padding: const EdgeInsets.fromLTRB(12, 4, 6, 4),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(mainAxisSize: MainAxisSize.min, children: [
              const Icon(Icons.smart_toy_outlined,
                  color: Colors.white, size: 16),
              const SizedBox(width: 6),
              Flexible(child: Text(text, style: white)),
              const SizedBox(width: 8),
              Tooltip(
                message: translate('qrd_agent_log'),
                child: InkWell(
                  canRequestFocus: false,
                  onTap: () => setState(() => _log = !_log),
                  child: Icon(_log ? Icons.expand_less : Icons.expand_more,
                      color: Colors.white, size: 18),
                ),
              ),
              const SizedBox(width: 6),
              Tooltip(
                message: translate('qrd_agent_stop_tip'),
                child: InkWell(
                  canRequestFocus: false,
                  onTap: () => _do('stop'),
                  child: Container(
                    padding:
                        const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                    decoration: BoxDecoration(
                        color: Colors.white,
                        borderRadius: BorderRadius.circular(6)),
                    child: Text(translate('qrd_agent_stop'),
                        style: const TextStyle(
                            color: _kOrange,
                            fontSize: 13,
                            fontWeight: FontWeight.w600)),
                  ),
                ),
              ),
            ]),
            if (_log)
              ConstrainedBox(
                constraints: const BoxConstraints(maxHeight: 220),
                child: SingleChildScrollView(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      for (final (_, what) in s.log)
                        Text(what,
                            style: white.copyWith(
                                fontSize: 12, fontFamily: 'monospace')),
                    ],
                  ),
                ),
              ),
          ],
        ),
      ),
    );
  }
}

// ------------------------------------------------------------- main window

/// An AI client that is connected (hub.rs `clients_json`).
class QrdAgentClient {
  final int id;
  final int pid;
  final String program;
  final bool asking, allowed, canRemember, remembered;

  QrdAgentClient.fromJson(Map<String, dynamic> v)
      : id = v['id'] ?? 0,
        pid = v['pid'] ?? 0,
        program = v['program'] ?? '',
        asking = v['asking'] == true,
        allowed = v['allowed'] == true,
        canRemember = v['can_remember'] == true,
        remembered = v['remembered'] == true;
}

/// AI programs connected to this computer's QRDesk, for the settings page and the questions.
class QrdAgentClients {
  /// Sessions that an AI operates or asks for.
  final int active;
  final List<QrdAgentClient> clients;
  const QrdAgentClients(this.active, this.clients);

  factory QrdAgentClients.parse(String? s) {
    try {
      final v = jsonDecode(s ?? '') as Map<String, dynamic>;
      return QrdAgentClients(v['active'] ?? 0, [
        for (final c in (v['clients'] as List? ?? const []))
          QrdAgentClient.fromJson(c)
      ]);
    } catch (_) {
      return const QrdAgentClients(0, []);
    }
  }
}

final qrdAgentClients = const QrdAgentClients(0, []).obs;

/// Clients that already have a question on screen.
final _asked = <int>{};

Future<void> qrdAgentMainCommand(String cmd) async {
  qrdAgentClients.value =
      QrdAgentClients.parse(await bind.mainGetCommon(key: 'qrd-agent:$cmd'));
}

/// The main window, once.
void qrdAgentInitMain() {
  platformFFI.registerEventHandler('qrd_agent_clients', 'main', (evt) async {
    final v = QrdAgentClients.parse(evt['v']);
    qrdAgentClients.value = v;
    await _askPending(v);
  });
  // Asked while the entry password was still to be entered: ask now.
  QrdAppLock.onUnlocked(() => _askPending(qrdAgentClients.value));
}

/// What [_askPending] does with [v]: questions to take away, and clients to
/// ask now. Updates [asked]. Behind the entry password ([locked]) nothing
/// changes, so every client that asks is asked after unlocking.
@visibleForTesting
(Set<int>, List<QrdAgentClient>) qrdAgentToAsk(
    Set<int> asked, QrdAgentClients v,
    {required bool locked}) {
  if (locked) return (const {}, const []);
  final asking = {
    for (final c in v.clients)
      if (c.asking) c.id: c
  };
  final gone = asked.difference(asking.keys.toSet());
  final fresh = [
    for (final id in asking.keys.toSet().difference(asked)) asking[id]!
  ];
  asked
    ..clear()
    ..addAll(asking.keys);
  return (gone, fresh);
}

/// Shows a question for each client that asks and has none on screen yet.
/// Behind the entry password nothing is shown and the window stays where it
/// is (doc 46 FL-09); the client keeps waiting and is asked after unlocking.
Future<void> _askPending(QrdAgentClients v) async {
  final (gone, fresh) =
      qrdAgentToAsk(_asked, v, locked: QrdAppLock.needsUnlock());
  for (final id in gone) {
    gFFI.dialogManager.dismissByTag('qrd-agent-$id');
  }
  for (final c in fresh) {
    _askClient(c);
  }
  if (fresh.isNotEmpty) await windowOnTop(null);
}

void _askClient(QrdAgentClient c) {
  final tag = 'qrd-agent-${c.id}';
  gFFI.dialogManager.show(tag: tag, (setState, close, context) {
    answer(String what) {
      close();
      qrdAgentMainCommand('${c.id}:$what');
    }

    return CustomAlertDialog(
      title: Text(translate('qrd_agent_client_title')),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(translate('qrd_agent_client_body')),
          const SizedBox(height: 10),
          Text(qrdAgentProgram(c.program, c.pid),
              maxLines: 4,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(fontSize: 13)),
          Text(translate('qrd_agent_client_hint'),
              style: TextStyle(fontSize: 12, color: MyTheme.darkGray)),
        ],
      ),
      actions: [
        dialogButton('qrd_agent_deny',
            onPressed: () => answer('deny'), isOutline: true),
        if (c.canRemember)
          QrdAgentDelay(
              builder: (ready) => dialogButton('qrd_agent_remember',
                  onPressed: ready ? () => answer('remember') : null,
                  isOutline: true)),
        QrdAgentDelay(
            builder: (ready) => dialogButton('qrd_agent_once',
                onPressed: ready ? () => answer('once') : null)),
      ],
      onCancel: () => answer('deny'),
    );
  }).catchError((e) => debugPrint('qrd agent dialog: $e'));
}

/// Settings > Control > AI assistant (MCP).
class QrdAgentSettings extends StatefulWidget {
  const QrdAgentSettings({Key? key}) : super(key: key);

  @override
  State<QrdAgentSettings> createState() => _QrdAgentSettingsState();
}

class _QrdAgentSettingsState extends State<QrdAgentSettings> {
  bool _on = bind.mainGetLocalOption(key: kOptQrdMcpEnable) == 'Y';

  @override
  void initState() {
    super.initState();
    qrdAgentMainCommand('');
  }

  Future<void> _switch(bool on) async {
    await bind.mainSetLocalOption(key: kOptQrdMcpEnable, value: on ? 'Y' : '');
    if (mounted) setState(() => _on = on);
  }

  Future<void> _copy() async {
    final v = await bind.mainGetCommon(key: 'qrd-agent:config');
    await Clipboard.setData(ClipboardData(text: v));
    showToast(translate('Copied'));
  }

  @override
  Widget build(BuildContext context) {
    final small = TextStyle(
        fontSize: 12, color: Theme.of(context).textTheme.bodySmall?.color);
    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: 12),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(children: [
            Checkbox(value: _on, onChanged: (v) => _switch(v == true)),
            Expanded(child: Text(translate('qrd_agent_enable'))),
          ]),
          Text(translate('qrd_agent_enable_tip'), style: small)
              .marginOnly(left: 8, bottom: 8),
          if (_on) ...[
            OutlinedButton.icon(
                    onPressed: _copy,
                    icon: const Icon(Icons.copy, size: 16),
                    label: Text(translate('qrd_agent_copy_config')))
                .marginOnly(left: 8, bottom: 8),
            Obx(() {
              final v = qrdAgentClients.value;
              return Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  for (final c in v.clients.where((c) => c.allowed))
                    ListTile(
                      dense: true,
                      title: Text(qrdAgentProgram(c.program, c.pid),
                          overflow: TextOverflow.ellipsis),
                      subtitle: c.remembered
                          ? Text(translate('qrd_agent_remember'))
                          : null,
                      trailing: TextButton(
                          onPressed: () =>
                              qrdAgentMainCommand('${c.id}:revoke'),
                          child: Text(translate('qrd_agent_revoke'))),
                    ),
                  if (v.active > 0)
                    TextButton.icon(
                        onPressed: () => qrdAgentMainCommand('stop_all'),
                        icon: const Icon(Icons.stop_circle_outlined,
                            size: 18, color: _kOrange),
                        label: Text(translate('qrd_agent_stop_all'))),
                ],
              );
            }),
          ],
        ],
      ),
    ).marginOnly(bottom: 8);
  }
}
