// Asks before another device is restarted or shut down without a session
// (doc 72 §7.5, §7.8), with what that device said about itself.
//
// 不开会话重启或关闭另一台设备之前的确认（文档 72 §7.5、§7.8），并显示那台设备
// 自报的情况。

import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/common/qrd/qrd_power.dart';
import 'package:flutter_hbb/consts.dart';

/// "Shut down anyway" cannot be clicked at once.
const kQrdPowerHoldBack = Duration(seconds: 3);

/// What a shutdown means for starting the device again, as a translation key.
/// [canWake] is only how its network adapter is set, never a promise.
String qrdPowerWakeKey(
    {required String platform,
    required bool? canWake,
    required bool wakePath}) {
  if (platform == kPeerPlatformMacOS) return 'qrd_power_wake_mac';
  return canWake == true && wakePath
      ? 'qrd_power_wake_maybe'
      : 'qrd_power_wake_no';
}

class QrdPowerDialog extends StatefulWidget {
  final QrdPowerModel model;
  final String id;
  final String name;
  final String platform;
  final bool restart;

  /// Some device or this one could send it a wake packet.
  final bool wakePath;
  final VoidCallback close;

  /// The window is being closed.
  final Listenable? closing;
  final String Function(String) tr;

  const QrdPowerDialog(
      {Key? key,
      required this.model,
      required this.id,
      required this.name,
      required this.platform,
      required this.restart,
      required this.wakePath,
      required this.close,
      this.closing,
      this.tr = translate})
      : super(key: key);

  @override
  State<QrdPowerDialog> createState() => _QrdPowerDialogState();
}

class _QrdPowerDialogState extends State<QrdPowerDialog> {
  final _user = TextEditingController();
  final _password = TextEditingController();
  bool _safe = true;
  bool _hide = true;
  String? _userError;
  String? _passwordError;

  /// "Shut down" was clicked once.
  bool _sure = false;
  bool _held = false;
  Timer? _hold;

  /// Sent, and no answer yet.
  bool _sent = false;
  bool _over = false;

  QrdPowerModel get _model => widget.model;
  QrdPowerState? get _state => _model.of(widget.id);
  String t(String key) => widget.tr(key);

  @override
  void initState() {
    super.initState();
    _model.addListener(_changed);
    widget.closing?.addListener(_cancel);
  }

  @override
  void dispose() {
    _model.removeListener(_changed);
    widget.closing?.removeListener(_cancel);
    // Taken away without an answer, whatever the reason: that is a "no".
    // 没有得到答复就被移除，无论原因，都按“不”处理。
    if (!_over) _model.dismissQuietly(widget.id);
    _hold?.cancel();
    _user.dispose();
    _password.dispose();
    super.dispose();
  }

  void _changed() {
    if (!mounted || _over) return;
    final s = _state;
    if (s != null && s.isShown) {
      // Accepted: from here on the page shows it.
      _over = true;
      widget.close();
      return;
    }
    if (_sent && s?.phase == QrdPowerPhase.asking && s!.error.isNotEmpty) {
      // Refused, but the user may insist.
      _sent = false;
      if (!widget.restart) _holdBack();
    }
    setState(() {});
  }

  void _holdBack() {
    _sure = true;
    _held = true;
    _hold?.cancel();
    _hold = Timer(kQrdPowerHoldBack, () {
      if (mounted) setState(() => _held = false);
    });
  }

  /// Also when it was sent already: the model sees to it that the device is
  /// told, and the page shows what came of it.
  ///
  /// 已经发出时也一样：由模型负责通知设备，结果显示在页面上。
  void _cancel() {
    if (_over) return;
    _over = true;
    _password.clear();
    _model.dismiss(widget.id);
    widget.close();
  }

  bool get _busy =>
      const {'busy_session', 'busy_user'}.contains(_state?.error ?? '');

  void _submit() {
    final s = _state;
    if (_sent || _held || s?.phase != QrdPowerPhase.asking) return;
    final safe = widget.restart && _safe && s?.info?.safeRestart == true;
    if (safe) {
      setState(() {
        _userError =
            _user.text.trim().isEmpty ? t('qrd_restart_empty_user') : null;
        _passwordError =
            _password.text.isEmpty ? t('qrd_restart_empty_password') : null;
      });
      if (_userError != null || _passwordError != null) return;
    }
    if (!widget.restart && !_sure) {
      setState(_holdBack);
      return;
    }
    setState(() => _sent = true);
    _model.order(widget.id,
        force: _busy,
        user: safe ? _user.text.trim() : '',
        password: safe ? _password.text : '');
    // Kept for the second question only: the device forgot it with its "no".
    // 只为再次确认保留：对方拒绝后并没有留下它。
    if (_busy) _password.clear();
  }

  Widget _line(IconData icon, String text, {Color? color}) => Padding(
        padding: const EdgeInsets.only(top: 8),
        child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Icon(icon, size: 17, color: color),
          const SizedBox(width: 8),
          Expanded(child: Text(text, style: TextStyle(color: color))),
        ]),
      );

  Widget _wait(String key) => Row(children: [
        const SizedBox(
            width: 18,
            height: 18,
            child: CircularProgressIndicator(strokeWidth: 2)),
        const SizedBox(width: 10),
        Flexible(child: Text(t(key))),
      ]);

  List<Widget> _facts(BuildContext context, QrdPowerInfo info) {
    final orange = Colors.orange.shade800;
    return [
      if (info.sessions > 0)
        _line(Icons.people_outline,
            t('qrd_power_in_session').replaceAll('{}', '${info.sessions}'),
            color: orange),
      if (info.somebodyThere)
        _line(Icons.person_outline,
            t(info.cannotTell ? 'qrd_power_maybe_in_use' : 'qrd_power_in_use'),
            color: orange),
      _line(Icons.save_outlined, t('qrd_power_unsaved')),
      if (widget.restart) ...[
        if (info.diskEncrypted == null)
          _line(Icons.lock_outline, t('qrd_power_disk_unknown')),
        if (info.diskEncrypted == true && !info.safeRestart)
          _line(
              Icons.lock_outline,
              t(widget.platform == kPeerPlatformMacOS
                  ? 'qrd_power_disk_mac'
                  : 'qrd_power_disk_locked'),
              color: orange),
      ] else
        _line(
            Icons.power_outlined,
            t(qrdPowerWakeKey(
                platform: widget.platform,
                canWake: info.canWake,
                wakePath: widget.wakePath)),
            color: orange),
    ];
  }

  /// FileVault: past the unlock screen with the login data, or not (§7.8).
  List<Widget> _safeRestart() => [
        const SizedBox(height: 8),
        for (final safe in [true, false])
          RadioListTile<bool>(
            contentPadding: EdgeInsets.zero,
            dense: true,
            value: safe,
            groupValue: _safe,
            onChanged: _sent ? null : (_) => setState(() => _safe = safe),
            title: Text(t(safe ? 'qrd_restart_secure' : 'qrd_restart_normal')),
            subtitle:
                Text(t(safe ? 'qrd_restart_secure_tip' : 'qrd_power_disk_mac')),
          ),
        if (_safe) ...[
          TextField(
            controller: _user,
            enabled: !_sent,
            autofocus: true,
            decoration: InputDecoration(
                labelText: t('qrd_restart_mac_user'), errorText: _userError),
          ),
          const SizedBox(height: 12),
          TextField(
            controller: _password,
            enabled: !_sent,
            obscureText: _hide,
            onSubmitted: (_) => _submit(),
            decoration: InputDecoration(
              labelText: t('qrd_restart_mac_password'),
              errorText: _passwordError,
              suffixIcon: IconButton(
                icon: Icon(_hide ? Icons.visibility_off : Icons.visibility),
                onPressed: () => setState(() => _hide = !_hide),
              ),
            ),
          ),
        ],
      ];

  @override
  Widget build(BuildContext context) {
    final s = _state;
    final phase = s?.phase ?? QrdPowerPhase.connecting;
    final red = Theme.of(context).colorScheme.error;
    final info = s?.info;
    final asking = phase == QrdPowerPhase.asking || _sent;
    final ended = phase.isEnd;
    final error = s?.error ?? '';
    final yes = widget.restart
        ? (_busy ? 'qrd_power_restart_anyway' : 'qrd_power_restart')
        : (_sure ? 'qrd_power_shutdown_anyway' : 'qrd_power_shutdown');
    final content = Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(t(widget.restart
                ? 'qrd_power_ask_restart'
                : 'qrd_power_ask_shutdown')
            .replaceAll('{}', widget.name)),
        const SizedBox(height: 8),
        if (ended)
          _line(
              Icons.error_outline,
              phase == QrdPowerPhase.failed
                  ? t('qrd_power_failed')
                      .replaceAll('{}', qrdPowerError(error, widget.tr))
                  : s!.refusal(widget.tr),
              color: red)
        else if (!asking)
          _wait('qrd_power_asking')
        else ...[
          if (info != null) ..._facts(context, info),
          if (_busy)
            _line(Icons.warning_amber_rounded, qrdPowerError(error, widget.tr),
                color: red),
          if (widget.restart && info?.safeRestart == true) ..._safeRestart(),
          if (_sent) ...[
            const SizedBox(height: 12),
            _wait('qrd_power_sending'),
          ],
        ],
      ],
    );
    return CallbackShortcuts(
      bindings: {const SingleActivator(LogicalKeyboardKey.escape): _cancel},
      child: AlertDialog(
        scrollable: true,
        title: Row(children: [
          Icon(widget.restart ? Icons.restart_alt : Icons.power_settings_new,
              color: widget.restart ? MyTheme.accent : red),
          const SizedBox(width: 10),
          Flexible(
              child: Text(t(widget.restart
                  ? 'qrd_power_restart'
                  : 'qrd_power_shutdown'))),
        ]),
        content: ConstrainedBox(
          constraints: const BoxConstraints(minWidth: 320, maxWidth: 460),
          child: content,
        ),
        actions: [
          OutlinedButton(
            autofocus: info?.safeRestart != true || !widget.restart,
            onPressed: _cancel,
            child: Text(t(ended ? 'Close' : 'Cancel')),
          ),
          if (!ended)
            ElevatedButton(
              style: widget.restart && !_busy
                  ? null
                  : ElevatedButton.styleFrom(
                      backgroundColor: red, foregroundColor: Colors.white),
              onPressed: phase == QrdPowerPhase.asking && !_sent && !_held
                  ? _submit
                  : null,
              child: Text(t(yes)),
            ),
        ],
      ),
    );
  }
}
