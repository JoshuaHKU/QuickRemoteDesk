// App entry password: the unlock page shown when the main window starts, the
// dialogs in Settings, and holding back deep links meanwhile.
// The rules (counting, lock-out, hashing) are all in Rust, in qrd_app_lock.rs.
//
// 进入密码：主窗口启动后的解锁页、设置页对话框和深链接暂存。
// 规则（计数、锁定、哈希）都在 Rust 的 qrd_app_lock.rs 里。

import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/common/widgets/dialog.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:get/get.dart';
import 'package:window_manager/window_manager.dart';

/// Shortest app password accepted; same as `MIN_LEN` in qrd_app_lock.rs,
/// which enforces it. Used here only to fill `{n}` in the error text.
const kQrdAppLockMinLen = 4;

/// Process-wide app-lock state for the desktop main window: whether it must
/// show the unlock page, and the deep link held back until it is unlocked.
class QrdAppLock {
  static List<String>? _pendingLink;
  static bool _pendingFromLink = false;

  /// Called once each time the window is unlocked (doc 46 FL-09: AI
  /// questions held back while locked are asked then).
  static final _unlockListeners = <VoidCallback>[];

  /// Only the desktop main window is gated; CM and session windows are not.
  ///
  /// 只拦桌面主窗口；提示窗和会话窗口不受影响。
  static bool get applies => isDesktop && desktopType == DesktopType.main;

  /// True while this window is gated and the password has not yet been
  /// entered in this process (asked of the Rust side each time).
  ///
  /// 主窗口要拦、且本进程内还没输入过进入密码时为真。每次都问 Rust，不在 Dart 里缓存。
  static bool needsUnlock() => applies && !bind.mainAppLockIsUnlocked();

  /// Called by [handleUriLink] before it opens a session window. Keeps the
  /// latest link until the main window is unlocked.
  ///
  /// 由 [handleUriLink] 在打开会话窗口之前调用。主窗口解锁前只暂存最近的一个链接，不打开。
  static bool holdLink(List<String> args, {bool fromLink = false}) {
    if (!needsUnlock()) return false;
    _pendingLink = List.from(args);
    _pendingFromLink = fromLink;
    Future.delayed(Duration.zero, () => windowOnTop(null));
    return true;
  }

  /// [f] runs once the unlock page has gone away, for what was held back
  /// meanwhile (the AI-access question, doc 46 FL-09).
  static void onUnlocked(VoidCallback f) => _unlockListeners.add(f);

  /// Tells the [onUnlocked] listeners, then opens the link held by [holdLink],
  /// if any, and forgets it. Called once right after the unlock page goes away.
  ///
  /// 先通知 [onUnlocked] 的监听者，再打开 [holdLink] 暂存的链接（如有）并清掉。
  /// 只在解锁页消失后调用一次。
  static void replayPendingLink() {
    for (final f in List.of(_unlockListeners)) {
      f();
    }
    final args = _pendingLink;
    _pendingLink = null;
    if (args != null) {
      handleUriLink(cmdArgs: args, fromLink: _pendingFromLink);
    }
  }
}

String _mmss(int secs) {
  final m = secs ~/ 60;
  final s = secs % 60;
  return '${m.toString().padLeft(2, '0')}:${s.toString().padLeft(2, '0')}';
}

String _lockedText(int secs) =>
    translate('qrd_app_lock_locked').replaceAll('{t}', _mmss(secs));

String _wrongText(int left) =>
    translate('qrd_app_lock_wrong').replaceAll('{n}', '$left');

/// The JSON object the Rust side answered; empty when it does not parse.
Map<String, dynamic> _decode(String s) {
  try {
    return Map<String, dynamic>.from(jsonDecode(s) as Map);
  } catch (_) {
    return {};
  }
}

int _int(dynamic v) => v is int ? v : int.tryParse('$v') ?? 0;

/// Shows the unlock page instead of [child] until the app password has been
/// entered in this process.
///
/// 本进程内输入过进入密码之前，用解锁页代替 [child]。
class QrdAppLockGate extends StatefulWidget {
  final Widget child;
  const QrdAppLockGate({Key? key, required this.child}) : super(key: key);

  @override
  State<QrdAppLockGate> createState() => _QrdAppLockGateState();
}

class _QrdAppLockGateState extends State<QrdAppLockGate> with WindowListener {
  late bool _locked;
  StreamSubscription? _links;

  @override
  void initState() {
    super.initState();
    _locked = QrdAppLock.needsUnlock();
    if (_locked) {
      windowManager.addListener(this);
      // The home page normally listens; while locked, links are only held.
      _links = listenUniLinks();
    }
  }

  @override
  void dispose() {
    _stopListening();
    super.dispose();
  }

  void _stopListening() {
    windowManager.removeListener(this);
    _links?.cancel();
    _links = null;
  }

  @override
  void onWindowClose() {
    // Same as the main window's close button: hide, keep the process.
    if (_locked) windowManager.hide();
  }

  void _onUnlocked() {
    if (!_locked) return;
    _stopListening();
    setState(() => _locked = false);
    WidgetsBinding.instance
        .addPostFrameCallback((_) => QrdAppLock.replayPendingLink());
  }

  @override
  Widget build(BuildContext context) {
    if (!_locked) return widget.child;
    return _QrdAppLockPage(onUnlocked: _onUnlocked);
  }
}

class _QrdAppLockPage extends StatefulWidget {
  final VoidCallback onUnlocked;
  const _QrdAppLockPage({required this.onUnlocked});

  @override
  State<_QrdAppLockPage> createState() => _QrdAppLockPageState();
}

class _QrdAppLockPageState extends State<_QrdAppLockPage> {
  final _ctrl = TextEditingController();
  final _focus = FocusNode();
  String? _err;
  int _remaining = 0;
  bool _busy = false;
  bool _obscure = true;
  Timer? _timer;

  @override
  void initState() {
    super.initState();
    _refresh();
  }

  @override
  void dispose() {
    _timer?.cancel();
    _ctrl.clear();
    _ctrl.dispose();
    _focus.dispose();
    super.dispose();
  }

  Future<void> _refresh() async {
    final s = _decode(await bind.mainAppLockStatus());
    if (!mounted) return;
    if (s['unlocked'] == true) {
      widget.onUnlocked();
      return;
    }
    _applyLock(_int(s['locked_remaining_secs']));
  }

  void _applyLock(int secs) {
    _timer?.cancel();
    setState(() => _remaining = secs);
    if (secs <= 0) {
      _focus.requestFocus();
      return;
    }
    _timer = Timer.periodic(const Duration(seconds: 1), (t) {
      if (!mounted) return;
      setState(() => _remaining--);
      if (_remaining <= 0) {
        t.cancel();
        // Re-read: the clock may have moved, and Rust has the final say.
        _refresh();
      }
    });
  }

  Future<void> _submit() async {
    if (_busy || _remaining > 0) return;
    if (_ctrl.text.isEmpty) {
      setState(() => _err = translate('qrd_app_lock_err_empty'));
      return;
    }
    setState(() => _busy = true);
    final r = _decode(await bind.mainAppLockVerify(pw: _ctrl.text));
    _ctrl.clear();
    if (!mounted) return;
    setState(() => _busy = false);
    if (r['ok'] == true) {
      widget.onUnlocked();
      return;
    }
    final locked = _int(r['locked_remaining_secs']);
    if (locked > 0) {
      setState(() => _err = null);
      _applyLock(locked);
    } else if (r['error'] == 'wrong') {
      setState(() => _err = _wrongText(_int(r['fails_left'])));
      _focus.requestFocus();
    } else {
      setState(() => _err = translate('qrd_app_lock_failed'));
    }
  }

  Widget _titleBar() {
    return DragToMoveArea(
      child: SizedBox(
        height: 40,
        child: Row(children: [
          const Spacer(),
          if (!isMacOS) ...[
            IconButton(
              icon: const Icon(Icons.remove, size: 18),
              onPressed: () => windowManager.minimize(),
            ),
            IconButton(
              icon: const Icon(Icons.close, size: 18),
              onPressed: () => windowManager.hide(),
            ),
          ],
        ]),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final locked = _remaining > 0;
    final msg = locked ? _lockedText(_remaining) : _err;
    return Scaffold(
      backgroundColor: Theme.of(context).colorScheme.surface,
      body: Column(children: [
        _titleBar(),
        Expanded(
          child: Center(
            child: SingleChildScrollView(
              child: SizedBox(
                width: 340,
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    loadIcon(72),
                    const SizedBox(height: 12),
                    Text(bind.mainGetAppNameSync(),
                        style: const TextStyle(
                            fontSize: 22, fontWeight: FontWeight.w600)),
                    const SizedBox(height: 6),
                    Text(translate('qrd_app_lock_prompt'),
                        style: TextStyle(color: Theme.of(context).hintColor)),
                    const SizedBox(height: 20),
                    TextField(
                      controller: _ctrl,
                      focusNode: _focus,
                      autofocus: true,
                      obscureText: _obscure,
                      enabled: !locked && !_busy,
                      enableSuggestions: false,
                      autocorrect: false,
                      onSubmitted: (_) => _submit(),
                      decoration: InputDecoration(
                        border: const OutlineInputBorder(),
                        isDense: true,
                        labelText: translate('Password'),
                        suffixIcon: IconButton(
                          icon: Icon(_obscure
                              ? Icons.visibility_off
                              : Icons.visibility),
                          onPressed: () => setState(() => _obscure = !_obscure),
                        ),
                      ),
                    ),
                    SizedBox(
                      height: 40,
                      child: msg == null
                          ? null
                          : Align(
                              alignment: Alignment.centerLeft,
                              child: Text(msg,
                                  style: const TextStyle(
                                      color: Colors.red, fontSize: 13)),
                            ),
                    ),
                    SizedBox(
                      width: double.infinity,
                      height: 40,
                      child: ElevatedButton(
                        style: ElevatedButton.styleFrom(
                            backgroundColor: MyTheme.accent,
                            foregroundColor: Colors.white),
                        onPressed: locked || _busy ? null : _submit,
                        child: _busy
                            ? const SizedBox(
                                width: 18,
                                height: 18,
                                child:
                                    CircularProgressIndicator(strokeWidth: 2))
                            : Text(translate('qrd_app_lock_unlock')),
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ),
        ),
      ]),
    );
  }
}

/// Error text for a failed set / change / unlock answer [r] (wrong password
/// with attempts left, locked with time left, too short, other).
String _resultText(Map<String, dynamic> r) {
  switch (r['error']) {
    case 'wrong':
      return _wrongText(_int(r['fails_left']));
    case 'locked':
      return _lockedText(_int(r['locked_remaining_secs']));
    case 'too_short':
      return translate('qrd_pw_err_short')
          .replaceAll('{n}', '$kQrdAppLockMinLen');
    default:
      return translate('qrd_app_lock_failed');
  }
}

/// Turn the app password on (`enabled` false) or change it (`enabled` true).
void showQrdAppLockSetDialog({required bool enabled, VoidCallback? onDone}) {
  final cur = TextEditingController();
  final next = TextEditingController();
  final confirm = TextEditingController();
  String? err;
  var busy = false;
  var closed = false;
  gFFI.dialogManager.show((setState, close, context) {
    void done() {
      cur.clear();
      next.clear();
      confirm.clear();
      close();
    }

    submit() async {
      if (busy) return;
      String? bad;
      if ((enabled && cur.text.isEmpty) ||
          next.text.isEmpty ||
          confirm.text.isEmpty) {
        bad = translate('qrd_app_lock_err_empty');
      } else if (next.text.runes.length < kQrdAppLockMinLen) {
        bad = translate('qrd_pw_err_short')
            .replaceAll('{n}', '$kQrdAppLockMinLen');
      } else if (next.text != confirm.text) {
        bad = translate('qrd_pw_err_mismatch');
      }
      if (bad != null) {
        setState(() => err = bad);
        return;
      }
      setState(() {
        busy = true;
        err = null;
      });
      final r =
          _decode(await bind.mainAppLockSet(oldPw: cur.text, newPw: next.text));
      busy = false;
      if (r['ok'] == true) {
        done();
        showToast(
            translate(enabled ? 'qrd_app_lock_changed' : 'qrd_app_lock_on'));
        onDone?.call();
      } else {
        cur.clear();
        if (closed) return; // closed (Esc) while the call ran: doc 29d [03]
        setState(() => err = _resultText(r));
      }
    }

    return CustomAlertDialog(
      title: Text(translate(
          enabled ? 'qrd_app_lock_change' : 'qrd_app_lock_set_title')),
      content: ConstrainedBox(
        constraints: const BoxConstraints(minWidth: 380, maxWidth: 420),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            if (enabled) ...[
              PasswordWidget(
                  controller: cur, title: 'qrd_app_lock_current', hintText: ''),
              const SizedBox(height: 8),
            ],
            PasswordWidget(
                controller: next,
                autoFocus: !enabled,
                title: 'qrd_pw_new',
                hintText: ''),
            const SizedBox(height: 8),
            PasswordWidget(
                controller: confirm,
                autoFocus: false,
                title: 'qrd_pw_confirm',
                hintText: ''),
            const SizedBox(height: 8),
            Text(translate('qrd_app_lock_note'),
                style: TextStyle(
                    fontSize: 12, color: Theme.of(context).hintColor)),
            if (err != null)
              Text(err!, style: const TextStyle(color: Colors.red))
                  .marginOnly(top: 8),
            if (busy) const LinearProgressIndicator().marginOnly(top: 8),
          ],
        ),
      ),
      actions: [
        dialogButton('Cancel', onPressed: done, isOutline: true),
        dialogButton('OK', onPressed: busy ? null : submit),
      ],
      onSubmit: submit,
      onCancel: done,
    );
  }).whenComplete(() => closed = true);
}

/// Turns the app password off after asking for the current one; [onDone]
/// runs only when the password was actually removed.
void showQrdAppLockDisableDialog({VoidCallback? onDone}) {
  final cur = TextEditingController();
  String? err;
  var busy = false;
  var closed = false;
  gFFI.dialogManager.show((setState, close, context) {
    void done() {
      cur.clear();
      close();
    }

    submit() async {
      if (busy) return;
      if (cur.text.isEmpty) {
        setState(() => err = translate('qrd_app_lock_err_empty'));
        return;
      }
      setState(() {
        busy = true;
        err = null;
      });
      final r = _decode(await bind.mainAppLockDisable(oldPw: cur.text));
      busy = false;
      if (r['ok'] == true) {
        done();
        showToast(translate('qrd_app_lock_off'));
        onDone?.call();
      } else {
        cur.clear();
        if (closed) return; // closed (Esc) while the call ran: doc 29d [03]
        setState(() => err = _resultText(r));
      }
    }

    return CustomAlertDialog(
      title: Text(translate('qrd_app_lock_disable_title')),
      content: ConstrainedBox(
        constraints: const BoxConstraints(minWidth: 380, maxWidth: 420),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            PasswordWidget(
                controller: cur, title: 'qrd_app_lock_current', hintText: ''),
            if (err != null)
              Text(err!, style: const TextStyle(color: Colors.red))
                  .marginOnly(top: 8),
            if (busy) const LinearProgressIndicator().marginOnly(top: 8),
          ],
        ),
      ),
      actions: [
        dialogButton('Cancel', onPressed: done, isOutline: true),
        dialogButton('OK', onPressed: busy ? null : submit),
      ],
      onSubmit: submit,
      onCancel: done,
    );
  }).whenComplete(() => closed = true);
}
