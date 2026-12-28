import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/models/platform_model.dart';

/// Doc 72 §1: this device has a new key, and the ID server waits for its administrator to allow
/// it. Until then nobody can connect here. The host process says so ([_key]) and asks what to do.
///
/// 文档 72 §1：本机换了密钥，ID 服务器在等管理员放行，在此之前谁也连不进来。状态来自主机进程（[_key]），
/// 用户的选择也交给它。
const _key = 'qrd-key-pending';

/// Doc 72 §6.4: the signed-in account lets this device keep its ID. "ok" or a code.
const _release = 'qrd-key-release';

/// What to say about each code; anything else is said like the first.
const _releaseTips = {
  'not_available': 'qrd_key_release_not_available',
  'admin_only': 'qrd_key_release_admin_only',
  'sign_in_again': 'qrd_key_release_sign_in_again',
  'expired': 'qrd_key_release_expired',
  'bad_signature': 'qrd_key_release_not_available',
  'offline': 'qrd_key_release_offline',
};

/// What the host process answered; null when nothing is pending.
class QrdKeyPending {
  final String fingerprint;

  /// Until the device takes a new ID by itself; null after "Keep waiting".
  final int? minutes;

  const QrdKeyPending(this.fingerprint, this.minutes);

  static QrdKeyPending? parse(String s) {
    try {
      final v = json.decode(s);
      if (v is! Map || v['key'] is! String) return null;
      return QrdKeyPending(v['key'], v['min'] is int ? v['min'] : null);
    } catch (_) {
      return null;
    }
  }

  /// Asks the host process.
  static Future<QrdKeyPending?> now() async =>
      parse(await bind.mainGetCommon(key: _key));

  @override
  bool operator ==(Object other) =>
      other is QrdKeyPending &&
      other.fingerprint == fingerprint &&
      other.minutes == minutes;

  @override
  int get hashCode => Object.hash(fingerprint, minutes);
}

/// Nothing at all unless a key is pending. On the home page and the account page.
class QrdKeyPendingBanner extends StatefulWidget {
  /// What to do once the account has released the key: bind the device again.
  final VoidCallback? onReleased;

  const QrdKeyPendingBanner({Key? key, this.onReleased}) : super(key: key);

  @override
  State<QrdKeyPendingBanner> createState() => _QrdKeyPendingBannerState();
}

class _QrdKeyPendingBannerState extends State<QrdKeyPendingBanner> {
  QrdKeyPending? _pending;
  Timer? _timer;
  bool _releasing = false;

  /// Why the account could not release the key: a translation key.
  String? _refused;

  @override
  void initState() {
    super.initState();
    _poll();
    _timer = Timer.periodic(const Duration(seconds: 10), (_) => _poll());
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  Future<void> _poll() async {
    final now = await QrdKeyPending.now();
    if (mounted && now != _pending) {
      setState(() {
        if (now?.fingerprint != _pending?.fingerprint) _refused = null;
        _pending = now;
      });
    }
  }

  Future<void> _releaseKey() async {
    setState(() {
      _releasing = true;
      _refused = null;
    });
    String code;
    try {
      code = await bind.mainGetCommon(key: _release);
    } catch (e) {
      debugPrint('releasing the key failed: $e');
      code = 'offline';
    }
    if (code == 'ok') widget.onReleased?.call();
    if (!mounted) return;
    setState(() {
      _releasing = false;
      _refused = code == 'ok'
          ? null
          : _releaseTips[code] ?? 'qrd_key_release_not_available';
    });
    await _poll();
  }

  Future<void> _choose(String choice) async {
    await bind.mainSetCommon(key: _key, value: choice);
    await _poll();
  }

  @override
  Widget build(BuildContext context) {
    final p = _pending;
    if (p == null) return const SizedBox.shrink();
    String text(String key, Object value) =>
        translate(key).replaceAll('{}', '$value');
    return Container(
      margin: const EdgeInsets.only(top: 14),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: Colors.orange),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(translate('qrd_key_pending'),
              style: const TextStyle(fontWeight: FontWeight.bold)),
          const SizedBox(height: 6),
          SelectableText(text('qrd_key_pending_tip', p.fingerprint)),
          if (p.minutes != null) ...[
            const SizedBox(height: 6),
            Text(text('qrd_key_auto', p.minutes!)),
          ],
          if (_refused != null) ...[
            const SizedBox(height: 6),
            Text(translate(_refused!),
                style: TextStyle(color: Theme.of(context).colorScheme.error)),
          ],
          const SizedBox(height: 8),
          Wrap(
            spacing: 8,
            runSpacing: 4,
            children: [
              OutlinedButton(
                onPressed: _releasing ? null : _releaseKey,
                child: Text(translate('qrd_key_release')),
              ),
              OutlinedButton(
                onPressed: () => _choose('wait'),
                child: Text(translate('qrd_key_wait')),
              ),
              OutlinedButton(
                onPressed: () => _choose('new-id'),
                child: Text(translate('qrd_key_new_id')),
              ),
            ],
          ),
        ],
      ),
    );
  }
}
