// b31: pure helpers for "change password" (Settings › Account) and for the
// update dialog's channel / publish date. No FFI here, so tests can import it.

/// Same as QRDeskServer `account::MIN_PASSWORD_LEN` (`/api/password` refuses
/// anything shorter with "New password is too short").
///
/// 与 QRDeskServer 的 `account::MIN_PASSWORD_LEN` 相同；更短的会被 `/api/password` 拒绝。
const kQrdMinPasswordLen = 10;

/// Checks the change-password form. Returns the translation key of the first
/// problem, or null when the form can be sent. `{n}` in the key's text is
/// [kQrdMinPasswordLen].
String? validatePasswordChange(String current, String next, String confirm) {
  if (current.isEmpty || next.isEmpty || confirm.isEmpty) {
    return 'qrd_pw_err_empty';
  }
  // Counted in Unicode scalar values, like the server's `chars().count()`.
  if (next.runes.length < kQrdMinPasswordLen) return 'qrd_pw_err_short';
  if (next != confirm) return 'qrd_pw_err_mismatch';
  if (next == current) return 'qrd_pw_err_same';
  return null;
}

/// Outcome of a change-password request, as sorted by
/// [classifyPasswordReply].
enum QrdPasswordResult {
  ok,
  wrongCurrent,
  tooShort,
  tooMany,

  /// The bearer was refused (401): signed out elsewhere, or expired.
  signedOut,
  network,
  failed,
}

/// Maps the answer of `/api/password` -- `{"status": <http>, "ok": true}` or
/// `{"status": <http>, "error": "..."}`, status 0 = no answer -- to a result.
///
/// 把 `/api/password` 的回答归类；status 0 表示没有收到回答。401 一律当作已退出登录。
QrdPasswordResult classifyPasswordReply(Map<String, dynamic> r) {
  final status = r['status'] is num ? (r['status'] as num).toInt() : -1;
  final error = (r['error'] ?? '').toString();
  if (r['ok'] == true && (status == 200 || status == -1)) {
    return QrdPasswordResult.ok;
  }
  if (status == 401) return QrdPasswordResult.signedOut;
  if (status == 429 || error == 'rate_limited') {
    return QrdPasswordResult.tooMany;
  }
  if (error == 'Current password is wrong') {
    return QrdPasswordResult.wrongCurrent;
  }
  if (error == 'New password is too short') return QrdPasswordResult.tooShort;
  if (status == 0) return QrdPasswordResult.network;
  return QrdPasswordResult.failed;
}

/// Translation key for a result (`failed` takes the raw error as `{e}`).
String passwordResultKey(QrdPasswordResult r) => switch (r) {
      QrdPasswordResult.ok => 'qrd_pw_changed',
      QrdPasswordResult.wrongCurrent => 'qrd_pw_err_wrong',
      QrdPasswordResult.tooShort => 'qrd_pw_err_short',
      QrdPasswordResult.tooMany => 'qrd_pw_err_too_many',
      QrdPasswordResult.signedOut => 'qrd_pw_err_signed_out',
      QrdPasswordResult.network => 'qrd_err_transport',
      QrdPasswordResult.failed => 'qrd_pw_err_failed',
    };

/// Whether a change-password result ends the dialog (b86, doc 92 §J J2).
/// `ok` and `signedOut` both leave every token of the account gone, so the
/// device signs out; `ok` then says so in a box with a button that opens the
/// sign-in dialog, `signedOut` only in a short notice. Every other result
/// stays in the form with its message.
///
/// 改密结果是 `ok` 或 `signedOut` 时对话框收场并登出：`ok` 弹出说明框，框里的按钮可打开登录框；
/// `signedOut` 只弹一句提示。其余留在表单里显示对应消息。
bool qrdPasswordResultClosesDialog(QrdPasswordResult r) =>
    r == QrdPasswordResult.ok || r == QrdPasswordResult.signedOut;

/// Translation key of an update channel, or null when missing / unknown
/// (the caller then shows "-", or the raw value for an unknown one).
String? qrdChannelKey(dynamic channel) => switch (channel) {
      'stable' => 'qrd_update_channel_stable',
      'test' => 'qrd_update_channel_test',
      _ => null,
    };

/// `published_at` (unix seconds) as a local `yyyy-MM-dd`; "-" when missing
/// or not a plausible time.
String qrdPublishDate(dynamic publishedAt) {
  final secs = publishedAt is num
      ? publishedAt.toInt()
      : int.tryParse('${publishedAt ?? ''}');
  if (secs == null || secs <= 0) return '-';
  final d = DateTime.fromMillisecondsSinceEpoch(secs * 1000);
  String two(int v) => v.toString().padLeft(2, '0');
  return '${d.year}-${two(d.month)}-${two(d.day)}';
}

/// Channel and publish date of an update state: the offered release's
/// (`available`) first, else the top-level fields. Raw values.
(dynamic, dynamic) qrdUpdateChannelDate(Map s) {
  final a = s['available'];
  dynamic pick(String k) => (a is Map ? a[k] : null) ?? s[k];
  return (pick('channel'), pick('published_at'));
}
