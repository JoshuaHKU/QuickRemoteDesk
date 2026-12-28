// legacy 1.8: one error model for every QRDeskServer call made by
// the UI. The user sees a translated message for a known code; the raw detail
// (which can contain the server URL or a transport error) only goes to the log.

import 'dart:convert';

import 'package:flutter/foundation.dart';

/// Codes the UI has messages for (`qrd_err_<code>` translation keys). Anything
/// else is shown as `server_error`. Keep in step with `dynamic_key_families`
/// in client/src/lang.rs and test/qrd_error_codes_test.dart.
const kQrdErrorCodes = <String>{
  'not_logged_in',
  'forbidden',
  'offline',
  'https_required',
  'login_required',
  'rate_limited',
  'bad_url',
  'bad_ip',
  'server_error',
  'unsupported',
  'transport',
  'qrd_api_unavailable',
  'no_mac',
  'no_proxy',
  'already_online',
  'not_found',
  'up_to_date',
  'too_old',
  'unknown_version',
  'disabled',
  'stale_request',
  'self_connect',
  'insecure_api_server',
};

/// The translation key for an error code.
String qrdErrorKey(String? code) =>
    'qrd_err_${kQrdErrorCodes.contains(code) ? code : 'server_error'}';

/// Outcome of a QRDeskServer call: [data] on success, else an error [code]
/// (see [kQrdErrorCodes]) and a raw [detail] meant for the log only.
class QrdResult<T> {
  final bool ok;
  final T? data;
  final String code;
  final String detail;

  const QrdResult.success(this.data)
      : ok = true,
        code = '',
        detail = '';
  const QrdResult.failure(this.code, [this.detail = ''])
      : ok = false,
        data = null;

  /// The translation key to show for [code] (see [qrdErrorKey]).
  String get errorKey => qrdErrorKey(code);

  @override
  String toString() =>
      ok ? 'ok' : 'error $code${detail.isEmpty ? '' : ' ($detail)'}';
}

/// `{"error":"code"}` (1.7 style and most server answers) or
/// `{"error":{"code":..,"detail":..}}` (1.8 user_api). Null when there is none.
QrdResult<T>? _errorOf<T>(dynamic e) {
  if (e == null) return null;
  if (e is Map) {
    final code = (e['code'] ?? '').toString();
    return QrdResult.failure(
        code.isEmpty ? 'server_error' : code, (e['detail'] ?? '').toString());
  }
  final s = e.toString();
  // A bare word is a code; a sentence is a detail of an unknown failure.
  if (RegExp(r'^[a-z_]+$').hasMatch(s)) return QrdResult.failure(s);
  if (s == 'Stale request') return QrdResult.failure('stale_request', s);
  return QrdResult.failure('server_error', s);
}

/// Error code (see [kQrdErrorCodes]) for an HTTP status without an `error`
/// body.
String _statusCode(int status) {
  switch (status) {
    case 401:
      return 'not_logged_in';
    case 403:
      return 'forbidden';
    case 404:
      return 'not_found';
    case 426:
      return 'https_required';
    case 429:
      return 'rate_limited';
  }
  return 'server_error';
}

/// Parses what `qrd-user-api:` answered: `{"status":n,"body":...}` or a local
/// error. A body carrying `error` is a failure even with HTTP 200 (several
/// endpoints answer 200 with `{"error":...}`).
QrdResult<dynamic> parseQrdAnswer(dynamic v) {
  if (v is! Map) return const QrdResult.failure('transport', 'bad response');
  final local = _errorOf<dynamic>(v['error']);
  if (local != null) return local;
  final body = v['body'];
  if (body is Map && body.containsKey('error')) {
    final e = _errorOf<dynamic>(body['error']);
    if (e != null) return e;
  }
  final status = (v['status'] is num) ? (v['status'] as num).toInt() : 0;
  if (status >= 400) return QrdResult.failure(_statusCode(status), '$status');
  return QrdResult.success(body);
}

/// [parseQrdAnswer] on a JSON string; undecodable input is a `transport` error.
QrdResult<dynamic> parseQrdAnswerJson(String raw) {
  try {
    return parseQrdAnswer(jsonDecode(raw));
  } catch (e) {
    return QrdResult.failure('transport', e.toString());
  }
}

/// Logs a failed [r] with its raw detail; successful results are ignored.
void logQrdError(String what, QrdResult r) {
  if (!r.ok) debugPrint('qrd: $what failed: ${r.code} ${r.detail}');
}

// ---------------------------------------------------------------- update entries

/// The update state (from `qrdUpdateCommand`) offers a build to show: there is
/// one, checking is on, and it was not skipped (unless it is already on its way).
bool qrdUpdateOffered(Map s) {
  final a = s['available'];
  if (s['enabled'] != true || s['check'] == false || a is! Map) return false;
  if (a['skipped'] == true &&
      !['downloading', 'waiting', 'installing'].contains(s['phase'])) {
    return false;
  }
  return true;
}

/// The build whose update was undone, when the state [s] has one: the window says so, not only
/// that there is a new version.
int? qrdUpdateRolledBack(Map s) {
  final b = s['rolled_back'];
  // Not while the next attempt is on its way.
  if (b is! num ||
      ['downloading', 'waiting', 'installing'].contains(s['phase'])) {
    return null;
  }
  return b.toInt();
}

/// The last update failed, and not even the old files are all back. Not while the next attempt is
/// on its way.
bool qrdUpdateNotRestored(Map s) =>
    s['not_restored'] == true &&
    !['downloading', 'waiting', 'installing'].contains(s['phase']);

/// Which disk has too little room for the update, and how many MB it needs and has.
({String disk, int need, int free})? qrdUpdateNoRoom(Map s) {
  final r = s['no_room'];
  if (s['phase'] != 'failed' || r is! Map) return null;
  final need = r['need_mb'], free = r['free_mb'];
  if (need is! num || free is! num) return null;
  return (disk: '${r['volume']}', need: need.toInt(), free: free.toInt());
}

/// `/api/qrd/update/device` says a newer build can be pushed to that device.
bool qrdCanPushUpdate(Map info) {
  final latest = info['latest'];
  final build = info['build'];
  return latest is Map &&
      latest['build'] is num &&
      build is num &&
      (latest['build'] as num) > build &&
      info['online'] == true &&
      info['enabled'] == true;
}

/// "from → to" for the menu entry, from a `/api/qrd/update/device` answer.
({int from, String to})? qrdPushOffer(Map info) {
  if (!qrdCanPushUpdate(info)) return null;
  final latest = info['latest'] as Map;
  final v = (latest['version'] ?? '').toString();
  return (
    from: (info['build'] as num).toInt(),
    to: v.isEmpty ? '${latest['build']}' : '$v (${latest['build']})',
  );
}
