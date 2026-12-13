// Doc 29d [05]: every error code the Rust side answers the UI with
// (`api_error` in client/src/hbbs_http/qrd_api.rs, plus the transport codes of
// `user_api`) is either shown with its own message or deliberately left to
// fall back to `server_error`.
import 'package:flutter_hbb/common/qrd/qrd_api.dart';
import 'package:flutter_test/flutter_test.dart';

/// The codes `user_api` returns itself. Keep in step with qrd_api.rs: a new
/// `api_error("…")` there goes here.
const _rustCodes = <String>[
  'bad_request',
  'forbidden',
  'qrd_api_unavailable',
  'not_logged_in',
  'insecure_api_server',
  'transport',
  'offline',
];

/// Codes that are a bug in this client, not something the user can act on:
/// shown as `server_error` on purpose.
const _unmappedOnPurpose = <String>{'bad_request'};

void main() {
  test('every Rust error code has a message or is unmapped on purpose', () {
    for (final c in _rustCodes) {
      final mapped = kQrdErrorCodes.contains(c);
      final unmapped = _unmappedOnPurpose.contains(c);
      expect(mapped != unmapped, isTrue,
          reason: '$c: mapped=$mapped, unmapped on purpose=$unmapped');
    }
  });

  test('insecure_api_server has its own key', () {
    expect(qrdErrorKey('insecure_api_server'), 'qrd_err_insecure_api_server');
  });

  test('bad_request falls back to server_error', () {
    expect(qrdErrorKey('bad_request'), 'qrd_err_server_error');
  });
}
