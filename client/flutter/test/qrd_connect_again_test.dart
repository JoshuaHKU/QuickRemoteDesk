import 'package:flutter_hbb/common/qrd_connect_again.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  QrdConnectAgain act(String? state, {bool retry = false, bool fv = false}) =>
      qrdConnectAgain(connState: state, retryPending: retry, unlocking: fv);

  test('only an ended session is reconnected', () {
    expect(act('disconnected'), QrdConnectAgain.reconnect);
    expect(act('connected'), QrdConnectAgain.raise);
    expect(act('connecting'), QrdConnectAgain.raise);
    expect(act(null), QrdConnectAgain.raise);
    expect(act(''), QrdConnectAgain.raise);
  });

  test('a tab that reconnects by itself is left alone', () {
    expect(act('disconnected', retry: true), QrdConnectAgain.raise);
    expect(act('disconnected', fv: true), QrdConnectAgain.raise);
  });

  test('the reconnect carries what the request gives, and only that', () {
    expect(qrdLoginOfRequest({'type': 1, 'id': 'x', 'password': null}), {});
    expect(
        qrdLoginOfRequest({
          'id': 'x',
          'password': 'p',
          'isSharedPassword': true,
          'connToken': 't',
          'switch_uuid': 'u',
          'viewOnly': true,
          'forceRelay': true,
        }),
        {
          'password': 'p',
          'isSharedPassword': true,
          'connToken': 't',
          'switch_uuid': 'u',
          'viewOnly': true
        });
  });
}
