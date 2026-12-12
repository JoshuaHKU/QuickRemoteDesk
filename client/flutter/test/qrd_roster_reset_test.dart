// C2-07: signing out clears the account roster that peer cards read names from.
import 'package:flutter_hbb/models/model.dart';
import 'package:flutter_hbb/models/server_peers_model.dart';
import 'package:flutter_test/flutter_test.dart';

class _FakeFFI implements FFI {
  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

ServerPeer _peer(String id, String name) => ServerPeer(
    id: id,
    online: true,
    ip: '',
    lastRegMs: 0,
    hostname: '',
    platform: 'Windows',
    name: name);

void main() {
  test('reset empties the roster and notifies listeners', () {
    final model = ServerPeersModel(WeakReference(_FakeFFI()));
    model.debugSetPeers([_peer('111', 'Office PC'), _peer('222', 'Laptop')]);
    expect(model.peers.length, 2);

    var notified = 0;
    model.addListener(() => notified++);
    model.reset();

    expect(model.peers, isEmpty);
    expect(model.error, '');
    expect(notified, 1);
  });
}
