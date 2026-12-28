import 'package:flutter_hbb/common/qrd_port_forward_tab.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  String label(String key) =>
      qrdPortForwardTabLabel(key, (id) => id == '123' ? 'desk' : '?$id');

  test('port forward and RDP to one device have a tab each', () {
    final forward = qrdPortForwardTabKey('123', false);
    final rdp = qrdPortForwardTabKey('123', true);
    expect(forward, isNot(rdp));
    expect(label(forward), 'desk');
    expect(label(rdp), 'desk (RDP)');
  });

  test('an address with a port is not taken for RDP', () {
    expect(label(qrdPortForwardTabKey('rdp:3389', false)), '?rdp:3389');
  });
}
