import 'package:flutter_hbb/desktop/pages/settings/settings_page.dart';
import 'package:flutter_test/flutter_test.dart';

// The same cases as qrd_port_map.rs `qrd_port_map_reads_the_port_option`.
void main() {
  test('forwarded UDP ports are a port or a short range', () {
    for (final ok in ['41130', ' 41130 ', '41130-41133', '41130 - 41193']) {
      expect(qrdUdpPortsValid(ok), isTrue, reason: ok);
    }
    for (final bad in [
      '', '0', '80', '1023', '70000', '41133-41130', '2000-3000', 'a',
      '41130-', '-5', '41130,41131', //
    ]) {
      expect(qrdUdpPortsValid(bad), isFalse, reason: bad);
    }
  });
}
