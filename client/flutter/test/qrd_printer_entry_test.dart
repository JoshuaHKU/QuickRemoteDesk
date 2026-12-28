import 'dart:io';

import 'package:flutter_hbb/models/printer_model.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('outgoing print jobs: hidden only when nothing can be done there', () {
    expect(showOutgoingPrintJobs(driverBundled: false, printerInstalled: false),
        isFalse);
    expect(showOutgoingPrintJobs(driverBundled: true, printerInstalled: false),
        isTrue);
    // Installed by an older package: still reported as ready.
    expect(showOutgoingPrintJobs(driverBundled: false, printerInstalled: true),
        isTrue);
  });

  test('both pages ask the same question before offering the installation', () {
    for (final page in ['install_page.dart', 'settings/host_tab.dart']) {
      final src = File('lib/desktop/pages/$page').readAsStringSync();
      expect(src, contains('isPrinterDriverBundled()'), reason: page);
    }
  });
}
