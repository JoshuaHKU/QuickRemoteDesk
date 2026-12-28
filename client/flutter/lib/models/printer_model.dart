import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/consts.dart';
import 'package:flutter_hbb/models/platform_model.dart';

/// Whether this package carries the remote printer driver (doc 74 A2). The only place
/// that decides if the UI offers to install the printer.
bool isPrinterDriverBundled() =>
    bind.mainGetCommonSync(key: 'is-printer-driver-bundled') == 'true';

/// "Outgoing Print Jobs" in the settings: shown when the printer can be installed, or is
/// installed already (by a package that had the driver).
bool showOutgoingPrintJobs(
        {required bool driverBundled, required bool printerInstalled}) =>
    driverBundled || printerInstalled;

class PrinterOptions {
  String action;
  List<String> printerNames;
  String printerName;

  PrinterOptions(
      {required this.action,
      required this.printerNames,
      required this.printerName});

  static PrinterOptions load() {
    var action = bind.mainGetLocalOption(key: kKeyPrinterIncomingJobAction);
    if (![
      kValuePrinterIncomingJobDismiss,
      kValuePrinterIncomingJobDefault,
      kValuePrinterIncomingJobSelected
    ].contains(action)) {
      action = kValuePrinterIncomingJobDefault;
    }

    final printerNames = getPrinterNames();
    var selectedPrinterName = bind.mainGetLocalOption(key: kKeyPrinterSelected);
    if (!printerNames.contains(selectedPrinterName)) {
      if (action == kValuePrinterIncomingJobSelected) {
        action = kValuePrinterIncomingJobDefault;
        bind.mainSetLocalOption(
            key: kKeyPrinterIncomingJobAction,
            value: kValuePrinterIncomingJobDefault);
        if (printerNames.isEmpty) {
          selectedPrinterName = '';
        } else {
          selectedPrinterName = printerNames.first;
        }
        bind.mainSetLocalOption(
            key: kKeyPrinterSelected, value: selectedPrinterName);
      }
    }

    return PrinterOptions(
        action: action,
        printerNames: printerNames,
        printerName: selectedPrinterName);
  }
}
