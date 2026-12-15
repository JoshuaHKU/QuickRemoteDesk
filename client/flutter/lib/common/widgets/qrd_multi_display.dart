// How to show a host with several displays.
//
// The first time a session to such a host gets its display list, ask once:
// main display only / all displays in one window / one window per display.
// The answer is kept per device (peer option `qrd-multi-display-mode`) and
// applied on later connections; the display menu can change or clear it.

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/consts.dart';
import 'package:flutter_hbb/models/model.dart';
import 'package:flutter_hbb/models/platform_model.dart';

/// Peer option holding the chosen mode, one of [kQrdMultiDisplayModes].
const kPeerOptQrdMultiDisplayMode = 'qrd-multi-display-mode';
const kQrdMultiDisplayModes = ['primary', 'combined', 'separate'];

/// The stored mode for [peerId]; empty when not chosen (or unknown).
String qrdMultiDisplayMode(String peerId) {
  final v =
      bind.mainGetPeerOptionSync(id: peerId, key: kPeerOptQrdMultiDisplayMode);
  return kQrdMultiDisplayModes.contains(v) ? v : '';
}

/// Stores [mode] for [peerId]; empty clears it.
Future<void> qrdSetMultiDisplayMode(String peerId, String mode) =>
    bind.mainSetPeerOption(
        id: peerId, key: kPeerOptQrdMultiDisplayMode, value: mode);

/// Called once per session after the first display list (not from cache).
Future<void> qrdMaybeChooseDisplays(FFI ffi) async {
  final pi = ffi.ffiModel.pi;
  final id = ffi.id;
  if (!(isDesktop || isWebDesktop) ||
      ffi.connType != ConnType.defaultConn ||
      !pi.isSupportMultiDisplay ||
      pi.displays.length < 2) {
    return;
  }
  // "Use all my displays" already lays the displays out over local screens;
  // a window opened for one display is not asked again.
  if (bind.sessionGetUseAllMyDisplaysForTheRemoteSession(
          sessionId: ffi.sessionId) ==
      'Y') {
    return;
  }
  if (bind.peerGetSessionsCount(id: id, connType: ffi.connType.index) > 1) {
    return;
  }
  var mode = qrdMultiDisplayMode(id);
  if (mode.isEmpty) {
    mode = await _ask(ffi) ?? '';
    if (mode.isEmpty) return;
    await qrdSetMultiDisplayMode(id, mode);
  }
  qrdApplyMultiDisplayMode(ffi, mode);
}

/// Opens the displays of [ffi]'s session as [mode] says.
void qrdApplyMultiDisplayMode(FFI ffi, String mode) {
  final pi = ffi.ffiModel.pi;
  switch (mode) {
    case 'primary':
      if (pi.currentDisplay != 0) openMonitorInTheSameTab(0, ffi, pi);
    case 'combined':
      if (pi.currentDisplay != kAllDisplayValue) {
        openMonitorInTheSameTab(kAllDisplayValue, ffi, pi);
      }
    case 'separate':
      if (pi.currentDisplay != 0) openMonitorInTheSameTab(0, ffi, pi);
      for (var i = 1; i < pi.displays.length; i++) {
        openMonitorInNewTabOrWindow(i, ffi.id, pi);
      }
  }
}

/// Asks how to show the peer's several displays (primary only, combined,
/// one window each); null when the dialog is cancelled.
Future<String?> _ask(FFI ffi) async {
  final n = ffi.ffiModel.pi.displays.length;
  var mode = 'primary';
  return ffi.dialogManager.show<String>((setState, close, context) {
    Widget option(String m, String title, String sub) => RadioListTile<String>(
          value: m,
          groupValue: mode,
          dense: true,
          contentPadding: EdgeInsets.zero,
          onChanged: (v) => setState(() => mode = v ?? mode),
          title: Text(translate(title)),
          subtitle: Text(translate(sub)),
        );
    submit() => close(mode);
    return CustomAlertDialog(
      title: Text(
          translate('qrd_multi_display_title').replaceAll('{n}', n.toString())),
      content: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 420),
        child: Column(mainAxisSize: MainAxisSize.min, children: [
          option('primary', 'qrd_md_primary', 'qrd_md_primary_tip'),
          option('combined', 'qrd_md_combined', 'qrd_md_combined_tip'),
          option('separate', 'qrd_md_separate', 'qrd_md_separate_tip'),
          const SizedBox(height: 6),
          Text(translate('qrd_md_remember_tip'),
              style: Theme.of(context).textTheme.bodySmall),
        ]),
      ),
      actions: [dialogButton('OK', onPressed: submit)],
      onSubmit: submit,
      onCancel: () => close(null),
    );
  });
}
