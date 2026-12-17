// Doc 43 FL-03: the question asked before a qrdesk:// link opens a session.

import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';

/// `id[@server][?key=...]` (also `id/r[@server]`) as the parts to show.
({String id, String server}) qrdSplitLinkId(String full) {
  var s = full;
  final q = s.indexOf('?');
  if (q >= 0) s = s.substring(0, q);
  final at = s.indexOf('@');
  final server = at >= 0 ? s.substring(at + 1) : '';
  var id = at >= 0 ? s.substring(0, at) : s;
  if (id.endsWith('/r')) id = id.substring(0, id.length - 2);
  return (id: id, server: server);
}

/// Whether a link must be confirmed. Switching sides starts a session through
/// such a link too; its code is checked before the login (client.rs
/// `handle_hash`), so a plain one, without server, key or password, needs none.
/// Only for remote desktop: the other kinds never pass the code on.
bool qrdLinkNeedsConfirm(UriLinkType type, String id,
        {String? password, String? switchUuid}) =>
    type != UriLinkType.remoteDesktop ||
    switchUuid == null ||
    password != null ||
    id.contains('@') ||
    id.contains('?');

String _kind(UriLinkType t) => switch (t) {
      UriLinkType.remoteDesktop => 'Connect',
      UriLinkType.fileTransfer => 'Transfer file',
      UriLinkType.viewCamera => 'View camera',
      UriLinkType.portForward => 'TCP tunneling',
      UriLinkType.rdp => 'RDP',
      UriLinkType.terminal => 'Terminal',
    };

List<String>? _asking;

/// Shows the main window and asks; [args] run again on "Connect". The same link
/// can arrive twice at start (uni_links and the command line): asked once.
Future<void> qrdConfirmLink(UriLinkType type, String fullId, bool hasPassword,
    List<String> args) async {
  if (listEquals(_asking, args)) return;
  _asking = List.from(args);
  try {
    // At a cold start the window and its overlay come up after the link.
    for (var i = 0; i < 100 && !gFFI.dialogManager.ready; i++) {
      await Future.delayed(const Duration(milliseconds: 100));
    }
    windowOnTop(null);
    final p = qrdSplitLinkId(fullId);
    final ok = await gFFI.dialogManager.show<bool>((setState, close, context) {
      Widget line(String k, String v) => Padding(
            padding: const EdgeInsets.only(top: 8),
            child: SelectableText('${translate(k)}: $v'),
          );
      return CustomAlertDialog(
        title: Text(translate(_kind(type))),
        content: ConstrainedBox(
          constraints: const BoxConstraints(minWidth: 380, maxWidth: 440),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(translate('qrd_url_ask')),
              line('ID', p.id),
              if (p.server.isNotEmpty) ...[
                line('ID Server', p.server),
                Padding(
                  padding: const EdgeInsets.only(top: 12),
                  child: Text(translate('qrd_url_other_server'),
                      style: TextStyle(
                          color: Theme.of(context).colorScheme.error)),
                ),
              ],
              if (hasPassword) line('Password', '******'),
            ],
          ),
        ),
        actions: [
          dialogButton('Cancel',
              onPressed: () => close(false), isOutline: true),
          dialogButton('Connect', onPressed: () => close(true)),
        ],
        onCancel: () => close(false),
      );
    });
    if (ok == true) handleUriLink(cmdArgs: args);
  } catch (e) {
    debugPrint('link not opened: $e');
  } finally {
    _asking = null;
  }
}
