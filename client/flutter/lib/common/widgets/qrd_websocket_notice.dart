import 'package:flutter/material.dart';

/// What the network settings show about "Use WebSocket" (design 63 item 6). With our servers
/// it needs a reverse proxy that hardly anybody has, and without one nothing connects.
enum QrdWebSocketRow { hidden, notice, toggle }

/// [hideOption] is the built-in option `hide-websocket-settings`: "N" brings the switch back,
/// "Y" hides everything. The option `allow-websocket` itself keeps working in any case.
QrdWebSocketRow qrdWebSocketRow(
    {required bool isWeb, required String hideOption, required bool on}) {
  if (isWeb || hideOption == 'Y') return QrdWebSocketRow.hidden;
  if (hideOption == 'N') return QrdWebSocketRow.toggle;
  return on ? QrdWebSocketRow.notice : QrdWebSocketRow.hidden;
}

/// For a device where it is still on: what that means, and one click to turn it off.
class QrdWebSocketNotice extends StatelessWidget {
  final String text;
  final String buttonText;

  /// Null: the settings are locked, or the option is fixed.
  final VoidCallback? onTurnOff;

  const QrdWebSocketNotice(
      {Key? key,
      required this.text,
      required this.buttonText,
      required this.onTurnOff})
      : super(key: key);

  @override
  Widget build(BuildContext context) {
    return ListTile(
      leading: const Icon(Icons.warning_amber_rounded, color: Colors.orange),
      title: Text(text, style: const TextStyle(fontSize: 13)),
      trailing: OutlinedButton(onPressed: onTurnOff, child: Text(buttonText)),
      contentPadding: const EdgeInsets.symmetric(horizontal: 16),
      minLeadingWidth: 0,
      horizontalTitleGap: 10,
    );
  }
}
