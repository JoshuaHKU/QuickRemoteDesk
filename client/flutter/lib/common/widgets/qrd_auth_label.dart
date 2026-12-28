import 'package:flutter/material.dart';

import '../../common.dart';
import '../../models/qrd_cm_activity.dart';
import '../../models/server_model.dart';

/// The words, as keys, for how the controller was let in: from a browser and what for, and by which
/// means (same account, permanent password, one-time password, accepted, switched sides).
List<String> qrdAuthLabelKeys(Client client) => [
      if (client.fromBrowser)
        // The connection that carries files is one of its own, beside the one with the screen.
        client.type_() == ClientType.file
            ? 'qrd_cm_browser_files'
            // Whoever is asked to accept it reads that it includes files (doc 71 §6.3).
            : client.webFilesOffered && !client.authorized
                ? 'qrd_cm_from_browser_with_files'
                : 'qrd_cm_from_browser',
      qrdAuthKindKey(client.authKind),
    ].where((k) => k.isNotEmpty).toList();

/// Small label with [text]. Goes on in the next line where the window is narrow.
///
/// 认证方式小标签；窗口窄时换行，不截断。
class QrdAuthLabel extends StatelessWidget {
  final String text;
  final bool onDark;

  const QrdAuthLabel(this.text, {super.key, this.onDark = false});

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 1),
      decoration: BoxDecoration(
        color: onDark ? Colors.white.withOpacity(0.22) : MyTheme.tint(context),
        borderRadius: BorderRadius.circular(8),
      ),
      child: Text(
        text,
        maxLines: 3,
        overflow: TextOverflow.ellipsis,
        style: TextStyle(
            fontSize: 11,
            color: onDark ? Colors.white : MyTheme.tintText(context)),
      ),
    );
  }
}

/// [children] side by side where they fit, else below each other: none is cut for another.
///
/// 放得下就并排，放不下就换行，不为了一个而截断另一个。
class QrdSideOrBelow extends StatelessWidget {
  final List<Widget> children;

  const QrdSideOrBelow({super.key, required this.children});

  @override
  Widget build(BuildContext context) => Wrap(
        spacing: 6,
        runSpacing: 3,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: children,
      );
}
