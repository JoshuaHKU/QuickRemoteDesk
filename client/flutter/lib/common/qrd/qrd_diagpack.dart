import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:path_provider/path_provider.dart';

import '../../common.dart';
import '../../models/platform_model.dart';

/// The message for a finished or failed package, from the state that `qrd_diag_pack.rs` gives;
/// null while it is being made.
String? qrdDiagPackMessage(
    Map<String, dynamic> state, String Function(String) tr) {
  switch (state['state']) {
    case 'ready':
      final n = (state['missing'] as num?)?.toInt() ?? 0;
      return n == 0
          ? ''
          : tr('qrd_diagpack_partial').replaceFirst('{}', n.toString());
    case 'failed':
      return '${tr('Failed')}: ${state['error']}';
    default:
      return null;
  }
}

/// Hands [text] to [copy] as [scrub] returns it, and tells whether it did. If [scrub] fails, that
/// is, gives nothing or throws, nothing is copied: never the original.
///
/// 把 [scrub] 处理过的 [text] 交给 [copy]，并返回是否已复制。脱敏失败（返回空或抛出异常）时什么都不复制，
/// 绝不复制原文。
Future<bool> qrdCopyScrubbed(String text, Future<String> Function(String) scrub,
    Future<void> Function(String) copy) async {
  final String scrubbed;
  try {
    scrubbed = await scrub(text);
  } catch (_) {
    return false;
  }
  if (scrubbed.trim().isEmpty) return false;
  await copy(scrubbed);
  return true;
}

/// The name proposed for the file; nothing about this device in it.
String qrdDiagPackFileName(DateTime t) {
  String two(int n) => n.toString().padLeft(2, '0');
  return 'QRDesk-diagnostics-${t.year}${two(t.month)}${two(t.day)}-'
      '${two(t.hour)}${two(t.minute)}.zip';
}

/// How far it is, from 0 to 1; null if that cannot be told.
double? qrdDiagPackProgress(Map<String, dynamic>? state) {
  final done = (state?['done'] as num?) ?? 0;
  final total = (state?['total'] as num?) ?? 0;
  // The last bit is packing.
  return total <= 0 ? null : (done / total).clamp(0.0, 0.99).toDouble();
}

/// Where to save, once [chosen] has its ending. The system asked about [chosen] itself; if the
/// ending makes it another file, and that is there already, [replace] is asked. Null: not to be
/// saved.
///
/// 补上扩展名之后的保存位置。系统只对 [chosen] 本身问过是否覆盖；补了扩展名就是另一个文件，如果它已
/// 存在，要再问 [replace]。返回 null 表示不保存。
Future<String?> qrdDiagPackPath(
    String chosen,
    FutureOr<bool> Function(String) exists,
    Future<bool> Function(String) replace) async {
  if (chosen.toLowerCase().endsWith('.zip')) return chosen;
  final path = '$chosen.zip';
  return !await exists(path) || await replace(path) ? path : null;
}

/// For a system without a program that shows a save dialog: tries [folders] in turn, with [saveNew]
/// (`OK:<path>` or `ERR:<why>`), which replaces nothing. Returns the last answer.
///
/// 系统里没有能显示保存对话框的程序时用：依次尝试 [folders]，由 [saveNew] 保存（返回 `OK:<路径>` 或
/// `ERR:<原因>`），它不会覆盖任何文件。返回最后一次的结果。
Future<String> qrdSaveWithoutDialog(List<Future<String?> Function()> folders,
    String name, Future<String> Function(String path) saveNew) async {
  var answer = 'ERR:';
  for (final folder in folders) {
    try {
      final dir = await folder();
      if (dir == null || dir.isEmpty) continue;
      answer = await saveNew('$dir${Platform.pathSeparator}$name');
      if (answer.startsWith('OK:')) return answer;
    } catch (e) {
      debugPrint('no such folder: $e');
    }
  }
  return answer;
}

/// The user's folder for downloads, then the home folder. The first needs `xdg-user-dir` on Linux and
/// fails without it.
List<Future<String?> Function()> qrdFoldersWithoutDialog() {
  final home = Platform.environment[isWindows ? 'USERPROFILE' : 'HOME'];
  return [
    () async => (await getDownloadsDirectory())?.path,
    if (home != null) () async => '$home${Platform.pathSeparator}Downloads',
    () async => home,
  ];
}

/// Asks whether the file may be replaced. Over the open dialog, which stays.
Future<bool> _askReplace(BuildContext context, String path) async {
  final answer = await showDialog<bool>(
    context: context,
    builder: (context) => AlertDialog(
      content: Text('${translate('qrd_diagpack_replace')}\n\n$path'),
      actions: [
        dialogButton('Cancel',
            onPressed: () => Navigator.of(context).pop(false), isOutline: true),
        dialogButton('OK', onPressed: () => Navigator.of(context).pop(true)),
      ],
    ),
  );
  return answer ?? false;
}

Future<Map<String, dynamic>> _command(String command) async {
  try {
    return jsonDecode(await bind.mainGetCommon(key: 'qrd-diagpack-$command'));
  } catch (_) {
    return {'state': 'failed', 'error': ''};
  }
}

/// Doc 72 §4: makes the package, shows what is in it, and saves it where the user wants.
///
/// 文档 72 §4：生成诊断包，给用户看内容清单，再保存到用户选的位置。
void showQrdDiagPackDialog() {
  var days = 3;
  Map<String, dynamic>? state;
  Timer? timer;
  var closed = false;
  // Where it was saved without a dialog.
  String? savedTo;

  gFFI.dialogManager.show((setState, close, context) {
    final working = state != null && state!['state'] == 'working';
    final ready = state != null && state!['state'] == 'ready';
    final message =
        state == null ? null : qrdDiagPackMessage(state!, translate);

    void cancel() {
      closed = true;
      timer?.cancel();
      // Also stops one that is being made, and frees the finished one.
      bind.mainGetCommon(key: 'qrd-diagpack-drop');
      close();
    }

    Future<void> poll() async {
      final s = await _command('state');
      if (closed) return;
      setState(() => state = s);
      if (s['state'] == 'working') {
        timer = Timer(const Duration(milliseconds: 500), poll);
      }
    }

    Future<void> start() async {
      setState(() => state = {'state': 'working'});
      await _command('start:$days');
      if (!closed) await poll();
    }

    void failed(String answer) =>
        showToast('${translate('Failed')}: ${answer.replaceFirst('ERR:', '')}');

    // The place stays on screen until the window is closed: nobody chose it.
    Future<void> saveWithoutDialog(String name) async {
      final answer = await qrdSaveWithoutDialog(qrdFoldersWithoutDialog(), name,
          (path) => bind.mainGetCommon(key: 'qrd-diagpack-save-new:$path'));
      if (!answer.startsWith('OK:')) return failed(answer);
      if (!closed) setState(() => savedTo = answer.substring(3));
    }

    Future<void> save() async {
      final name = qrdDiagPackFileName(DateTime.now());
      final String? path;
      try {
        path = await FilePicker.platform.saveFile(
          dialogTitle: translate('qrd_diagpack_export'),
          fileName: name,
          allowedExtensions: ['zip'],
          type: FileType.custom,
        );
      } catch (e) {
        // Linux without zenity, kdialog and qarma.
        debugPrint('no save dialog: $e');
        if (!closed) await saveWithoutDialog(name);
        return;
      }
      if (path == null || closed || !context.mounted) return;
      final to = await qrdDiagPackPath(
          path,
          (p) async =>
              await FileSystemEntity.type(p) != FileSystemEntityType.notFound,
          (p) => _askReplace(context, p));
      if (to == null || closed) return;
      final answer = await bind.mainGetCommon(key: 'qrd-diagpack-save:$to');
      if (answer == 'OK') {
        showToast(translate('Successful'));
        if (!closed) cancel();
      } else {
        failed(answer);
      }
    }

    return CustomAlertDialog(
      title: Text(translate('qrd_diagpack_export')),
      contentBoxConstraints: const BoxConstraints(minWidth: 460, maxWidth: 560),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(translate('qrd_diagpack_tip')),
          const SizedBox(height: 12),
          Row(children: [
            Text('${translate('qrd_diagpack_days')}: '),
            for (final d in const [1, 3, 7])
              Padding(
                padding: const EdgeInsets.only(right: 8),
                child: ChoiceChip(
                  label: Text('$d'),
                  selected: days == d,
                  onSelected: working
                      ? null
                      : (_) => setState(() {
                            days = d;
                            // What is shown is of another range.
                            state = null;
                            savedTo = null;
                          }),
                ),
              ),
          ]),
          if (working)
            Padding(
                padding: const EdgeInsets.only(top: 16),
                child:
                    LinearProgressIndicator(value: qrdDiagPackProgress(state))),
          if (message != null && message.isNotEmpty)
            Padding(
              padding: const EdgeInsets.only(top: 12),
              child: Text(message,
                  style: TextStyle(color: ready ? null : Colors.red)),
            ),
          if (ready)
            Container(
              margin: const EdgeInsets.only(top: 12),
              constraints: const BoxConstraints(maxHeight: 260),
              child: SingleChildScrollView(
                child: SelectableText('${state!['manifest']}',
                    style:
                        const TextStyle(fontSize: 12, fontFamily: 'monospace')),
              ),
            ),
          if (savedTo != null)
            Padding(
              padding: const EdgeInsets.only(top: 12),
              child: SelectableText(
                  '${translate('qrd_diagpack_saved_to')}\n$savedTo'),
            ),
        ],
      ),
      actions: savedTo != null
          ? [dialogButton('OK', onPressed: cancel)]
          : [
              dialogButton('Cancel', onPressed: cancel, isOutline: true),
              dialogButton(ready ? 'Save as' : 'OK',
                  onPressed: working ? null : (ready ? save : start)),
            ],
      onCancel: cancel,
    );
  });
}
