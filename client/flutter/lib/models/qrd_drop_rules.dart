// Files dropped on a session: which of them, under what name, and whether at all.
import 'dart:io';

import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/consts.dart';
import 'package:path/path.dart' as path;

import 'file_model.dart';
import 'model.dart' show ConnType;

/// What was dropped, and what of it cannot be sent.
class QrdDropFiles {
  final List<String> paths;

  /// Absolute paths where there is neither a file nor a folder.
  final List<String> missing;
  const QrdDropFiles(this.paths, this.missing);

  /// What the user should know; null: all of it can be sent.
  String? get hint {
    if (missing.isNotEmpty) {
      return qrdDropText('qrd_drop_unreadable', missing.map(path.basename));
    }
    return paths.isEmpty ? translate('qrd_drop_no_file') : null;
  }
}

String qrdDropText(String key, Iterable<String> names) =>
    translate(key).replaceAll('{names}', names.join(', '));

/// Of [raw] the files and folders. On Linux dropped text comes here too, and
/// looks like a relative path.
QrdDropFiles qrdDropPaths(List<String> raw) {
  final paths = <String>[];
  final missing = <String>[];
  for (final p in raw) {
    if (!path.isAbsolute(p) || paths.contains(p)) continue;
    final type = FileSystemEntity.typeSync(p);
    final usable = type == FileSystemEntityType.file ||
        type == FileSystemEntityType.directory;
    (usable ? paths : missing).add(p);
  }
  return QrdDropFiles(paths, missing);
}

/// A dropped file or folder as `sendFiles` wants it. A link counts as what it
/// points to.
Entry qrdDropEntry(String p) {
  final stat = FileStat.statSync(p);
  final isDirectory = stat.type == FileSystemEntityType.directory;
  return Entry()
    ..entryType = isDirectory ? 0 : 4
    ..path = p
    ..name = path.basename(p)
    ..size = isDirectory || stat.size < 0 ? 0 : stat.size;
}

/// Why files cannot be dropped on this session, as a key to translate; null:
/// they can.
String? qrdDropRefusal(
    {required bool connected,
    required bool viewOnly,
    required ConnType connType,
    required bool mayTransfer}) {
  if (!connected) return 'qrd_drop_no_conn';
  if (viewOnly) return 'qrd_drop_view_only';
  if (connType != ConnType.defaultConn) return 'qrd_drop_screen_only';
  if (!mayTransfer) return 'qrd_drop_no_permission';
  return null;
}

final _windowsForbids = RegExp(r'[\x00-\x1f<>:"/\\|?*]');
final _windowsDevice = RegExp(
    r'^((CON|PRN|AUX|NUL|(COM|LPT)[1-9\u00b9\u00b2\u00b3])(\..*)?|CONIN\$|CONOUT\$|CLOCK\$)$',
    caseSensitive: false,
    dotAll: true);

/// Whether the other side can have a file of this name. For Windows these are
/// the rules of `wf_cliprdr.c`: it would change such a name, or open a device.
bool qrdNameFits(String name, bool isWindows) {
  if (!PathUtil.isSingleName(name, isWindows)) return false;
  return !isWindows ||
      !(name.startsWith(' ') ||
          name.endsWith(' ') ||
          name.endsWith('.') ||
          _windowsForbids.hasMatch(name) ||
          _windowsDevice.hasMatch(name));
}

/// The names in use in one folder of the other side.
class QrdTakenNames {
  /// Windows and macOS take `A.txt` and `a.txt` for the same file.
  final bool ignoreCase;
  final Set<String> _names = {};
  QrdTakenNames({required this.ignoreCase});

  String _fold(String name) => ignoreCase ? name.toLowerCase() : name;

  void add(String name) => _names.add(_fold(name));

  /// Whether writing [name] would touch a file that is there. A file is
  /// written as `name.download` and `name.digest` until it is complete, and
  /// what lies there under these names is emptied first.
  ///
  /// 写 [name] 会不会碰到已有的文件。文件在完成之前先写成 `name.download` 和
  /// `name.digest`，这几个名字下已有的东西都会先被清空。
  bool contains(String name) {
    final n = _fold(name);
    if (['', '.download', '.digest'].any((end) => _names.contains('$n$end'))) {
      return true;
    }
    return ['.download', '.digest'].any((end) =>
        n.endsWith(end) &&
        _names.contains(n.substring(0, n.length - end.length)));
  }
}

/// [name], or `name (1)` and so on if it is taken; null: all of them are.
String? qrdFreeName(String name, QrdTakenNames taken,
    {bool isDirectory = false}) {
  if (!taken.contains(name)) return name;
  final end = isDirectory ? '' : path.extension(name);
  final start = name.substring(0, name.length - end.length);
  for (var i = 1; i <= 999; i++) {
    final next = '$start ($i)$end';
    if (!taken.contains(next)) return next;
  }
  return null;
}

/// The folder for one drop, when the other side is older than b85. Down to the
/// millisecond: two computers may drop something there at the same time.
String qrdDropFolderName(DateTime t) {
  String two(int n) => '$n'.padLeft(2, '0');
  final ms = '${t.millisecond}'.padLeft(3, '0');
  return 'QRDesk ${t.year}-${two(t.month)}-${two(t.day)} '
      '${two(t.hour)}${two(t.minute)}${two(t.second)}-$ms';
}

/// Where the empty folder [emptyDir], somewhere below the folder [item], belongs
/// on the other side: [item] itself becomes [newName] in [destPath]. Null: it is
/// not below it.
///
/// 空文件夹 [emptyDir]（位于文件夹 [item] 之下的某处）在对端归于何处：
/// [item] 自身在 [destPath] 里改名为 [newName]。返回 null：它不在其下。
String? qrdEmptyDirTarget(
    {required String item,
    required String newName,
    required String emptyDir,
    required String destPath,
    required bool isWindows,
    required bool isOtherWindows}) {
  if (!PathUtil.isSingleName(newName, isOtherWindows)) return null;
  final target = PathUtil.join(destPath, newName, isOtherWindows);
  final ctx = isWindows ? PathUtil.windowsContext : PathUtil.posixContext;
  if (ctx.equals(item, emptyDir)) return target;
  return PathUtil.getOtherSidePath(
      item, emptyDir, isWindows, target, isOtherWindows);
}

/// Where a message of the connection for dropped files goes. It must not cover
/// a remote picture that works.
enum QrdDropRoute {
  /// A question that the connection waits for: a box on the page.
  dialog,

  /// Nothing to tell.
  none,

  /// In the panel: it goes on by itself, or somebody over there has to act.
  waiting,

  /// In the panel, with "Retry"; may connect again by itself.
  lost,

  /// In the panel, with "Retry", which only the user presses.
  refused,

  /// In the panel, word for word. Whatever is not known here: otherwise a new
  /// message would only look like waiting for ever.
  note,
}

const _dropDialogs = {
  'input-password',
  're-input-password',
  'input-2fa',
  'session-login',
  'session-re-login',
  'session-login-password',
};

QrdDropRoute qrdDropRoute(String type, String title, String text) {
  if (_dropDialogs.contains(type) || qrdIsQuestion(type)) {
    return QrdDropRoute.dialog;
  }
  if (type == 'qrd-switched' || text == kMsgboxTextWaitingForImage) {
    return QrdDropRoute.none;
  }
  if (type == 'wait-remote-accept-nook' ||
      type == 'connecting' ||
      type == 'qrd-switching') {
    return QrdDropRoute.waiting;
  }
  if (type.startsWith('restarting') || type.startsWith('relay-hint')) {
    return QrdDropRoute.lost;
  }
  if (type == 'error') {
    return title == 'Connection Error' && text != 'Connection not allowed'
        ? QrdDropRoute.lost
        : QrdDropRoute.refused;
  }
  return QrdDropRoute.note;
}
