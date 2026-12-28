// Files dropped on the remote picture of one page: the connection that takes them to the
// Downloads folder of the other side (doc 89e §2.2). The transfers themselves are in
// `ffi.fileModel.jobController.jobTable`, as in a file transfer window.
//
// 拖到某一页远端画面上的文件：由该连接送到对端的 Downloads 文件夹（文档 89e §2.2）。
// 传输本身记在 `ffi.fileModel.jobController.jobTable`，与文件传输窗口一致。
import 'dart:async';
import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/consts.dart';
import 'package:path/path.dart' as path;

import 'file_model.dart';
import 'model.dart';
import 'platform_model.dart';
import 'qrd_drop_rules.dart';

enum QrdDropLink { off, connecting, ready, lost, refused }

class QrdDropModel extends ChangeNotifier {
  /// Without an answer: say what may be the reason, and give up.
  static const quietAfter = 15;
  static const giveUpAfter = 60;

  /// With nothing to do: disconnect.
  static const idleAfter = 60;

  final String id;

  /// Why nothing can be dropped now, see [qrdDropRefusal].
  final String? Function() refusal;
  final String? Function() connToken;
  final bool? forceRelay;

  /// Where questions about a password and the like are shown.
  final OverlayKeyState Function() overlay;
  final FFI Function() _newFfi;

  QrdDropModel(
      {required this.id,
      required this.refusal,
      required this.connToken,
      required this.overlay,
      this.forceRelay,
      FFI Function()? newFfi})
      : _newFfi = newFfi ?? (() => FFI(null));

  late final FFI ffi = _newFfi()
    ..ffiModel.qrdEvents = _onEvent
    ..dialogManager.qrdGuest =
        (heading: translate('Transfer file'), close: _refusedByUser);
  bool _used = false;

  List<JobProgress> get jobs =>
      _used ? ffi.fileModel.jobController.jobTable : const [];

  /// Dropped, and not handed to the connection yet.
  final List<String> waiting = [];

  QrdDropLink link = QrdDropLink.off;

  /// What the user should know about the connection or the last drop.
  String note = '';
  bool collapsed = false;

  /// Transfers that were cancelled without a connection.
  final Set<int> _left = {};

  String? _dir;
  bool _listing = false;
  bool _connectedOnce = false;
  final List<String> _handedOut = [];

  /// The transfers that the core can go on with in this connection, those that
  /// the user wants to go on, and whether they were compared with the table.
  final Map<int, Map<String, dynamic>> _restored = {};
  final Set<int> _wanted = {};
  bool _settled = false;

  /// What each transfer is of, and the names that files of a folder got instead
  /// of their own.
  final Map<int, Entry> _entries = {};
  final Map<int, List<String>> _renamed = {};

  /// The host never writes over a file (b85 and later).
  bool _hostKeeps = false;

  /// The transfers into a folder that was made for them, see [_send].
  final Set<int> _inOwnFolder = {};
  final List<Future<void>> _cancels = [];
  Future<void> _closing = Future.value();
  bool _disposed = false;

  bool get _isWindows => ffi.ffiModel.pi.platform == kPeerPlatformWindows;
  FileController get _local => ffi.fileModel.localController;
  JobController get _jobs => ffi.fileModel.jobController;
  Iterable<JobProgress> get _running =>
      jobs.where((j) => j.state == JobState.inProgress);

  bool get visible => waiting.isNotEmpty || jobs.isNotEmpty || note.isNotEmpty;

  /// Whether a question of this connection covers the page.
  bool get asking => _used && ffi.dialogManager.qrdAnyOpen;

  /// What would be lost with the page.
  int get unfinished => waiting.length + _running.length;

  QrdDropHover hover() {
    final reason = refusal();
    return (ok: reason == null, text: translate(reason ?? 'qrd_drop_here'));
  }

  void drop(List<String> raw) {
    final reason = refusal();
    if (reason != null) {
      // No connection is made only to be told the same.
      showToast(translate(reason));
      return;
    }
    final files = qrdDropPaths(raw);
    note = files.hint ?? '';
    waiting.addAll(files.paths.where((p) => !waiting.contains(p)));
    collapsed = false;
    if (files.paths.isNotEmpty) _go();
    _tell();
  }

  void _go() {
    switch (link) {
      case QrdDropLink.ready:
        if (!_listing) _list(_dir);
        break;
      case QrdDropLink.connecting:
        break;
      case QrdDropLink.off:
      case QrdDropLink.lost:
      case QrdDropLink.refused:
        connect();
    }
  }

  // ---- the connection

  /// "Retry" for the whole connection.
  void retryAll() {
    for (final j in jobs) {
      if (j.state == JobState.error && j.err == 'qrd_drop_unfinished') {
        _wanted.add(j.id);
      }
    }
    if (_hasWork) {
      connect();
    } else {
      note = '';
      _disconnect();
      _tell();
    }
  }

  bool get _hasWork => unfinished > 0 || _wanted.isNotEmpty;

  /// Nothing is left to send: the other side must not see one connection after
  /// the other, and perhaps be asked each time.
  void _stopTrying() {
    if (link != QrdDropLink.connecting || _hasWork) return;
    ffi.ffiModel.qrdReconnectLater(false, () {});
    note = '';
    _disconnect();
  }

  void connect() {
    note = '';
    _quiet = _idle = 0;
    _ticker ??= Timer.periodic(const Duration(seconds: 1), (_) => _tick());
    if (link == QrdDropLink.off) {
      _start();
    } else {
      ffi.ffiModel.qrdReconnectLater(false, () {});
      _reconnect();
    }
  }

  Future<void> _start() async {
    link = QrdDropLink.connecting;
    _tell();
    await _closing;
    if (_disposed || link != QrdDropLink.connecting) return;
    _used = true;
    _connectedOnce = false;
    // Only a file transfer window loads its options.
    _local.options.value.isWindows = isWindows;
    ffi.start(id,
        isFileTransfer: true,
        qrdDrop: true,
        connToken: connToken(),
        forceRelay: forceRelay);
    _tell();
  }

  void _reconnect() {
    if (_disposed) return;
    link = QrdDropLink.connecting;
    _listing = false;
    _restored.clear();
    bind.sessionReconnect(sessionId: ffi.sessionId, forceRelay: false);
    _tell();
  }

  /// Ends the connection; what the panel lists stays.
  void _disconnect() {
    if (link == QrdDropLink.off) return;
    link = QrdDropLink.off;
    _listing = false;
    _restored.clear();
    ffi.dialogManager.dismissAll();
    ffi.closed = true;
    ffi.ffiModel.clear();
    // The calls run on several threads: a cancelled transfer must be told first.
    _closing = Future.wait(_cancels)
        .whenComplete(() => bind.sessionClose(sessionId: ffi.sessionId));
    _cancels.clear();
  }

  void _refusedByUser() {
    waiting.clear();
    _stopJobs('cancel');
    note = '';
    _disconnect();
    _tell();
  }

  Future<void> _onEvent(Map<String, dynamic> evt) async {
    if (_disposed || link == QrdDropLink.off) return;
    switch (evt['name']) {
      case 'msgbox':
        _onMessage(evt);
        break;
      case 'cancel_msgbox':
        ffi.ffiModel.cancelMsgBox(evt, ffi.sessionId);
        break;
      case 'set_multiple_windows_session':
        ffi.dialogManager.setOverlayState(overlay());
        ffi.ffiModel.handleMultipleWindowsSession(evt, ffi.sessionId, id);
        break;
      case 'peer_info':
        ffi.ffiModel.qrdPeerInfoOnly(evt);
        ffi.dialogManager.dismissAll();
        link = QrdDropLink.ready;
        _connectedOnce = true;
        note = '';
        // The answer to the login is the list of the folder.
        _dir = null;
        _listing = true;
        _settled = false;
        _quiet = 0;
        break;
      case 'qrd_drop_dir':
        _onDir(evt);
        break;
      case 'load_last_job':
        _onRestored(evt);
        break;
      case 'job_progress':
        _jobs.tryUpdateJobProgress(evt);
        break;
      case 'job_done':
        await _jobs.jobDone(evt);
        break;
      case 'job_error':
        ffi.fileModel.handleJobError(evt);
        break;
      case 'update_folder_files':
        _jobs.updateFolderFiles(evt);
        break;
      case 'qrd_files_skipped':
        _jobs.qrdFilesSkipped(evt);
        break;
      case 'qrd_file_renamed':
        _onRenamed(evt);
        break;
      default:
        return;
    }
    _often.contains(evt['name']) ? _tellSoon() : _tell();
  }

  /// With thousands of files these come faster than the window can be drawn, and
  /// it is the one with the remote picture.
  static const _often = {
    'job_progress',
    'job_done',
    'update_folder_files',
    'qrd_files_skipped',
    'qrd_file_renamed',
  };
  Timer? _soon;

  void _tellSoon() => _soon ??= Timer(const Duration(milliseconds: 250), _tell);

  void _onMessage(Map<String, dynamic> evt) {
    final String type = evt['type'] ?? '';
    final String title = evt['title'] ?? '';
    final String text = evt['text'] ?? '';
    final words = translate(text.isNotEmpty ? text : title);
    final route = qrdDropRoute(type, title, text);
    switch (route) {
      case QrdDropRoute.dialog:
        ffi.dialogManager.setOverlayState(overlay());
        ffi.ffiModel.handleMsgBox(evt, ffi.sessionId, id);
        break;
      case QrdDropRoute.none:
        note = '';
        break;
      case QrdDropRoute.waiting:
      case QrdDropRoute.note:
        note = words;
        break;
      case QrdDropRoute.lost:
      case QrdDropRoute.refused:
        ffi.dialogManager.dismissAll();
        _listing = false;
        final again = route == QrdDropRoute.lost &&
            _hasWork &&
            (evt['hasRetry'] == 'true' ||
                type.startsWith('restarting') ||
                ffi.ffiModel.shouldAutoRetryOnOffline(type, title, text));
        ffi.ffiModel.qrdReconnectLater(again, _reconnect);
        if (!_hasWork && !jobs.any((j) => j.err == 'qrd_drop_unfinished')) {
          // Everything had arrived: nobody needs to know.
          note = route == QrdDropRoute.lost ? '' : words;
          _disconnect();
          return;
        }
        link = again ? QrdDropLink.connecting : _failed(route);
        note = again && _connectedOnce
            ? translate('qrd_drop_reconnecting')
            : words;
    }
  }

  QrdDropLink _failed(QrdDropRoute route) {
    for (final j in _running) {
      _fail(j, 'qrd_drop_unfinished');
    }
    return route == QrdDropRoute.lost ? QrdDropLink.lost : QrdDropLink.refused;
  }

  // ---- the folder and the names in it

  void _list(String? dir) {
    _listing = true;
    _quiet = 0;
    if (dir != null) {
      bind.sessionReadRemoteDir(
          sessionId: ffi.sessionId, path: dir, includeHidden: true);
    }
  }

  void _onDir(Map<String, dynamic> evt) {
    if (!_listing) return;
    final String dir = evt['path'] ?? '';
    final dirs = List<String>.from(jsonDecode(evt['dirs'] ?? '[]'));
    if (_dir == null) {
      _hostKeeps = evt['downloads'] == 'Y';
      if (!_hostKeeps) {
        // An older host tells its home directory only.
        final has = dirs.contains('Downloads');
        _dir = has ? PathUtil.join(dir, 'Downloads', _isWindows) : dir;
        if (has) return _list(_dir);
      } else {
        final String error = evt['error'] ?? '';
        if (error.isNotEmpty) {
          _listing = false;
          _failWaiting('${translate('qrd_drop_no_dir')}: $error');
          return;
        }
        _dir = dir;
      }
    }
    _listing = false;
    final files = List<String>.from(jsonDecode(evt['others'] ?? '[]'));
    _settle();
    _send([...dirs, ...files, ..._handedOut]);
  }

  QrdTakenNames _namesOf(Iterable<String> there) {
    final platform = ffi.ffiModel.pi.platform;
    final names =
        QrdTakenNames(ignoreCase: _isWindows || platform == kPeerPlatformMacOS);
    there.forEach(names.add);
    return names;
  }

  /// Once in a connection, before anything new is sent: what was under way when
  /// the last one was lost, or what the user wants to go on, and nothing else.
  void _settle() {
    if (_settled) return;
    _settled = true;
    for (final j in jobs.toList()) {
      final running = j.state == JobState.inProgress;
      if (!running && !_wanted.contains(j.id)) continue;
      final kept = _restored[j.id];
      if (kept == null && running) {
        _fail(j, 'qrd_drop_unfinished');
        continue;
      }
      _resume(j, kept);
    }
    _wanted.clear();
  }

  void _send(List<String> there) {
    if (waiting.isEmpty) return;
    final files = qrdDropPaths(waiting);
    waiting.clear();
    final isWindows = _isWindows;
    var dir = _dir!;
    var taken = _namesOf(there);
    final String? folder;
    if (_hostKeeps) {
      folder = null;
    } else {
      // An older host writes over a file that got the name after it was asked,
      // and here nobody can see that. So each drop goes into a new folder, which
      // the host makes with the first file, and where nobody else saves anything.
      //
      // 旧版的被控端回答之后才出现的同名文件会被它盖掉，这一端看不到。所以每次拖放都放进一个新文件夹：
      // 对方写第一个文件时建立它，别人不会往里面存东西。
      folder = qrdFreeName(qrdDropFolderName(DateTime.now()), taken,
          isDirectory: true);
      if (folder == null) return;
      dir = PathUtil.join(dir, folder, isWindows);
      taken = _namesOf(const []);
    }
    final names = <Entry, String>{};
    final bad = <String>[];
    for (final e in files.paths.map(qrdDropEntry)) {
      final name = qrdNameFits(e.name, isWindows)
          ? qrdFreeName(e.name, taken, isDirectory: e.isDirectory)
          : null;
      if (name == null) {
        bad.add(e.name);
        continue;
      }
      taken.add(name);
      if (folder == null) _handedOut.add(name);
      names[e] = name;
    }
    note = [
      if (files.missing.isNotEmpty) files.hint!,
      if (bad.isNotEmpty) qrdDropText('qrd_drop_bad_name', bad),
      if (folder != null && names.isNotEmpty)
        translate('qrd_drop_own_folder').replaceAll('{dir}', dir),
    ].join('\n');
    if (names.isEmpty) return;
    if (folder != null) _handedOut.add(folder);
    unawaited(_local.sendTo(names.keys.toList(), dir,
        isWindows: isWindows,
        // What a folder holds must not depend on a setting of another window.
        includeHidden: true,
        names: names,
        onJobs: (jobs) => jobs.forEach((e, job) {
              final i = _jobs.getJob(job);
              if (i < 0) return;
              _jobs.jobTable[i].to = PathUtil.join(dir, names[e]!, isWindows);
              _entries[job] = e;
              if (folder != null) _inOwnFolder.add(job);
            })));
  }

  // ---- the transfers

  void _onRestored(Map<String, dynamic> evt) {
    final Map<String, dynamic> job;
    try {
      job = jsonDecode(evt['value']);
    } catch (e) {
      return;
    }
    final i = _jobs.getJob(job['id'] is int ? job['id'] : -1);
    if (i < 0) return;
    final row = _jobs.jobTable[i];
    if (row.state == JobState.done) {
      // Cancelled when this was on its way already.
      if (row.err == 'cancel') _cancels.add(_jobs.cancelJob(row.id));
      return;
    }
    // [_settle] decides, when it is known what is over there.
    _restored[row.id] = job;
  }

  void _onRenamed(Map<String, dynamic> evt) {
    final i = _jobs.getJob(int.tryParse('${evt['id']}') ?? -1);
    final String name = evt['file'] ?? '';
    if (i < 0 || name.isEmpty) return;
    final row = _jobs.jobTable[i];
    if (_entries[row.id]?.isDirectory ?? row.fileCount > 1) {
      final names = _renamed.putIfAbsent(row.id, () => []);
      if (!names.contains(name)) names.add(name);
      return;
    }
    if (!PathUtil.isSingleName(name, _isWindows) || row.to.isEmpty) return;
    _handedOut.add(name);
    row.to = PathUtil.join(_pathOf(row.to).dirname(row.to), name, _isWindows);
  }

  void _fail(JobProgress j, String err) {
    j.state = JobState.error;
    j.err = err;
  }

  void _failWaiting(String why) {
    waiting.clear();
    note = why;
  }

  void _stopJobs(String err, {bool Function(JobProgress)? only}) {
    for (final j in _running.toList()) {
      if (only != null && !only(j)) continue;
      cancel(j);
      if (err != 'cancel') _fail(j, err);
    }
  }

  void cancel(JobProgress j) {
    if (j.state != JobState.inProgress) return;
    // Also without a connection: the core remembers it then.
    _cancels.add(_jobs.cancelJob(j.id));
    if (link != QrdDropLink.ready) _left.add(j.id);
    j.state = JobState.done;
    j.err = 'cancel';
    _stopTrying();
    _tell();
  }

  void cancelWaiting(String p) {
    waiting.remove(p);
    _stopTrying();
    _tell();
  }

  void retry(JobProgress j) {
    if (j.state != JobState.error) return;
    if (refusal() != null) {
      showToast(translate(refusal()!));
      return;
    }
    if (j.err == 'qrd_drop_unfinished' && j.to.isNotEmpty) {
      if (link != QrdDropLink.ready) {
        _wanted.add(j.id);
        if (link != QrdDropLink.connecting) connect();
      } else {
        _resume(j);
        _tell();
      }
      return;
    }
    remove(j);
    drop([j.jobName]);
  }

  /// Under the same name: what is there is a part of this file, or the whole.
  /// [kept]: how far the core knows that it came.
  void _resume(JobProgress j, [Map<String, dynamic>? kept]) {
    if (!_hostKeeps && !_inOwnFolder.contains(j.id)) {
      // Begun while a newer version was there. This one would write over a file
      // that got the name since.
      _fail(j, 'qrd_drop_not_resumed');
      return;
    }
    j.state = JobState.inProgress;
    j.err = '';
    unawaited(_goOn(j, kept));
  }

  Future<void> _goOn(JobProgress j, Map<String, dynamic>? kept) async {
    await _jobs.loadLastJob({
      'value': jsonEncode({
        'id': j.id,
        'to': j.jobName,
        'show_hidden': true,
        'file_num': j.fileNum < 0 ? 0 : j.fileNum,
        'is_remote': false,
        // Doc 92 B4: `kept` says how far the core knows that it came — its file number is
        // the newer word. Its remote, though, is the name that the file had when the core
        // saved it: a file that got another name over there has the new one in `j.to`,
        // and that is where it must go on.
        //
        // 文档 92 B4：`kept` 是核心知道的进度——文件号是较新的话。但它的 remote 是核心保存任务时
        // 文件还叫的名字：在对方那里改过名的文件，新名字在 `j.to` 里，续传要按新名字去。
        ...?kept,
        'remote': j.to,
        'auto_start': true,
      }..remove('stay_paused'))
    });
    final item = _entries[j.id];
    if (item == null || !item.isDirectory || _disposed) return;
    // They may not have been made before the connection was lost.
    final to = _pathOf(j.to);
    await _local.qrdSendEmptyDirs(
        item, j.id, to.dirname(j.to), to.basename(j.to),
        isWindows: _isWindows,
        isLocalWindows: _local.options.value.isWindows,
        includeHidden: true);
  }

  void remove(JobProgress j) {
    if (j.state == JobState.inProgress) return;
    _jobs.jobTable.remove(j);
    _tell();
  }

  void setCollapsed(bool v) {
    collapsed = v;
    _tell();
  }

  /// Forgets what is over.
  void clear() {
    if (_used) {
      _jobs.jobTable.removeWhere((j) => j.state != JobState.inProgress);
    }
    note = '';
    _tell();
  }

  /// The other side takes no files any more.
  void stopAll(String reason) {
    if (unfinished == 0 && link == QrdDropLink.off) return;
    waiting.clear();
    _stopJobs(reason);
    note = translate(reason);
    _disconnect();
    _tell();
  }

  static path.Context _pathOf(String p) =>
      _isWindowsPath(p) ? path.windows : path.posix;

  String nameOf(JobProgress j) =>
      j.to.isEmpty ? j.fileName : _pathOf(j.to).basename(j.to);

  /// Where it is over there, and what became of it.
  String textOf(JobProgress j) {
    final dir = j.to.isEmpty ? '' : _pathOf(j.to).dirname(j.to);
    const badName = 'qrd_drop_bad_name:';
    final String text;
    if (j.state == JobState.done && j.err == 'cancel') {
      final n = j.fileCount > 1 ? (j.fileNum + 1).clamp(0, j.fileCount) : 0;
      text = [
        n > 0
            ? translate('qrd_drop_cancelled').replaceAll('{n}', '$n')
            : translate('Cancel'),
        if (_left.contains(j.id)) translate('qrd_drop_left'),
      ].join('\n');
    } else if (j.state == JobState.done) {
      text = translate('qrd_drop_saved').replaceAll('{dir}', dir);
    } else if (j.state == JobState.error) {
      text = j.err.startsWith(badName)
          ? qrdDropText('qrd_drop_bad_name', [j.err.substring(badName.length)])
          : j.errorCause();
    } else {
      text = [
        dir,
        '${j.percentText}  ${readableFileSize(j.speed)}/s',
      ].join('\n');
    }
    final renamed = _renamed[j.id] ?? const <String>[];
    return [
      text,
      j.skippedText,
      if (renamed.isNotEmpty)
        qrdDropText('qrd_drop_renamed',
            renamed.length > 5 ? [...renamed.take(5), '…'] : renamed),
    ].where((s) => s.isNotEmpty).join('\n');
  }

  /// `C:\…` or `\\server\…`; every other host has paths that begin with `/`.
  static bool _isWindowsPath(String p) => !p.startsWith('/');

  // ---- the clock

  Timer? _ticker;
  int _quiet = 0;
  int _idle = 0;
  String _seen = '';

  void _tick() {
    if (asking) {
      // It waits for the user here, not for the other side.
      _quiet = _idle = 0;
      return;
    }
    if (link == QrdDropLink.ready && (_listing || _running.isNotEmpty)) {
      _idle = 0;
      final now = [
        _listing,
        for (final j in jobs) '${j.finishedSize} ${j.fileNum} ${j.state.index}'
      ].join(',');
      if (now != _seen) {
        _seen = now;
        if (_quiet >= quietAfter) note = '';
        _quiet = 0;
        return;
      }
      if (++_quiet == 2) {
        // The host may never list the folder; what it does not get back is over.
        _settle();
        _tell();
      }
      if (_quiet == quietAfter) {
        note = translate('qrd_drop_quiet');
        _tell();
      } else if (_quiet == giveUpAfter) {
        _giveUp();
      }
      return;
    }
    // A lost connection holds what can go on after "Retry".
    final keeps = link == QrdDropLink.connecting ||
        link == QrdDropLink.lost &&
            jobs.any((j) => j.err == 'qrd_drop_unfinished');
    if (waiting.isNotEmpty || keeps) {
      _idle = 0;
    } else if (++_idle >= idleAfter) {
      _disconnect();
      _ticker?.cancel();
      _ticker = null;
      _tell();
    }
  }

  /// Nobody has answered. What was not begun must not be written later: whoever
  /// logs in to that computer next may be somebody else.
  ///
  /// 一直没有回答。还没有开始写的，以后也不能再写：下一个登录那台电脑的可能是别人。
  void _giveUp() {
    if (jobs.any((j) => j.state == JobState.inProgress && _begun(j))) return;
    waiting.clear();
    _stopJobs('qrd_drop_gave_up');
    note = translate('qrd_drop_gave_up');
    _disconnect();
    _tell();
  }

  static bool _begun(JobProgress j) => j.finishedSize > 0 || j.fileNum > 0;

  void _tell() {
    _soon?.cancel();
    _soon = null;
    if (!_disposed) notifyListeners();
  }

  @override
  void dispose() {
    // First: the page is going, nobody may be told.
    _disposed = true;
    _stopJobs('cancel');
    _disconnect();
    _ticker?.cancel();
    _soon?.cancel();
    super.dispose();
  }
}

/// What is shown while files are held above the page.
typedef QrdDropHover = ({bool ok, String text});
