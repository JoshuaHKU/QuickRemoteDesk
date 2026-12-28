// Sending a folder that is not below the one the local pane shows (doc 89e §2.2 step 7).
import 'dart:convert';

import 'package:flutter_hbb/models/file_model.dart';
import 'package:flutter_hbb/models/model.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:uuid/uuid.dart';

import 'qrd_fake_ffi.dart';

class _Bind extends QrdFakeBind {
  final sent = <String>[];
  final created = <String>[];
  var _id = 0;

  @override
  dynamic noSuchMethod(Invocation i) {
    final a = i.namedArguments;
    switch (i.memberName) {
      case #mainGetCommonSync:
        return '${++_id}';
      case #sessionReadLocalEmptyDirsRecursiveSync:
        return Future.value(jsonEncode([
          for (final p in ['', '/a/b'])
            {'id': 0, 'path': '${a[#path]}$p', 'entries': []}
        ]));
      case #sessionSendFiles:
        sent.add('${a[#path]} -> ${a[#to]}'
            '${a[#includeHidden] ? ' hidden' : ''}${a[#isDir] ? ' dir' : ''}');
        return Future<void>.value();
      case #sessionCreateDir:
        created.add(a[#path]);
        return Future<void>.value();
    }
    return super.noSuchMethod(i);
  }
}

class _NoFFI implements FFI {
  @override
  dynamic noSuchMethod(Invocation i) => super.noSuchMethod(i);
}

void main() {
  late _Bind bind;
  late FileController local;
  final session = const Uuid().v4obj();
  final ffi = _NoFFI();

  setUp(() {
    platformFFI.ffiBind = bind = _Bind();
    local = FileController(
        isLocal: true,
        getSessionID: () => session,
        rootState: WeakReference(ffi),
        jobController: JobController(() => session, () => null),
        fileFetcher: FileFetcher(() => session),
        getOtherSideDirectoryData: () => throw 'not asked');
    local.directory.value.path = '/home/u';
  });

  final folder = Entry()
    ..entryType = 0
    ..path = '/tmp/d'
    ..name = 'd';
  final file = Entry()
    ..path = '/tmp/f.txt'
    ..name = 'f.txt';

  test('the file window: a folder from anywhere, with its empty folders',
      () async {
    await local.sendFiles(
        SelectedItems(isLocal: true)
          ..add(folder)
          ..add(file),
        DirectoryData(FileDirectory()..path = '/dl', DirectoryOptions()));
    expect(bind.sent, ['/tmp/d -> /dl/d dir', '/tmp/f.txt -> /dl/f.txt']);
    expect(bind.created, ['/dl/d', '/dl/d/a/b']);
  });

  test('under other names', () async {
    Map<Entry, int>? jobs;
    await local.sendTo([folder, file], r'C:\dl',
        isWindows: true,
        includeHidden: true,
        names: {folder: 'd (1)', file: 'f (1).txt'},
        onJobs: (j) => jobs = j);
    expect(bind.sent, [
      r'/tmp/d -> C:\dl\d (1) hidden dir',
      r'/tmp/f.txt -> C:\dl\f (1).txt hidden'
    ]);
    expect(bind.created, [r'C:\dl\d (1)', r'C:\dl\d (1)\a\b']);
    expect(jobs!.keys, [folder, file]);
    expect(local.jobController.jobTable.map((j) => j.id), jobs!.values);
  });
}
