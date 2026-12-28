// Dropped files: which of them, under what name, and whether at all (doc 89e §2.2).
import 'dart:convert';
import 'dart:io';

import 'package:flutter_hbb/models/model.dart' show ConnType;
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:flutter_hbb/models/qrd_drop_rules.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as path;

import 'qrd_fake_ffi.dart';

void main() {
  late Directory dir;
  setUp(() {
    platformFFI.ffiBind = QrdFakeBind({'qrd_drop_unreadable': 'no: {names}'});
    dir = Directory.systemTemp.createTempSync('qrd-drop');
  });
  tearDown(() => dir.deleteSync(recursive: true));

  test('only files and folders that are there', () {
    final file = File(path.join(dir.path, 'a b.txt'))..writeAsStringSync('12');
    final gone = path.join(dir.path, 'gone.txt');
    final drop = qrdDropPaths(
        ['some text', 'rel/x.txt', '', file.path, gone, dir.path, file.path]);
    expect(drop.paths, [file.path, dir.path]);
    expect(drop.missing, [gone]);
    expect(drop.hint, 'no: gone.txt');
    expect(qrdDropPaths(['some text']).hint, 'qrd_drop_no_file');
    expect(qrdDropPaths([]).hint, 'qrd_drop_no_file');
    expect(qrdDropPaths([file.path]).hint, isNull);

    final e = qrdDropEntry(file.path);
    expect((e.name, e.size, e.isDirectory), ('a b.txt', 2, false));
    expect(qrdDropEntry(dir.path).isDirectory, isTrue);
    // Gone between the drop and now: no exception.
    expect(qrdDropEntry(gone).size, 0);
  });

  test('a link counts as what it points to', () {
    File(path.join(dir.path, 'a')).writeAsStringSync('123');
    final link = Link(path.join(dir.path, 'l'))
      ..createSync(path.join(dir.path, 'a'));
    expect(qrdDropPaths([link.path]).paths, [link.path]);
    expect(qrdDropEntry(link.path).size, 3);
  }, skip: Platform.isWindows);

  test('a free name', () {
    final taken = QrdTakenNames(ignoreCase: true);
    for (final n in [
      '报告.pdf',
      'B.TXT',
      'dir.d',
      'part.bin.download',
      'old.zip.digest',
      '.bashrc',
      'a.tar.gz'
    ]) {
      taken.add(n);
    }
    String? f(String n, {bool dir = false}) =>
        qrdFreeName(n, taken, isDirectory: dir);
    expect(f('new.txt'), 'new.txt');
    expect(f('报告.pdf'), '报告 (1).pdf');
    expect(f('b.txt'), 'b (1).txt');
    expect(f('dir.d', dir: true), 'dir.d (1)');
    expect(f('part.bin'), 'part (1).bin');
    expect(f('old.zip'), 'old (1).zip');
    expect(f('b.txt.download'), 'b.txt (1).download');
    expect(f('.bashrc'), '.bashrc (1)');
    expect(f('a.tar.gz'), 'a.tar (1).gz');
    // The same one again, before the first has arrived.
    taken.add(f('报告.pdf')!);
    expect(f('报告.pdf'), '报告 (2).pdf');

    final linux = QrdTakenNames(ignoreCase: false)..add('B.TXT');
    expect(qrdFreeName('b.txt', linux), 'b.txt');

    final full = QrdTakenNames(ignoreCase: false)..add('x');
    for (var i = 1; i < 999; i++) {
      full.add('x ($i)');
    }
    expect(qrdFreeName('x', full), 'x (999)');
    full.add('x (999)');
    expect(qrdFreeName('x', full), isNull);
  });

  test('names that Windows would change are refused', () {
    final names =
        jsonDecode(File('test/data/qrd_windows_names.json').readAsStringSync())
            as Map;
    for (final String n in names['good']) {
      expect(qrdNameFits(n, true), isTrue, reason: jsonEncode(n));
    }
    for (final String n in names['bad']) {
      expect(qrdNameFits(n, true), isFalse, reason: jsonEncode(n));
    }
    expect(qrdNameFits('a:b.', false), isTrue);
    expect(qrdNameFits('CON', false), isTrue);
    expect(qrdNameFits('a/b', false), isFalse);
  });

  test('why files cannot be dropped here, the first reason', () {
    String? f(
            {bool connected = true,
            bool viewOnly = false,
            ConnType type = ConnType.defaultConn,
            bool may = true}) =>
        qrdDropRefusal(
            connected: connected,
            viewOnly: viewOnly,
            connType: type,
            mayTransfer: may);
    expect(f(), isNull);
    expect(f(connected: false, viewOnly: true, may: false), 'qrd_drop_no_conn');
    expect(f(viewOnly: true, may: false), 'qrd_drop_view_only');
    expect(f(type: ConnType.viewCamera, may: false), 'qrd_drop_screen_only');
    expect(f(type: ConnType.terminal), 'qrd_drop_screen_only');
    expect(f(may: false), 'qrd_drop_no_permission');
  });

  test('empty folders follow the folder they are in', () {
    String? f(String item, String empty,
            {String name = 'd (1)', bool win = false, bool toWin = false}) =>
        qrdEmptyDirTarget(
            item: item,
            newName: name,
            emptyDir: empty,
            destPath: toWin ? r'C:\dl' : '/dl',
            isWindows: win,
            isOtherWindows: toWin);
    // Whatever the local pane shows.
    expect(f('/tmp/d', '/tmp/d/a/b'), '/dl/d (1)/a/b');
    expect(f('/tmp/d', '/tmp/d'), '/dl/d (1)');
    expect(f(r'D:\x\d', r'D:\x\d\a', win: true), '/dl/d (1)/a');
    expect(f(r'D:\x\d', r'd:\X\d', win: true), '/dl/d (1)');
    expect(f('/tmp/d', '/tmp/d/a', toWin: true), r'C:\dl\d (1)\a');
    expect(f('/tmp/d', '/tmp/d2/a'), isNull);
    expect(f('/tmp/d', '/tmp'), isNull);
    expect(f('/tmp/d', '/tmp/d/a', name: '../x'), isNull);
    expect(f('/tmp/d', r'/tmp/d/a\..\..\x', toWin: true), isNull);
  });

  // T12
  test('only questions cover the remote picture', () {
    QrdDropRoute of(String type, [String title = '', String text = '']) =>
        qrdDropRoute(type, title, text);
    for (final type in [
      'input-password',
      're-input-password',
      'input-2fa',
      'session-login-password',
      'qrd-identity-nocancel',
      'insecure-connection-nocancel-hasclose',
    ]) {
      expect(of(type), QrdDropRoute.dialog, reason: type);
    }
    expect(of('wait-remote-accept-nook', 'Prompt'), QrdDropRoute.waiting);
    expect(of('error', 'Connection Error', 'Timeout'), QrdDropRoute.lost);
    expect(of('relay-hint', 'Connection Error', 'x'), QrdDropRoute.lost);
    expect(of('restarting', 'Restarting remote device'), QrdDropRoute.lost);
    expect(of('error', 'Login Error', 'No permission of file transfer'),
        QrdDropRoute.refused);
    expect(of('error', 'Connection Error', 'Connection not allowed'),
        QrdDropRoute.refused);
    expect(of('success', 'Successful', 'Connected, waiting for image...'),
        QrdDropRoute.none);
    // Not known here: shown as it is.
    expect(of('something-new', 'Title', 'Text'), QrdDropRoute.note);
  });

  // Review R2
  test('the folder of one drop has a name that every system takes', () {
    final name = qrdDropFolderName(DateTime(2026, 1, 2, 3, 4, 5, 6));
    expect(name, 'QRDesk 2026-01-02 030405-006');
    expect(qrdNameFits(name, true), isTrue);
  });
}
