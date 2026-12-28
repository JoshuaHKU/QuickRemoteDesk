import 'dart:io';

import 'package:flutter_hbb/common/qrd/qrd_diagpack.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  String tr(String key) => key == 'qrd_diagpack_partial' ? '{} missing' : key;

  test('what is said about the package', () {
    expect(qrdDiagPackMessage({'state': 'working'}, tr), isNull);
    expect(qrdDiagPackMessage({'state': 'none'}, tr), isNull);
    expect(qrdDiagPackMessage({'state': 'ready', 'missing': 0}, tr), '');
    expect(
        qrdDiagPackMessage({'state': 'ready', 'missing': 2}, tr), '2 missing');
    expect(
        qrdDiagPackMessage({'state': 'failed', 'error': 'x'}, tr), 'Failed: x');
  });

  test('only scrubbed text is copied', () async {
    final copied = <String>[];
    Future<bool> copy(Future<String> Function(String) scrub) =>
        qrdCopyScrubbed('id: 1', scrub, (text) async => copied.add(text));

    expect(await copy((_) async => ''), isFalse);
    expect(await copy((_) async => ' \n'), isFalse);
    expect(await copy((_) async => throw 'x'), isFalse);
    expect(await copy((_) => throw 'x'), isFalse);
    expect(copied, isEmpty);
    expect(await copy((_) async => 'id: DEV-1'), isTrue);
    expect(copied, ['id: DEV-1']);
  });

  test('how far it is', () {
    expect(qrdDiagPackProgress(null), isNull);
    expect(qrdDiagPackProgress({'state': 'working'}), isNull);
    expect(qrdDiagPackProgress({'done': 5, 'total': 0}), isNull);
    expect(qrdDiagPackProgress({'done': 5, 'total': 10}), 0.5);
    expect(qrdDiagPackProgress({'done': 11, 'total': 10}), 0.99);
  });

  test('another file is not replaced without asking', () async {
    final asked = <String>[];
    Future<String?> path(String chosen, {bool there = true, bool yes = false}) {
      return qrdDiagPackPath(chosen, (_) => there, (p) async {
        asked.add(p);
        return yes;
      });
    }

    // The system has asked already.
    expect(await path('/x/a.zip'), '/x/a.zip');
    expect(await path('/x/a.ZIP'), '/x/a.ZIP');
    expect(await path('/x/a', there: false), '/x/a.zip');
    expect(asked, isEmpty);
    expect(await path('/x/a'), isNull);
    expect(await path('/x/a.log', yes: true), '/x/a.log.zip');
    expect(asked, ['/x/a.zip', '/x/a.log.zip']);
  });

  test('without a save dialog: the first folder that takes it', () async {
    final tried = <String>[];
    Future<String> save(List<Future<String?> Function()> folders) {
      tried.clear();
      return qrdSaveWithoutDialog(folders, 'a.zip', (path) async {
        tried.add(path);
        return path.startsWith('/bad') ? 'ERR:denied' : 'OK:$path';
      });
    }

    String at(String dir) => '$dir${Platform.pathSeparator}a.zip';
    expect(await save([() async => '/x', () async => '/y']), 'OK:${at('/x')}');
    expect(tried, [at('/x')]);
    // No `xdg-user-dir`, no such folder, one that cannot be written to.
    expect(
        await save([
          () async => throw const ProcessException('xdg-user-dir', []),
          () async => null,
          () async => '',
          () async => '/bad',
          () async => '/y',
        ]),
        'OK:${at('/y')}');
    expect(tried, [at('/bad'), at('/y')]);
    expect(await save([() async => '/bad']), 'ERR:denied');
    expect(await save([]), startsWith('ERR:'));
  });

  test('the file name tells only the time', () {
    expect(qrdDiagPackFileName(DateTime(2026, 1, 2, 3, 4)),
        'QRDesk-diagnostics-20260102-0304.zip');
  });
}
