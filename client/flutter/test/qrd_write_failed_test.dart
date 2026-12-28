import 'dart:convert';

import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/common/qrd/qrd_write_failed.dart';
import 'package:flutter_hbb/generated_bridge.dart';
import 'package:flutter_hbb/models/file_model.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:uuid/uuid.dart';

/// Texts stay keys, but for the place of the number.
class _FakeBind implements RustdeskImpl {
  var _jobId = 100;

  @override
  dynamic noSuchMethod(Invocation i) {
    if (i.memberName == #translate) {
      final name = i.namedArguments[#name];
      return name == 'qrd_write_files_missing' ? '{n} not written' : name;
    }
    // The number of the next transfer.
    if (i.memberName == #mainGetCommonSync) return '${_jobId++}';
    return super.noSuchMethod(i);
  }
}

String _err(String end, String reason,
        {int failed = 0,
        int written = 0,
        int size = 0,
        String name = 'a.txt'}) =>
    QrdWriteFailed.prefix +
    json.encode({
      'end': end,
      'reason': reason,
      'name': name,
      'detail': 'system text',
      'failed': failed,
      'written': written,
      'size': size,
    });

void main() {
  late JobController jobs;
  late JobProgress job;

  setUp(() {
    platformFFI.ffiBind = _FakeBind();
    final session = const Uuid().v4obj();
    jobs = JobController(() => session, () => null);
    final id = jobs.addTransferJob(
        Entry()
          ..path = '/remote/docs'
          ..size = 0,
        true);
    job = jobs.jobTable.single;
    expect(job.id, id);
    jobs.updateFolderFiles({
      'info': json.encode({'id': id, 'num_entries': 169, 'total_size': 4096.0})
    });
  });

  Future<void> done() =>
      jobs.jobDone({'id': '${job.id}', 'file_num': '169', 'speed': '0'});
  void error(String err) =>
      jobs.jobError({'id': '${job.id}', 'file_num': '3', 'err': err});

  test('everything written', () async {
    await done();
    expect(job.getStatus(), startsWith('Finished, 169/169 files'));
    expect(job.getStatus(), isNot(contains('\n')));
  });

  test('some files are missing', () {
    error(_err('partial', 'folder', failed: 2, written: 167, size: 2048));
    expect(job.state, JobState.error);
    expect(job.getStatus(),
        '2 not written, 167/169 files, 2.00 KB\nqrd_write_why_folder\na.txt');
  });

  test('a file the other side cannot read', () {
    error(_err('partial', 'peer', failed: 1, written: 168, size: 1024));
    expect(job.getStatus(),
        '1 not written, 168/169 files, 1.00 KB\nqrd_write_why_peer\na.txt');
  });

  test('stopped, and not started', () {
    error(_err('stopped', 'full', failed: 1));
    expect(job.getStatus(), startsWith('qrd_write_stopped, 0/169 files, '));
    expect(job.getStatus(), endsWith('\nqrd_write_why_full\na.txt'));
    error(_err('refused', 'folder', name: '/ro'));
    expect(job.getStatus(), 'qrd_write_refused\nqrd_write_why_folder\n/ro');
  });

  test('a late "done" does not hide the error', () async {
    error(_err('partial', 'busy', failed: 1, written: 168));
    await done();
    expect(job.state, JobState.error);
    expect(job.getStatus(), startsWith('1 not written, 168/169'));
  });

  test('the text of an older peer is shown', () {
    error('Access is denied. (os error 5)');
    expect(job.getStatus(), startsWith('Error, '));
    expect(job.getStatus(), endsWith('\nAccess is denied. (os error 5)'));
  });

  test('skipped by the user is not an error', () {
    error('skipped');
    expect(job.state, JobState.done);
    expect(job.getStatus(), startsWith('Skipped'));
    expect(job.errorCause(), '');
  });

  test('an empty folder that could not be created', () async {
    for (final before in [true, false]) {
      job
        ..state = JobState.inProgress
        ..err = '';
      jobs.addFolderOfTransfer(9001, job.id);
      jobs.addFolderOfTransfer(9002, job.id);
      await jobs.jobDone({'id': '9002', 'file_num': '-1'});
      if (!before) await done();
      jobs.jobError({
        'id': '9001',
        'file_num': '-1',
        'err': _err('folder', 'folder', name: '/ro/empty')
      });
      if (before) {
        expect(job.state, JobState.inProgress);
        await done();
      }
      expect(job.state, JobState.error);
      expect(job.getStatus(), startsWith('qrd_write_folder_missing, '));
      expect(job.getStatus(), endsWith('\n/ro/empty'));
      job.folderErr = '';
    }
  });

  test('damaged text', () {
    for (final s in ['', '[]', '7', '{"failed":"x","name":5}']) {
      final f = QrdWriteFailed.parse('${QrdWriteFailed.prefix}$s')!;
      expect(f.failed, 0);
      f.title(translate);
      f.cause(translate);
    }
    expect(QrdWriteFailed.parse('skipped'), null);
  });
}
