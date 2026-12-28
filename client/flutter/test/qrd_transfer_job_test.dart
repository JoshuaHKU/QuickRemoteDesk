import 'package:flutter_hbb/models/file_model.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:flutter_test/flutter_test.dart';

import 'qrd_fake_ffi.dart';

void main() {
  test('a reconnect keeps the ids, a new session does not', () {
    expect(qrdKeptJobId({'id': 3, 'auto_start': true}), 3);
    expect(qrdKeptJobId({'id': 3, 'stay_paused': true}), 3);
    expect(qrdKeptJobId({'id': 3}), null);
    expect(qrdKeptJobId({'id': 3, 'paused': true}), null);
    expect(qrdKeptJobId({'auto_start': true}), null);
    expect(qrdKeptJobId({'id': -1, 'stay_paused': true}), null);
    expect(qrdKeptJobId({'id': '3', 'stay_paused': true}), null);
  });

  test('a paused job is listed once', () {
    JobProgress job(int id, String name) => JobProgress()
      ..id = id
      ..jobName = name
      ..state = JobState.paused;
    final table = [job(1, 'a')..state = JobState.done, job(2, 'b')];
    qrdListPausedJob(table, job(2, 'b'));
    qrdListPausedJob(table, job(5, 'c'));
    expect(table.map((e) => e.id), [1, 2, 5]);
    expect(table[1].state, JobState.paused);
  });

  test('a folder tells what of it was not sent', () {
    platformFFI.ffiBind =
        QrdFakeBind({'qrd_drop_skipped': '{n} links, {m} others'});
    final jobs = JobController(() => throw 'no session', () => null);
    jobs.jobTable.add(JobProgress()
      ..id = 4
      ..type = JobType.transfer
      ..state = JobState.done);
    expect(jobs.jobTable[0].getStatus(), isNot(contains('\n')));
    jobs.qrdFilesSkipped({'id': '4', 'links': '2', 'specials': '1'});
    jobs.qrdFilesSkipped({'id': '9', 'links': '7', 'specials': '7'});
    expect(jobs.jobTable[0].getStatus(), endsWith('\n2 links, 1 others'));
  });
}
