// The connection for files dropped on the remote picture (doc 89e §2.2), with a core that
// only writes down what it is asked for.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/desktop/widgets/qrd_drop_panel.dart';
import 'package:flutter_hbb/desktop/widgets/tabbar_widget.dart';
import 'package:flutter_hbb/generated_bridge.dart';
import 'package:flutter_hbb/models/file_model.dart';
import 'package:flutter_hbb/models/model.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:flutter_hbb/models/qrd_drop_model.dart';
import 'package:flutter_test/flutter_test.dart';

import 'qrd_fake_ffi.dart';

class _Bind extends QrdFakeBind {
  _Bind() : super({'qrd_drop_saved': 'Saved in {dir}'});
  final calls = <String>[];
  var _id = 0;
  late StreamController<EventToUI> events;

  List<String> of(String name) =>
      calls.where((c) => c.startsWith(name)).toList();

  @override
  dynamic noSuchMethod(Invocation i) {
    final a = i.namedArguments;
    switch (i.memberName) {
      case #mainGetCommonSync:
        return '${++_id}';
      case #sessionAddSync:
        calls.add('add drop=${a[#qrdDrop]} files=${a[#isFileTransfer]} '
            'token=${a[#connToken]}');
        return '';
      case #sessionStart:
        calls.add('start');
        events = StreamController<EventToUI>();
        return events.stream;
      case #sessionReconnect:
        calls.add('reconnect');
        return Future<void>.value();
      case #sessionReadRemoteDir:
        calls.add('list ${a[#path]} hidden=${a[#includeHidden]}');
        return Future<void>.value();
      case #sessionSendFiles:
        calls.add('send ${a[#actId]} ${a[#path]} > ${a[#to]}');
        return Future<void>.value();
      case #sessionAddJob:
        calls.add('job ${a[#actId]} ${a[#path]} > ${a[#to]} at ${a[#fileNum]}');
        return Future<void>.value();
      case #sessionResumeJob:
        calls.add('resume ${a[#actId]}');
        return Future<void>.value();
      case #sessionCancelJob:
        calls.add('cancel ${a[#actId]}');
        return Future<void>.value();
      case #sessionReadLocalEmptyDirsRecursiveSync:
        return Future<String>.value(jsonEncode([
          {'id': 0, 'path': '${a[#path]}/empty', 'entries': []}
        ]));
      case #sessionCreateDir:
        calls.add('mkdir ${a[#path]}');
        return Future<void>.value();
      case #sessionClose:
        calls.add('close');
        return Future<void>.value();
      case #mainHasGpuTextureRender:
      case #mainGetUseTextureRender:
        return false;
      case #sessionGetTrackpadSpeed:
        return Future<int?>.value(null);
      case #sessionGetFlutterOption:
        return Future<String?>.value(null);
    }
    return super.noSuchMethod(i);
  }
}

const _windows = 'Windows';

void main() {
  late _Bind core;
  late QrdDropModel model;
  late Directory dir;
  String? refusal;

  setUpAll(() => dir = Directory.systemTemp.createTempSync('qrd-drop-model'));
  tearDownAll(() => dir.deleteSync(recursive: true));

  String file(String name) =>
      (File('${dir.path}/$name')..writeAsStringSync('x')).path;

  Future<void> tell(WidgetTester t, Map<String, dynamic> evt) async {
    core.events.add(EventToUI_Event(jsonEncode(evt)));
    await t.pump();
  }

  Future<void> loggedIn(WidgetTester t, [String platform = _windows]) =>
      tell(t, {'name': 'peer_info', 'version': '1.4.0', 'platform': platform});

  Future<void> folder(WidgetTester t, String path,
          {List<String> dirs = const [],
          List<String> others = const [],
          bool downloads = true,
          String error = ''}) =>
      tell(t, {
        'name': 'qrd_drop_dir',
        'path': path,
        'dirs': jsonEncode(dirs),
        'others': jsonEncode(others),
        'downloads': downloads ? 'Y' : '',
        'error': error,
      });

  Future<void> lost(WidgetTester t, {bool retry = true}) => tell(t, {
        'name': 'msgbox',
        'type': 'error',
        'title': 'Connection Error',
        'text': 'Reset by the peer',
        'hasRetry': '$retry',
      });

  FFI ffi() => qrdWithoutTimers(() => FFI(null));

  Future<void> begin(WidgetTester t) async {
    core = _Bind();
    platformFFI.ffiBind = core;
    refusal = null;
    model = QrdDropModel(
        id: '111111111',
        refusal: () => refusal,
        connToken: () => 'token',
        overlay: OverlayKeyState.new,
        newFfi: ffi);
  }

  Future<void> end(WidgetTester t) async {
    model.dispose();
    await t.pumpWidget(const SizedBox());
    await t.pump(const Duration(minutes: 5));
  }

  // T3
  testWidgets('a refused drop makes no connection', (t) async {
    await begin(t);
    refusal = 'qrd_drop_no_permission';
    expect(model.hover(), (ok: false, text: 'qrd_drop_no_permission'));
    model.drop([file('a.txt')]);
    await t.pump(const Duration(seconds: 5));
    expect(core.calls, isEmpty);
    expect(model.visible, isFalse);
    refusal = null;
    expect(model.hover(), (ok: true, text: 'qrd_drop_here'));
    await end(t);
  });

  testWidgets('dropped files go to the Downloads folder under free names',
      (t) async {
    await begin(t);
    final a = file('a.txt');
    model.drop([a]);
    await t.pump();
    expect(core.of('add'), ['add drop=true files=true token=token']);
    expect(model.unfinished, 1);
    await loggedIn(t);
    expect(core.of('send'), isEmpty);
    await folder(t, r'D:\下载', others: ['A.TXT', 'b.txt.download']);
    expect(core.of('send').single, endsWith(' $a > D:\\下载\\a (1).txt'));

    // The next drop lists the folder again; the names given out still count.
    final b = file('b.txt');
    model.drop([a, b]);
    await t.pump();
    expect(core.of('list'), [r'list D:\下载 hidden=true']);
    expect(core.of('add').length, 1);
    await folder(t, r'D:\下载', others: ['A.TXT'], downloads: false);
    expect(core.of('send').skip(1).map((s) => s.split(' > ').last),
        [r'D:\下载\a (2).txt', r'D:\下载\b.txt']);

    final first = model.jobs.first;
    await tell(t, {'name': 'job_done', 'id': '${first.id}', 'file_num': '0'});
    expect(model.nameOf(first), 'a (1).txt');
    expect(model.textOf(first), r'Saved in D:\下载');
    expect(model.unfinished, 2);
    await end(t);
  });

  // Review R2: an older host writes over a file that appears after it was asked.
  testWidgets('an older host: a new folder for each drop', (t) async {
    const name = r'QRDesk \d{4}-\d\d-\d\d \d{6}-\d{3}';
    await begin(t);
    final a = file('a.txt');
    model.drop([a]);
    await t.pump();
    await loggedIn(t, 'Linux');
    await folder(t, '/home/x',
        dirs: ['Downloads'], others: ['a.txt'], downloads: false);
    expect(core.of('list'), ['list /home/x/Downloads hidden=true']);
    expect(core.of('send'), isEmpty);
    // The names in Downloads do not matter: the file keeps its own.
    await folder(t, '/home/x/Downloads', others: ['a.txt'], downloads: false);
    expect(
        core.of('send').single, matches(' > /home/x/Downloads/$name/a.txt\$'));
    final first = model.jobs.single;
    final own = first.to.substring(0, first.to.length - '/a.txt'.length);
    expect(model.note, 'qrd_drop_own_folder');
    await tell(t, {'name': 'job_done', 'id': '${first.id}', 'file_num': '0'});
    expect(model.textOf(first), 'Saved in $own');

    await t.runAsync(() => Future.delayed(const Duration(milliseconds: 5)));
    final sub = Directory('${dir.path}/A.txt.d')..createSync();
    model.drop([a, sub.path]);
    await t.pump();
    await folder(t, '/home/x/Downloads', dirs: ['a.txt'], downloads: false);
    final to = [for (final j in model.jobs.skip(1)) j.to];
    expect(to.first, matches('^/home/x/Downloads/$name/a.txt\$'));
    expect(to.last, to.first.replaceFirst(RegExp(r'a\.txt$'), 'A.txt.d'));
    expect(to.first, isNot(first.to));
    await end(t);

    await begin(t);
    model.drop([a]);
    await t.pump();
    await loggedIn(t);
    await folder(t, r'C:\Users\x', others: ['a.txt'], downloads: false);
    expect(core.of('send').single,
        matches(r' > C:\\Users\\x\\' + name + r'\\a.txt$'));
    await end(t);
  });

  testWidgets('a folder that cannot be read is told, not replaced', (t) async {
    await begin(t);
    model.drop([file('a.txt')]);
    await t.pump();
    await loggedIn(t, 'Mac OS');
    await folder(t, '/Users/x/Downloads', error: 'not permitted');
    expect(model.note, 'qrd_drop_no_dir: not permitted');
    expect(core.of('send'), isEmpty);
    expect(model.unfinished, 0);
    await end(t);
  });

  testWidgets('no answer: a hint, then nothing may be sent later', (t) async {
    await begin(t);
    model.drop([file('a.txt')]);
    await t.pump();
    await loggedIn(t);
    await t.pump(const Duration(seconds: 14));
    expect(model.note, '');
    await t.pump(const Duration(seconds: 3));
    expect(model.note, 'qrd_drop_quiet');
    await t.pump(const Duration(seconds: 50));
    expect(model.note, 'qrd_drop_gave_up');
    expect(core.of('close').length, 1);
    await folder(t, r'D:\x');
    expect(core.of('send'), isEmpty);
    await end(t);
  });

  testWidgets('it disconnects after a minute without work', (t) async {
    await begin(t);
    model.drop([file('a.txt')]);
    await t.pump();
    await loggedIn(t);
    await folder(t, r'D:\x');
    await tell(t,
        {'name': 'job_done', 'id': '${model.jobs.single.id}', 'file_num': '0'});
    await t.pump(const Duration(seconds: 55));
    expect(core.of('close'), isEmpty);
    await t.pump(const Duration(seconds: 10));
    expect(core.of('close').length, 1);
    expect(model.visible, isTrue);
    model.drop([file('b.txt')]);
    await t.pump();
    expect(core.of('add').length, 2);
    await end(t);
  });

  testWidgets('a lost connection: again by itself, and what is not restored',
      (t) async {
    await begin(t);
    model.drop([file('a.txt'), file('b.txt')]);
    await t.pump();
    await loggedIn(t);
    await folder(t, r'D:\x');
    final [a, b] = model.jobs.toList();
    await tell(t, {
      'name': 'job_progress',
      'id': '${a.id}',
      'file_num': '-1',
      'speed': '1',
      'finished_size': '1'
    });
    await lost(t);
    expect(model.note, 'qrd_drop_reconnecting');
    expect(core.of('reconnect'), isEmpty);
    await t.pump(const Duration(seconds: 1));
    expect(core.of('reconnect').length, 1);
    await loggedIn(t);
    // The core has only the first one; it had been about to go on.
    await tell(t, {
      'name': 'load_last_job',
      'value': jsonEncode({
        'id': a.id,
        'remote': a.to,
        'to': a.jobName,
        'show_hidden': true,
        'file_num': 0,
        'is_remote': false,
        'stay_paused': true,
      })
    });
    // Not before it is known what is there.
    expect(core.of('resume'), isEmpty);
    await folder(t, r'D:\x', others: ['a.txt']);
    expect(core.of('resume'), ['resume ${a.id}']);
    expect(a.state, JobState.inProgress);
    expect(b.state, JobState.error);
    expect(b.err, 'qrd_drop_unfinished');
    // It keeps its name, as a part of it may be there.
    model.retry(b);
    await t.pump();
    expect(core.of('job').last, 'job ${b.id} ${b.jobName} > D:\\x\\b.txt at 0');
    expect(core.of('resume').last, 'resume ${b.id}');
    await end(t);
  });

  Future<void> restored(WidgetTester t, JobProgress j) => tell(t, {
        'name': 'load_last_job',
        'value': jsonEncode({
          'id': j.id,
          'remote': j.to,
          'to': j.jobName,
          'show_hidden': true,
          'file_num': 0,
          'is_remote': false,
        })
      });

  Future<void> done(WidgetTester t, JobProgress j) =>
      tell(t, {'name': 'job_done', 'id': '${j.id}', 'file_num': '0'});

  // Review S2
  testWidgets('nothing left to send: it does not connect again', (t) async {
    await begin(t);
    model.drop([file('a.txt')]);
    await t.pump();
    await loggedIn(t);
    await folder(t, r'D:\x');
    await done(t, model.jobs.single);
    await lost(t);
    await t.pump(const Duration(minutes: 3));
    expect(core.of('reconnect'), isEmpty);
    expect(core.of('close').length, 1);
    expect(model.link, QrdDropLink.off);
    expect(model.note, '');
    await end(t);

    // Taken back before the other side has accepted.
    await begin(t);
    final a = file('a.txt');
    model.drop([a]);
    await t.pump();
    model.cancelWaiting(a);
    await t.pump();
    expect(core.of('close').length, 1);
    expect(model.link, QrdDropLink.off);
    await end(t);

    // Cancelled while it was trying again.
    await begin(t);
    model.drop([a]);
    await t.pump();
    await loggedIn(t);
    await folder(t, r'D:\x');
    await lost(t);
    model.cancel(model.jobs.single);
    await t.pump(const Duration(minutes: 3));
    expect(core.of('reconnect'), isEmpty);
    expect(model.link, QrdDropLink.off);
    await end(t);
  });

  // Review S6
  testWidgets('what stopped goes on only after "Retry"', (t) async {
    await begin(t);
    model.drop([file('a.txt'), file('b.txt')]);
    await t.pump();
    await loggedIn(t);
    await folder(t, r'D:\x');
    final [a, b] = model.jobs.toList();
    await lost(t, retry: false);
    expect([a.err, b.err], ['qrd_drop_unfinished', 'qrd_drop_unfinished']);
    model.drop([file('c.txt')]);
    await t.pump();
    await loggedIn(t);
    await restored(t, a);
    await restored(t, b);
    await folder(t, r'D:\x');
    expect(core.of('resume'), isEmpty);
    expect([a.state, b.state], [JobState.error, JobState.error]);
    expect(core.of('send').last, endsWith(r'D:\x\c.txt'));

    // The button of the whole connection means all of them.
    await done(t, model.jobs.last);
    await lost(t, retry: false);
    model.retryAll();
    await t.pump();
    await loggedIn(t);
    await folder(t, r'D:\x');
    expect(core.of('resume'), ['resume ${a.id}', 'resume ${b.id}']);
    await end(t);
  });

  // Review S7
  testWidgets('a cancelled transfer is not restored', (t) async {
    await begin(t);
    model.drop([file('a.txt'), file('b.txt')]);
    await t.pump();
    await loggedIn(t);
    await folder(t, r'D:\x');
    final [a, b] = model.jobs.toList();
    await lost(t);
    await t.pump(const Duration(seconds: 1));
    model.cancel(a);
    await loggedIn(t);
    await restored(t, a);
    await restored(t, b);
    await folder(t, r'D:\x');
    expect(a.state, JobState.done);
    expect(a.err, 'cancel');
    expect(core.of('cancel'), ['cancel ${a.id}', 'cancel ${a.id}']);
    expect(core.of('resume'), ['resume ${b.id}']);
    await end(t);
  });

  // Review R2: with a list that comes late, or never, too.
  testWidgets('an older host goes on only in a folder of our own', (t) async {
    for (final (before, after, resumed) in [
      (false, false, true),
      // Updated or put back meanwhile.
      (false, true, true),
      (true, false, false),
    ]) {
      await begin(t);
      model.drop([file('a.txt')]);
      await t.pump();
      await loggedIn(t);
      await folder(t, r'D:\x', downloads: before);
      final a = model.jobs.single;
      final to = a.to;
      await lost(t);
      await t.pump(const Duration(seconds: 1));
      await loggedIn(t);
      await restored(t, a);
      await folder(t, r'D:\x',
          others: ['a.txt', 'a.txt.download'], downloads: after);
      expect(core.of('resume').length, resumed ? 1 : 0,
          reason: '$before $after');
      expect(a.to, to);
      if (!resumed) expect(model.textOf(a), 'qrd_drop_not_resumed');
      await end(t);
    }
    // The list never comes.
    await begin(t);
    model.drop([file('a.txt')]);
    await t.pump();
    await loggedIn(t);
    await folder(t, r'D:\x', downloads: false);
    final a = model.jobs.single;
    expect(a.to, matches(r'^D:\\x\\QRDesk [-\d ]+\\a.txt$'));
    await lost(t);
    await t.pump(const Duration(seconds: 1));
    await loggedIn(t);
    await restored(t, a);
    await t.pump(const Duration(seconds: 4));
    expect(core.of('resume'), ['resume ${a.id}']);
    await end(t);
  });

  // Review M1
  testWidgets('the names that files really got are shown', (t) async {
    await begin(t);
    final sub = Directory('${dir.path}/f')..createSync();
    model.drop([file('a.txt'), sub.path]);
    await t.pump();
    await loggedIn(t);
    await folder(t, r'D:\x');
    final [a, f] = model.jobs.toList();
    Future<void> renamed(JobProgress j, String name) =>
        tell(t, {'name': 'qrd_file_renamed', 'id': '${j.id}', 'file': name});
    await renamed(a, 'a (1).txt');
    await renamed(a, r'..\a.txt');
    await renamed(f, 'x (1).txt');
    await renamed(f, 'x (1).txt');
    await renamed(f, 's/y (1).txt');
    await done(t, a);
    await done(t, f);
    expect(model.nameOf(a), 'a (1).txt');
    expect(model.textOf(a), r'Saved in D:\x');
    expect(model.nameOf(f), 'f');
    expect(model.textOf(f), contains('qrd_drop_renamed'));
    // The next one does not take that name.
    model.drop([file('a.txt')]);
    await folder(t, r'D:\x', others: ['a.txt'], downloads: false);
    expect(core.of('send').last, endsWith(r'D:\x\a (2).txt'));
    await end(t);
  });

  // Doc 92 B4 (93 N6): a file that got another name over there goes on under the new name,
  // even when what the core saved still has the old one.
  // 文档 92 B4（93 N6）：在对方那里改过名的文件按新名字续传，即使核心保存的任务里还是旧名字。
  testWidgets('a renamed file goes on under its new name', (t) async {
    await begin(t);
    model.drop([file('a.txt')]);
    await t.pump();
    await loggedIn(t);
    await folder(t, r'D:\x');
    final a = model.jobs.single;
    await tell(
        t, {'name': 'qrd_file_renamed', 'id': '${a.id}', 'file': 'a (1).txt'});
    await t.pump();
    expect(a.to, r'D:\x\a (1).txt');
    await lost(t);
    await t.pump(const Duration(seconds: 1));
    await loggedIn(t);
    // What the core saved still has the name that the file had then.
    // 核心保存的任务里还是文件当时的名字。
    await tell(t, {
      'name': 'load_last_job',
      'value': jsonEncode({
        'id': a.id,
        'remote': r'D:\x\a.txt',
        'to': a.jobName,
        'show_hidden': true,
        'file_num': 0,
        'is_remote': false,
      })
    });
    await folder(t, r'D:\x', others: ['a (1).txt']);
    // It goes on under the name that is really there, not the one it had.
    // 按真正在那里的名字续传，不是原来的名字。
    expect(core.of('job').last,
        'job ${a.id} ${a.jobName} > D:\\x\\a (1).txt at 0');
    await end(t);
  });

  // Review S5
  testWidgets('empty folders are made again, and what is left out is told',
      (t) async {
    await begin(t);
    final sub = Directory('${dir.path}/f')..createSync();
    model.drop([sub.path]);
    await t.pump();
    await loggedIn(t);
    await folder(t, r'D:\x');
    await t.pump();
    expect(core.of('mkdir'), [r'mkdir D:\x\f\empty']);
    final f = model.jobs.single;
    await tell(t, {
      'name': 'qrd_files_skipped',
      'id': '${f.id}',
      'links': '0',
      'specials': '0',
      'unreadable': '2'
    });
    expect(model.textOf(f), contains('qrd_drop_left_out'));
    expect(model.textOf(f), isNot(contains('qrd_drop_skipped')));
    await lost(t);
    await t.pump(const Duration(seconds: 1));
    await loggedIn(t);
    await restored(t, f);
    await folder(t, r'D:\x', dirs: ['f']);
    await t.pump();
    await t.pump();
    expect(core.of('mkdir').length, 2);
    await end(t);
  });

  // Review S8
  testWidgets('a question to the user here is not the silence of the host',
      (t) async {
    await begin(t);
    final overlay = OverlayKeyState();
    model = QrdDropModel(
        id: '111111111',
        refusal: () => null,
        connToken: () => null,
        overlay: () => overlay,
        newFfi: ffi);
    await t.pumpWidget(MaterialApp(
        home: Overlay(
            key: overlay.key,
            initialEntries: [OverlayEntry(builder: (_) => const Text('p'))])));
    model.drop([file('a.txt')]);
    await t.pump();
    await loggedIn(t);
    await tell(t, {
      'name': 'msgbox',
      'type': 're-input-password',
      'title': 'Wrong Password',
      'text': 'Do you want to enter again?',
    });
    await t.pump();
    expect(model.asking, isTrue);
    await t.pump(const Duration(seconds: 90));
    expect(model.note, '');
    expect(core.of('close'), isEmpty);
    expect(model.unfinished, 1);
    await end(t);
  });

  // Review S3
  testWidgets('in a small window the panel can be folded and closed',
      (t) async {
    for (final size in [const Size(400, 200), const Size(300, 260)]) {
      await begin(t);
      t.view.devicePixelRatio = 1;
      t.view.physicalSize = size;
      addTearDown(t.view.reset);
      await t.pumpWidget(MaterialApp(
          home: Material(
              child: Stack(
                  children: [QrdDropPanel(model: model, openWindow: () {})]))));
      model.drop([for (var i = 0; i < 12; i++) file('$i.txt')]);
      await t.pump();
      final window = Offset.zero & size;
      for (final f in [
        find.byIcon(Icons.expand_more),
        find.textContaining('Transfer file (')
      ]) {
        final r = t.getRect(f);
        expect(window.intersect(r), r, reason: '$size');
      }
      await t.tap(find.byIcon(Icons.expand_more));
      await t.pump();
      expect(model.collapsed, isTrue);
      await end(t);
    }
  });

  // Review S4
  testWidgets('thousands of files: few are drawn, and not for each message',
      (t) async {
    await begin(t);
    await t.pumpWidget(MaterialApp(
        home: Material(
            child: Stack(
                children: [QrdDropPanel(model: model, openWindow: () {})]))));
    model.drop([for (var i = 0; i < 2000; i++) file('$i.txt')]);
    await t.pump();
    await loggedIn(t);
    await folder(t, r'D:\x');
    await t.pump();
    expect(model.jobs.length, 2000);
    expect(find.byType(LinearProgressIndicator).evaluate().length,
        inInclusiveRange(1, 30));
    var told = 0;
    model.addListener(() => told++);
    for (var i = 0; i < 100; i++) {
      await tell(t, {
        'name': 'job_progress',
        'id': '${model.jobs[i].id}',
        'file_num': '-1',
        'speed': '1',
        'finished_size': '1'
      });
    }
    await t.pump(const Duration(milliseconds: 300));
    expect(told, 1);
    await end(t);
  });

  testWidgets('cancelled while disconnected: the core is told', (t) async {
    await begin(t);
    model.drop([file('a.txt')]);
    await t.pump();
    await loggedIn(t);
    await folder(t, r'D:\x');
    final job = model.jobs.single;
    await lost(t);
    model.cancel(job);
    await t.pump();
    expect(core.of('cancel'), ['cancel ${job.id}']);
    expect(model.textOf(job), contains('qrd_drop_left'));
    await end(t);
  });

  testWidgets('no permission any more: everything stops', (t) async {
    await begin(t);
    model.drop([file('a.txt')]);
    await t.pump();
    await loggedIn(t);
    await folder(t, r'D:\x');
    model.stopAll('qrd_drop_no_permission');
    await t.pump();
    final job = model.jobs.single;
    expect(core.calls.sublist(core.calls.length - 2),
        ['cancel ${job.id}', 'close']);
    expect(model.textOf(job), 'qrd_drop_no_permission');
    expect(model.unfinished, 0);
    await end(t);
  });

  testWidgets('refused by the host: told once, and not tried again', (t) async {
    await begin(t);
    model.drop([file('a.txt')]);
    await t.pump();
    await tell(t, {
      'name': 'msgbox',
      'type': 'error',
      'title': 'Login Error',
      'text': 'No permission of file transfer',
      'hasRetry': 'true',
    });
    expect(model.note, 'No permission of file transfer');
    expect(model.link, QrdDropLink.refused);
    await t.pump(const Duration(minutes: 3));
    expect(core.of('reconnect'), isEmpty);
    await end(t);
  });

  testWidgets('a password box on the page ends only this connection',
      (t) async {
    await begin(t);
    final overlay = OverlayKeyState();
    model = QrdDropModel(
        id: '111111111',
        refusal: () => null,
        connToken: () => null,
        overlay: () => overlay,
        newFfi: ffi);
    await t.pumpWidget(MaterialApp(
        home: Overlay(
            key: overlay.key,
            initialEntries: [OverlayEntry(builder: (_) => const Text('p'))])));
    model.drop([file('a.txt')]);
    await t.pump();
    await tell(t, {
      'name': 'msgbox',
      'type': 're-input-password',
      'title': 'Wrong Password',
      'text': 'Do you want to enter again?',
    });
    await t.pump();
    expect(find.text('Transfer file'), findsOneWidget);
    expect(model.asking, isTrue);
    await t.tap(find.text('Cancel'));
    await t.pump();
    expect(core.of('close').length, 1);
    expect(model.unfinished, 0);
    expect(model.asking, isFalse);
    await end(t);
  });

  testWidgets('the panel shows a transfer and cancels it', (t) async {
    await begin(t);
    await t.pumpWidget(MaterialApp(
        home: Material(
            child: Stack(
                children: [QrdDropPanel(model: model, openWindow: () {})]))));
    expect(find.text('Transfer file'), findsNothing);
    model.drop([file('a.txt')]);
    await t.pump();
    expect(find.text('a.txt'), findsOneWidget);
    expect(find.text('Connecting...'), findsOneWidget);
    await loggedIn(t);
    await folder(t, r'D:\x');
    await t.pump();
    expect(find.textContaining(r'D:\x'), findsOneWidget);
    await t.tap(find.byIcon(Icons.close));
    await t.pump();
    expect(core.of('cancel').length, 1);
    await end(t);
  });

  testWidgets('a tab with unfinished files asks before it closes', (t) async {
    await begin(t);
    final tabs = DesktopTabController(
        tabType: DesktopTabType.remoteScreen, onRemoved: (_, __) {});
    for (final key in ['a', 'b']) {
      tabs.state.value.tabs
          .add(TabInfo(key: key, label: key, page: const SizedBox()));
    }
    final answer = Completer<bool>();
    tabs.qrdMayClose = (key) => key == 'a' ? answer.future : null;
    tabs.closeBy('a');
    tabs.closeBy('b');
    expect(tabs.state.value.tabs.map((e) => e.key), ['a']);
    answer.complete(true);
    await t.pump();
    expect(tabs.length, 0);
    await end(t);
  });
}
