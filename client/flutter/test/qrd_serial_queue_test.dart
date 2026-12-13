// Doc 29d [02]: per-device fetches run one at a time.
import 'dart:async';

import 'package:flutter_hbb/common/qrd/qrd_serial_queue.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('jobs run one at a time, in order', () async {
    final q = QrdSerialQueue();
    var running = 0, maxRunning = 0;
    final order = <String>[];
    final done = Completer<void>();
    for (final k in ['a', 'b', 'c']) {
      q.add(k, () async {
        running++;
        if (running > maxRunning) maxRunning = running;
        await Future.delayed(const Duration(milliseconds: 5));
        order.add(k);
        running--;
      }, done: k == 'c' ? done : null);
    }
    await done.future;
    expect(order, ['a', 'b', 'c']);
    expect(maxRunning, 1);
    expect(q.length, 0);
  });

  test('a queued key is not added twice', () async {
    final q = QrdSerialQueue();
    var runs = 0;
    final done = Completer<void>();
    expect(q.add('a', () async => runs++), isTrue);
    expect(q.add('a', () async => runs++), isFalse);
    expect(q.contains('a'), isTrue);
    q.add('end', () async {}, done: done);
    await done.future;
    expect(runs, 1);
    expect(q.contains('a'), isFalse);
    // Once finished it can be queued again.
    final again = Completer<void>();
    expect(q.add('a', () async => runs++, done: again), isTrue);
    await again.future;
    expect(runs, 2);
  });

  test('a failing job does not stop the queue', () async {
    final q = QrdSerialQueue();
    final done = Completer<void>();
    var ran = false;
    q.add('bad', () async => throw StateError('x'));
    q.add('good', () async => ran = true, done: done);
    await done.future;
    expect(ran, isTrue);
  });
}
