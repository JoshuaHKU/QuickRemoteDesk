// Doc 29d [02]: some UI calls into Rust block an frb worker for the length of
// a network request, and there are only a few workers (session input uses the
// same pool). Fetches that fan out per device go through this queue so that at
// most one of them holds a worker at a time.

import 'dart:async';

/// Runs keyed jobs one at a time, in the order they were added. A key that is
/// already waiting or running is not added again.
class QrdSerialQueue {
  Future<void> _tail = Future.value();
  final Set<String> _pending = {};

  /// Keys waiting or running.
  int get length => _pending.length;

  /// Whether a job under [key] is waiting or running.
  bool contains(String key) => _pending.contains(key);

  /// Queues [job] under [key]; false when [key] is already queued. [done],
  /// if given, completes when the job has finished. An error thrown by a job
  /// is dropped so that it cannot stop the queue.
  bool add(String key, Future<void> Function() job, {Completer<void>? done}) {
    if (!_pending.add(key)) return false;
    _tail = _tail.then((_) async {
      try {
        await job();
      } catch (_) {
      } finally {
        _pending.remove(key);
        done?.complete();
      }
    });
    return true;
  }
}
