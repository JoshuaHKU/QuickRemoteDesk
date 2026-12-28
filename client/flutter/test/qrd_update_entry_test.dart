// The rail's update entry and the session menu's
// "update this device" entry.
import 'package:flutter_hbb/common/qrd/qrd_api.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('qrdUpdateOffered', () {
    final base = {
      'enabled': true,
      'available': {'build': 23, 'version': '1.0.0'},
    };
    test('a known newer build is offered', () {
      expect(qrdUpdateOffered(base), isTrue);
    });
    test('nothing available, updates off or checking off: hidden', () {
      expect(qrdUpdateOffered({'enabled': true}), isFalse);
      expect(qrdUpdateOffered({...base, 'enabled': false}), isFalse);
      expect(qrdUpdateOffered({...base, 'check': false}), isFalse);
      expect(qrdUpdateOffered({'error': 'no answer'}), isFalse);
    });
    test('a skipped build is hidden unless it is already on its way', () {
      final skipped = {
        'enabled': true,
        'available': {'build': 23, 'skipped': true},
      };
      expect(qrdUpdateOffered(skipped), isFalse);
      expect(qrdUpdateOffered({...skipped, 'phase': 'downloading'}), isTrue);
      expect(qrdUpdateOffered({...skipped, 'phase': 'uptodate'}), isFalse);
    });
  });

  test('an update that was undone is told until the next one is on its way',
      () {
    expect(qrdUpdateRolledBack({'phase': 'idle'}), isNull);
    expect(qrdUpdateRolledBack({'phase': 'idle', 'rolled_back': null}), isNull);
    final s = {'phase': 'idle', 'rolled_back': 82};
    expect(qrdUpdateRolledBack(s), 82);
    expect(qrdUpdateRolledBack({...s, 'phase': 'failed'}), 82);
    expect(qrdUpdateRolledBack({...s, 'phase': 'installing'}), isNull);
  });

  test('files that are not all back are told apart from an undone update', () {
    expect(qrdUpdateNotRestored({'phase': 'idle'}), isFalse);
    final s = {'phase': 'failed', 'rolled_back': 84, 'not_restored': true};
    expect(qrdUpdateNotRestored(s), isTrue);
    expect(qrdUpdateNotRestored({...s, 'not_restored': false}), isFalse);
    expect(qrdUpdateNotRestored({...s, 'phase': 'installing'}), isFalse);
  });

  test('a disk that is too full is named with what it needs', () {
    final s = {
      'phase': 'failed',
      'no_room': {'volume': 'C:', 'need_mb': 650, 'free_mb': 12},
    };
    expect(qrdUpdateNoRoom(s), (disk: 'C:', need: 650, free: 12));
    expect(qrdUpdateNoRoom({...s, 'phase': 'checking'}), isNull);
    expect(qrdUpdateNoRoom({'phase': 'failed', 'no_room': null}), isNull);
  });

  group('qrdPushOffer', () {
    final info = {
      'build': 20,
      'online': true,
      'enabled': true,
      'latest': {'build': 23, 'version': '1.0.0'},
    };
    test('an online device behind the latest build gets the entry', () {
      final o = qrdPushOffer(info);
      expect(o, isNotNull);
      expect(o!.from, 20);
      expect(o.to, '1.0.0 (23)');
      expect(qrdCanPushUpdate(info), isTrue);
    });
    test('without a version string the build alone is shown', () {
      expect(
          qrdPushOffer({
            ...info,
            'latest': {'build': 23}
          })!
              .to,
          '23');
    });
    test('up to date, offline, updates off, or nothing known: no entry', () {
      expect(qrdPushOffer({...info, 'build': 23}), isNull);
      expect(qrdPushOffer({...info, 'build': 24}), isNull);
      expect(qrdPushOffer({...info, 'online': false}), isNull);
      expect(qrdPushOffer({...info, 'enabled': false}), isNull);
      expect(qrdPushOffer({...info, 'latest': null}), isNull);
      expect(qrdPushOffer({...info, 'build': null}), isNull);
      expect(qrdPushOffer({}), isNull);
    });
  });
}
