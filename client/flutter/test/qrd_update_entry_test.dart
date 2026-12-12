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
