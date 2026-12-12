import 'package:flutter_hbb/common/qrd/qrd_account.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('validatePasswordChange', () {
    test('requires every field', () {
      expect(validatePasswordChange('', 'abcdefghij', 'abcdefghij'),
          'qrd_pw_err_empty');
      expect(validatePasswordChange('old', '', ''), 'qrd_pw_err_empty');
      expect(
          validatePasswordChange('old', 'abcdefghij', ''), 'qrd_pw_err_empty');
    });

    test('enforces the server minimum length in characters', () {
      expect(kQrdMinPasswordLen, 10);
      expect(validatePasswordChange('old', '123456789', '123456789'),
          'qrd_pw_err_short');
      // Ten CJK characters are ten characters, as on the server.
      const cjk = '密码密码密码密码密码';
      expect(validatePasswordChange('old', cjk, cjk), isNull);
    });

    test('new and confirm must match and differ from the current one', () {
      expect(validatePasswordChange('old', 'abcdefghij', 'abcdefghik'),
          'qrd_pw_err_mismatch');
      expect(validatePasswordChange('abcdefghij', 'abcdefghij', 'abcdefghij'),
          'qrd_pw_err_same');
      expect(validatePasswordChange('old', 'abcdefghij', 'abcdefghij'), isNull);
    });
  });

  group('classifyPasswordReply', () {
    test('maps server answers', () {
      expect(classifyPasswordReply({'status': 200, 'ok': true}),
          QrdPasswordResult.ok);
      expect(
          classifyPasswordReply(
              {'status': 200, 'error': 'Current password is wrong'}),
          QrdPasswordResult.wrongCurrent);
      expect(
          classifyPasswordReply(
              {'status': 200, 'error': 'New password is too short'}),
          QrdPasswordResult.tooShort);
      expect(classifyPasswordReply({'status': 429, 'error': 'rate_limited'}),
          QrdPasswordResult.tooMany);
      expect(
          classifyPasswordReply({'status': 401, 'error': 'Not authenticated'}),
          QrdPasswordResult.signedOut);
      expect(classifyPasswordReply({'status': 0, 'error': 'connect refused'}),
          QrdPasswordResult.network);
      expect(classifyPasswordReply({'status': 200, 'error': 'Server error'}),
          QrdPasswordResult.failed);
      expect(classifyPasswordReply({'status': 500, 'ok': true}),
          QrdPasswordResult.failed);
    });

    test('every result has a message key', () {
      for (final r in QrdPasswordResult.values) {
        expect(passwordResultKey(r), startsWith('qrd_'));
      }
    });
  });

  group('update channel and date', () {
    test('channel keys', () {
      expect(qrdChannelKey('stable'), 'qrd_update_channel_stable');
      expect(qrdChannelKey('test'), 'qrd_update_channel_test');
      expect(qrdChannelKey(null), isNull);
      expect(qrdChannelKey('beta'), isNull);
    });

    test('publish date', () {
      final secs = DateTime(2026, 12, 5, 12).millisecondsSinceEpoch ~/ 1000;
      expect(qrdPublishDate(secs), '2026-12-05');
      expect(qrdPublishDate('$secs'), '2026-12-05');
      expect(qrdPublishDate(null), '-');
      expect(qrdPublishDate(0), '-');
      expect(qrdPublishDate('x'), '-');
    });

    test('offered release first, then top level', () {
      expect(
          qrdUpdateChannelDate({
            'channel': 'stable',
            'available': {'channel': 'test', 'published_at': 5},
          }),
          ('test', 5));
      expect(qrdUpdateChannelDate({'channel': 'stable', 'available': null}),
          ('stable', null));
      expect(qrdUpdateChannelDate({}), (null, null));
    });
  });
}
