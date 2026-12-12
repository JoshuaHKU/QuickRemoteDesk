// legacy 1.8: error model of the QRDeskServer calls.
import 'package:flutter_hbb/common/qrd/qrd_api.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('qrdErrorKey', () {
    test('known codes map to their key', () {
      expect(qrdErrorKey('rate_limited'), 'qrd_err_rate_limited');
      expect(qrdErrorKey('not_logged_in'), 'qrd_err_not_logged_in');
      expect(qrdErrorKey('bad_url'), 'qrd_err_bad_url');
    });
    test('unknown or missing codes are a server error', () {
      expect(qrdErrorKey('something_new'), 'qrd_err_server_error');
      expect(qrdErrorKey(null), 'qrd_err_server_error');
      expect(qrdErrorKey(''), 'qrd_err_server_error');
    });
  });

  group('parseQrdAnswer', () {
    test('success carries the body', () {
      final r = parseQrdAnswer({
        'status': 200,
        'body': {
          'items': [1, 2]
        }
      });
      expect(r.ok, isTrue);
      expect((r.data as Map)['items'], [1, 2]);
    });

    test('1.8 local error object keeps the detail out of the key', () {
      final r = parseQrdAnswer({
        'error': {
          'code': 'transport',
          'detail':
              'error sending request for url (https://rd.example.com:41120/api/qrd/audit)'
        }
      });
      expect(r.ok, isFalse);
      expect(r.code, 'transport');
      expect(r.errorKey, 'qrd_err_transport');
      expect(r.errorKey.contains('http'), isFalse);
      expect(r.detail, contains('rd.example.com'));
    });

    test('1.7 style string codes still work', () {
      expect(parseQrdAnswer({'error': 'not_logged_in'}).code, 'not_logged_in');
      expect(parseQrdAnswer({'error': 'qrd_api_unavailable'}).errorKey,
          'qrd_err_qrd_api_unavailable');
    });

    test('a sentence is an unknown failure, kept only as detail', () {
      final r = parseQrdAnswer({'error': 'connection refused (os error 61)'});
      expect(r.code, 'server_error');
      expect(r.detail, contains('refused'));
    });

    test('an error in the body fails even with HTTP 200', () {
      final r = parseQrdAnswer({
        'status': 200,
        'body': {
          'error': 'bad_ip',
          'items': ['1.2.3']
        }
      });
      expect(r.ok, isFalse);
      expect(r.code, 'bad_ip');
    });

    test('server error objects in the body', () {
      final r = parseQrdAnswer({
        'status': 400,
        'body': {
          'error': 'bad_url',
          'detail': 'resolves to a private address',
          'index': 1
        }
      });
      expect(r.code, 'bad_url');
    });

    test('HTTP status without a body error', () {
      expect(parseQrdAnswer({'status': 429, 'body': ''}).code, 'rate_limited');
      expect(parseQrdAnswer({'status': 401, 'body': ''}).code, 'not_logged_in');
      expect(
          parseQrdAnswer({'status': 426, 'body': ''}).code, 'https_required');
      expect(parseQrdAnswer({'status': 502, 'body': 'Bad Gateway'}).code,
          'server_error');
    });

    test('garbage', () {
      expect(parseQrdAnswer('nope').code, 'transport');
      expect(parseQrdAnswerJson('{not json').code, 'transport');
    });

    test('stale login wording maps to its own message', () {
      expect(parseQrdAnswer({'error': 'Stale request'}).code, 'stale_request');
    });
  });
}
