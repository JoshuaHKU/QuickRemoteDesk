// Names that come from the other side must not choose where a download lands
// (doc 43, FL-01).
import 'package:flutter_hbb/models/file_model.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('only a single component is a name', () {
    for (final ok in ['a.txt', '..a', 'a b', '中文.txt', '.hidden']) {
      expect(PathUtil.isSingleName(ok, true), isTrue, reason: ok);
      expect(PathUtil.isSingleName(ok, false), isTrue, reason: ok);
    }
    for (final bad in [
      '',
      '.',
      '..',
      '/etc/x',
      '../x',
      'a/../../x',
      'a\x00b'
    ]) {
      expect(PathUtil.isSingleName(bad, true), isFalse, reason: bad);
      expect(PathUtil.isSingleName(bad, false), isFalse, reason: bad);
    }
    for (final bad in [
      r'..\x',
      r'a   \..\..\x',
      'C:',
      r'C:\x',
      r'\\h\s',
      'a:b'
    ]) {
      expect(PathUtil.isSingleName(bad, true), isFalse, reason: bad);
    }
    expect(PathUtil.isSingleName('a:b', false), isTrue);
  });

  test('empty directories stay below the destination', () {
    String? f(String root, String p, bool win, {bool toWin = false}) =>
        PathUtil.getOtherSidePath(
            root, p, win, toWin ? r'C:\dl' : '/dl', toWin);
    expect(f('/home/u', '/home/u/a/b', false), '/dl/a/b');
    expect(f(r'D:\x', r'D:\x\a\b', true), '/dl/a/b');
    expect(f('/home/u', '/home/u/a', false, toWin: true), r'C:\dl\a');
    expect(f('/home/u', '/home/evil', false), isNull);
    expect(f('/home/u', '/etc/x/y', false), isNull);
    expect(f(r'D:\x', r'C:\evil', true), isNull);
    expect(f(r'D:\x', r'C:\evil', true, toWin: true), isNull);
    expect(f('/home/u', r'/home/u/a\..\..\x', false, toWin: true), isNull);
  });
}
