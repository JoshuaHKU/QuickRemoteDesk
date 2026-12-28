import 'package:flutter_hbb/common/widgets/dialog.dart';
import 'package:flutter_test/flutter_test.dart';

/// Doc 70 item 1, the table of texts.
void main() {
  test('after a login only what the user can do something about', () {
    tip(String result) => qrdOsPasswordNotice(result, false);
    for (final r in [
      'typed',
      'not_locked',
      'secure_prompt',
      'not_allowed',
      'busy',
      ''
    ]) {
      expect(tip(r), (tip: null, ask: null), reason: r);
    }
    expect(tip('login_screen'), (tip: 'qrd_os_pw_auto_tip', ask: null));
    expect(tip('unknown'), (tip: 'qrd_os_pw_auto_tip', ask: null));
    expect(tip('old_host'), (tip: 'qrd_os_pw_auto_old_tip', ask: null));
  });

  test('by hand: "anyway" is offered where it can do something', () {
    of(String result) => qrdOsPasswordNotice(result, true);
    expect(of('typed'), (tip: null, ask: null));
    expect(of('not_locked').ask, 'qrd_os_pw_not_locked_tip');
    expect(of('login_screen').ask, 'qrd_os_pw_login_screen_tip');
    expect(of('unknown').ask, 'qrd_os_pw_unknown_tip');
    expect(of('old_host').ask, 'qrd_os_pw_unknown_tip');
    for (final r in ['secure_prompt', 'not_allowed', 'busy']) {
      expect(of(r).ask, isNull, reason: r);
      expect(of(r).tip, isNotNull, reason: r);
    }
  });
}
