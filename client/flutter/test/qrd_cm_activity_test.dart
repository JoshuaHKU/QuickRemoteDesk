import 'package:flutter_hbb/models/qrd_cm_activity.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('qrd activity lights up and expires after 2 s', () {
    final a = QrdCmActivity();
    final t0 = DateTime(2026, 12, 5, 10);
    expect(a.anyActive(t0), isFalse);
    a.mark(kQrdActMouse | kQrdActKeyboard, t0);
    expect(a.isActive(kQrdActMouse, t0), isTrue);
    expect(a.isActive(kQrdActKeyboard, t0), isTrue);
    expect(a.isActive(kQrdActFile, t0), isFalse);
    expect(a.activeKinds(t0.add(const Duration(milliseconds: 1999))),
        kQrdActMouse | kQrdActKeyboard);
    expect(a.anyActive(t0.add(const Duration(seconds: 2))), isFalse);
  });

  test('qrd activity kinds expire independently', () {
    final a = QrdCmActivity();
    final t0 = DateTime(2026, 12, 5, 10);
    a.mark(kQrdActMouse, t0);
    a.mark(kQrdActClipboard, t0.add(const Duration(seconds: 1)));
    final t = t0.add(const Duration(milliseconds: 2500));
    expect(a.isActive(kQrdActMouse, t), isFalse);
    expect(a.isActive(kQrdActClipboard, t), isTrue);
  });

  test('qrd auth kind keys', () {
    expect(qrdAuthKindKey('same_account'), 'qrd_cm_auth_same_account');
    expect(qrdAuthKindKey('otp'), 'qrd_cm_auth_otp');
    expect(qrdAuthKindKey(''), '');
    expect(qrdAuthKindKey('unknown'), '');
  });
}
