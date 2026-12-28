// Doc 92 §J: the Android items of build 86 -- the controlled-side tunnel
// switch (J1) and the change-password entry (J2). The change-password form
// rules themselves stay in qrd_account_test.dart; these pin what is new:
// the switch's three-state option mapping, the entry's visibility rule and
// which results close the dialog.
//
// 文档 92 §J：b86 的安卓对齐项——被控端端口转发开关（J1）与改密入口（J2）。改密表单
// 校验仍在 qrd_account_test.dart；这里锁定新增部分：开关的三态选项映射、入口可见性与
// 哪些结果会收场对话框。
import 'package:flutter_hbb/common/qrd/qrd_account.dart';
import 'package:flutter_hbb/common/widgets/qrd_features.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('the Android tunnel switch (J1)', () {
    test('unset and yes both mean allowed, like every enable- option', () {
      expect(qrdTunnelAllowedFromOption(''), isTrue,
          reason: 'unset is allowed -- the b85 state the switch opens on');
      expect(qrdTunnelAllowedFromOption('Y'), isTrue);
    });

    test('an explicit N is the only way off', () {
      expect(qrdTunnelAllowedFromOption('N'), isFalse);
    });

    test('the switch always writes an explicit Y or N', () {
      expect(qrdTunnelOptionFor(true), 'Y');
      expect(qrdTunnelOptionFor(false), 'N');
    });

    test('what the switch writes reads back as the switch position', () {
      for (final allowed in [true, false]) {
        final written = qrdTunnelOptionFor(allowed);
        expect(qrdTunnelAllowedFromOption(written), allowed,
            reason: 'written "$written"');
      }
    });
  });

  group('the Android change-password entry (J2)', () {
    test('only a signed-in account gets the entry', () {
      expect(qrdShowChangePasswordEntry(''), isFalse);
      expect(qrdShowChangePasswordEntry('alice'), isTrue);
    });

    test('ok and signedOut close the dialog, the rest stay in the form', () {
      // A literal set pins the product decision; computing the expectation
      // the same way as the implementation would always agree (audit
      // follow-up).
      const closes = {QrdPasswordResult.ok, QrdPasswordResult.signedOut};
      for (final r in QrdPasswordResult.values) {
        expect(qrdPasswordResultClosesDialog(r), closes.contains(r),
            reason: '$r');
      }
    });
  });
}
