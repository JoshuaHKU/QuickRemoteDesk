import 'package:flutter/services.dart';
import 'package:flutter_hbb/common/qrd_toolbar_shortcut.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  final m = LogicalKeyboardKey.keyM;

  // One key event; `mods` = ctrl/shift held (non-mac layout).
  bool ev(QrdToolbarShortcut s, LogicalKeyboardKey k, String kind,
      {bool ctrl = false, bool shift = false, void Function()? fire}) {
    return s.handle(k,
        down: kind == 'down',
        up: kind == 'up',
        ctrl: ctrl,
        shift: shift,
        alt: false,
        meta: false,
        fire: fire ?? () {},
        mac: false);
  }

  test('shortcut fires once and consumes down, repeat and up', () {
    final s = QrdToolbarShortcut();
    var n = 0;
    expect(ev(s, m, 'down', ctrl: true, shift: true, fire: () => n++), true);
    expect(ev(s, m, 'repeat', ctrl: true, shift: true, fire: () => n++), true);
    expect(ev(s, m, 'up', ctrl: true, shift: true, fire: () => n++), true);
    expect(n, 1);
  });

  test('M key-up is consumed even after the modifiers were released (D3)', () {
    final s = QrdToolbarShortcut();
    expect(ev(s, m, 'down', ctrl: true, shift: true), true);
    // Shift and Ctrl let go first: the key-up must not reach the peer.
    expect(ev(s, m, 'up'), true);
    // The next plain M goes to the peer again.
    expect(ev(s, m, 'down'), false);
    expect(ev(s, m, 'up'), false);
  });

  test('other keys and other modifier sets pass through', () {
    final s = QrdToolbarShortcut();
    expect(
        ev(s, LogicalKeyboardKey.keyN, 'down', ctrl: true, shift: true), false);
    expect(ev(s, m, 'down', ctrl: true), false);
    expect(ev(s, m, 'up', ctrl: true), false);
    expect(
        qrdIsToolbarShortcut(m,
            ctrl: false, shift: true, alt: false, meta: true, mac: true),
        true);
    expect(
        qrdIsToolbarShortcut(m,
            ctrl: true, shift: true, alt: false, meta: false, mac: true),
        false);
  });

  test('reset after focus loss: the next plain M reaches the peer (29d [10])',
      () {
    final s = QrdToolbarShortcut();
    expect(ev(s, m, 'down', ctrl: true, shift: true), true);
    // Focus moved away; the M key-up was never delivered.
    s.reset();
    expect(ev(s, m, 'down'), false);
    expect(ev(s, m, 'up'), false);
  });
}
