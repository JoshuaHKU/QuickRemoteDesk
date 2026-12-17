import 'dart:ui';

import 'package:flutter_hbb/common/qrd_quality.dart';
import 'package:flutter_test/flutter_test.dart';

/// The toolbar as docked at [e] in [area]; only its handle when [folded].
QrdToolbarGeometry bar(QrdEdge e, Size area, {bool folded = false}) {
  final flat = e == QrdEdge.top || e == QrdEdge.bottom;
  final long = folded ? 90.0 : 390.0, short = folded ? 22.0 : 68.0;
  final size = flat ? Size(long, short) : Size(short, long);
  final free = Size(area.width - size.width, area.height - size.height);
  final at = switch (e) {
    QrdEdge.top => Offset(free.width / 2, 0),
    QrdEdge.bottom => Offset(free.width / 2, free.height),
    QrdEdge.left => Offset(0, free.height / 2),
    QrdEdge.right => Offset(free.width, free.height / 2),
  };
  final r = at & size;
  return QrdToolbarGeometry(
      e,
      r,
      folded
          ? null
          : flat
              ? Rect.fromLTWH(r.left + 250, r.top + 6, 100, 32)
              : Rect.fromLTWH(r.left + 6, r.top + 300, 32, 32));
}

void main() {
  test('the popup never covers the toolbar, its handle or the AI bar', () {
    for (final area in const [
      Size(1280, 800),
      Size(900, 600),
      Size(500, 600)
    ]) {
      for (final e in QrdEdge.values) {
        for (final folded in [false, true]) {
          for (final ai in [false, true]) {
            for (final want in [220.0, 900.0]) {
              final t = bar(e, area, folded: folded);
              final agent = ai
                  ? Rect.fromLTWH(
                      (area.width - 300) / 2, qrdAgentBarTop(t), 300, 34)
                  : null;
              final room = qrdPopupRoom(area, t, agent);
              final size = Size(
                  room.width < kQrdPanelWidth ? room.width : kQrdPanelWidth,
                  want < room.height ? want : room.height);
              final r = qrdPopupOffset(room, t, size) & size;
              final why = '$area $e folded=$folded ai=$ai $want: $r';
              expect(r.overlaps(t.bar), false, reason: why);
              if (agent != null) {
                expect(r.overlaps(agent), false, reason: why);
                expect(agent.overlaps(t.bar) && e == QrdEdge.top, false,
                    reason: why);
              }
              expect(
                  (Offset.zero & area).expandToInclude(r), Offset.zero & area,
                  reason: why);
              expect(size.width, greaterThan(300), reason: why);
              expect(size.height, greaterThan(200), reason: why);
            }
          }
        }
      }
    }
  });

  test('under the button when there is room', () {
    const area = Size(1280, 800);
    final t = bar(QrdEdge.top, area);
    const size = Size(360, 220);
    final at = qrdPopupOffset(qrdPopupRoom(area, t, null), t, size);
    expect(at.dx + 180, t.button!.center.dx);
    expect(at.dy, t.bar.bottom + 6);
  });

  test('no toolbar, tiny window', () {
    expect(qrdPopupRoom(const Size(800, 600), null, null).top, 12);
    expect(qrdAgentBarTop(null), 12);
    const area = Size(360, 120);
    final room = qrdPopupRoom(area, bar(QrdEdge.top, area), null);
    expect(room.height, 80);
    expect(room.bottom <= area.height, true);
  });

  test('a pinned place survives another window size', () {
    const size = Size(360, 300), area = Size(1360, 900);
    final share = qrdPinnedShare(area, size, const Offset(500, 600));
    expect(share, const Offset(0.5, 1));
    expect(qrdPinnedOffset(area, size, share), const Offset(500, 600));
    expect(qrdPinnedOffset(const Size(760, 500), size, share),
        const Offset(200, 200));
    expect(qrdPinnedOffset(const Size(300, 200), size, share), Offset.zero);
  });
}
