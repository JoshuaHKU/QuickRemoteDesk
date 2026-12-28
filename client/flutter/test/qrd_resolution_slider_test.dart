import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_hbb/common/qrd_resolution_steps.dart';
import 'package:flutter_hbb/common/widgets/qrd_resolution_slider.dart';
import 'package:flutter_test/flutter_test.dart';

const _local = QrdSize(3840, 2160);

Widget _app(List<QrdSize> sent,
        {QrdSize current = _local, QrdSize? pending, bool hidpi = false}) =>
    MaterialApp(
      home: Material(
        child: Center(
          child: QrdResolutionSlider(
            local: _local,
            stops: qrdAnySizeStops(_local),
            current: current,
            pending: pending,
            hidpi: hidpi,
            title: 'title',
            pictureText: (p) => 'picture $p',
            onPicked: sent.add,
          ),
        ),
      ),
    );

void main() {
  testWidgets('dragging back and forth sends once, on release', (t) async {
    final sent = <QrdSize>[];
    await t.pumpWidget(_app(sent));
    expect(find.text('100%  3840x2160'), findsOneWidget);
    final box = t.getRect(find.byType(Slider));
    final g = await t.startGesture(Offset(box.right - 24, box.center.dy));
    for (final x in [0.2, 0.9, 0.1, 0.6, 0.0]) {
      await g
          .moveTo(Offset(box.left + 24 + (box.width - 48) * x, box.center.dy));
      await t.pump(const Duration(milliseconds: 400));
    }
    expect(sent, isEmpty);
    expect(find.text('40%  1536x864'), findsOneWidget);
    await g.up();
    await t.pump(const Duration(seconds: 2));
    expect(sent, [const QrdSize(1536, 864)]);
  });

  testWidgets('released where it was: nothing is sent', (t) async {
    final sent = <QrdSize>[];
    await t.pumpWidget(_app(sent));
    final box = t.getRect(find.byType(Slider));
    final g = await t.startGesture(Offset(box.right - 24, box.center.dy));
    await g.moveTo(box.center);
    await g.moveTo(Offset(box.left, box.center.dy));
    // Past the end: the slider ignores the first few pixels of a drag.
    await g.moveTo(Offset(box.right + 200, box.center.dy));
    await g.up();
    await t.pump(const Duration(seconds: 2));
    expect(sent, isEmpty);
  });

  testWidgets('keyboard: sent once, 0.6 s after the last key', (t) async {
    final sent = <QrdSize>[];
    await t.pumpWidget(_app(sent));
    // Focus the slider without moving it.
    Focus.of(t.element(find
            .descendant(
                of: find.byType(Slider),
                matching: find.byType(CompositedTransformTarget))
            .first))
        .requestFocus();
    await t.pump();
    for (var i = 0; i < 3; i++) {
      await t.sendKeyEvent(LogicalKeyboardKey.arrowLeft);
      await t.pump(const Duration(milliseconds: 400));
    }
    expect(find.text('85%  3264x1836'), findsOneWidget);
    expect(sent, isEmpty);
    await t.pump(const Duration(milliseconds: 250));
    expect(sent, [const QrdSize(3264, 1836)]);
    await t.pump(const Duration(seconds: 2));
    expect(sent.length, 1);
  });

  testWidgets('keyboard: closing the menu sends what was chosen', (t) async {
    final sent = <QrdSize>[];
    Future<void> press(LogicalKeyboardKey key) async {
      Focus.of(t.element(find
              .descendant(
                  of: find.byType(Slider),
                  matching: find.byType(CompositedTransformTarget))
              .first))
          .requestFocus();
      await t.pump();
      await t.sendKeyEvent(key);
      await t.pump(const Duration(milliseconds: 100));
    }

    await t.pumpWidget(_app(sent));
    await press(LogicalKeyboardKey.arrowLeft);
    expect(sent, isEmpty);
    await t.pumpWidget(const SizedBox());
    expect(sent, [const QrdSize(3648, 2052)]);
    await t.pump(const Duration(seconds: 2));
    expect(sent.length, 1);

    // Back where it was, sent already, or not touched: nothing more.
    await t.pumpWidget(_app(sent));
    await press(LogicalKeyboardKey.arrowLeft);
    await press(LogicalKeyboardKey.arrowRight);
    await t.pumpWidget(const SizedBox());
    await t.pumpWidget(_app(sent));
    await press(LogicalKeyboardKey.arrowLeft);
    await t.pump(const Duration(seconds: 1));
    expect(sent.length, 2);
    await t.pumpWidget(const SizedBox());
    await t.pumpWidget(_app(sent));
    await t.pumpWidget(const SizedBox());
    await t.pump(const Duration(seconds: 2));
    expect(sent.length, 2);
  });

  testWidgets('switching: greyed out at the target, then the real size',
      (t) async {
    final sent = <QrdSize>[];
    await t.pumpWidget(_app(sent, pending: const QrdSize(1920, 1080)));
    expect(t.widget<Slider>(find.byType(Slider)).onChanged, isNull);
    expect(find.text('50%  1920x1080'), findsOneWidget);
    // The host did not switch: back to what it really shows.
    await t.pumpWidget(_app(sent));
    expect(t.widget<Slider>(find.byType(Slider)).onChanged, isNotNull);
    expect(find.text('100%  3840x2160'), findsOneWidget);
  });

  testWidgets('HiDPI shows the picture size too', (t) async {
    await t
        .pumpWidget(_app([], current: const QrdSize(1920, 1080), hidpi: true));
    expect(find.text('50%  1920x1080'), findsOneWidget);
    expect(find.text('picture 3840x2160'), findsOneWidget);
    await t.pumpWidget(_app([], current: const QrdSize(1920, 1080)));
    expect(find.textContaining('picture'), findsNothing);
  });
}
