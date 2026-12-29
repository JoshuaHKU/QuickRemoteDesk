// Doc 99 §2: the line that says where the tray icon is, in every language, cuts
// nothing off: the window grows by the height it reports.
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter_hbb/consts.dart';
import 'package:flutter_hbb/desktop/pages/qrd_cm_window.dart';
import 'package:flutter_test/flutter_test.dart';

final _entry = RegExp(r'\("qrd_cm_icon_hint", "(.*)"\)');

Map<String, String> _texts() => {
      for (final f in Directory('../src/lang').listSync().whereType<File>())
        if (f.path.endsWith('.rs') && !f.path.endsWith('template.rs'))
          f.uri.pathSegments.last:
              _entry.firstMatch(f.readAsStringSync())?.group(1) ?? '',
    };

void main() {
  testWidgets('nothing is cut off, whatever the language', (tester) async {
    final texts = _texts();
    expect(texts.length, greaterThan(40));
    const plain = kConnectionManagerWindowSizeClosedChat;
    for (final e in texts.entries) {
      expect(e.value, isNotEmpty, reason: e.key);
      var extra = 0.0;
      late StateSetter update;
      const below = Key('below');
      await tester.pumpWidget(MaterialApp(
        home: Align(
          alignment: Alignment.topLeft,
          child: StatefulBuilder(builder: (context, setState) {
            update = setState;
            return SizedBox(
              width: plain.width,
              height: plain.height + extra,
              child: Column(children: [
                QrdCmIconHint(
                    key: ValueKey(e.key),
                    text: e.value,
                    onHeight: (h) => extra = h),
                const Expanded(child: SizedBox(key: below)),
              ]),
            );
          }),
        ),
      ));
      expect(extra, greaterThan(20), reason: e.key);
      // Letters of the test font are square, about twice as wide as real ones.
      expect(extra, lessThan(140), reason: e.key);
      update(() {});
      await tester.pump();
      expect(tester.getSize(find.byKey(below)).height, plain.height,
          reason: e.key);
      final text = tester.renderObject<RenderParagraph>(find.text(e.value));
      expect(text.didExceedMaxLines, isFalse, reason: e.key);
      expect(text.size.height, lessThanOrEqualTo(extra), reason: e.key);
    }
  });

  testWidgets('without its text the line keeps its room', (tester) async {
    Future<Rect> below(bool shown) async {
      await tester.pumpWidget(MaterialApp(
        home: Column(children: [
          QrdCmIconHint(text: 'icon', shown: shown, onHeight: (_) {}),
          const Expanded(child: SizedBox(key: Key('below'))),
        ]),
      ));
      return tester.getRect(find.byKey(const Key('below')));
    }

    final before = await below(true);
    expect(find.text('icon').hitTestable(), findsOneWidget);
    expect(await below(false), before);
    expect(find.text('icon').hitTestable(), findsNothing);
  });
}
