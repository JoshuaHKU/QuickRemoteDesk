// Doc 29d [11]: QRDesk's accent helpers keep scheme A on light themes and
// switch to the dark variants on dark ones.
import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_test/flutter_test.dart';

Future<BuildContext> _context(WidgetTester tester, Brightness b) async {
  late BuildContext ctx;
  await tester.pumpWidget(MaterialApp(
    theme: ThemeData(brightness: b),
    home: Builder(builder: (c) {
      ctx = c;
      return const SizedBox.shrink();
    }),
  ));
  return ctx;
}

void main() {
  testWidgets('light theme keeps scheme A', (tester) async {
    final c = await _context(tester, Brightness.light);
    expect(MyTheme.isDarkOf(c), isFalse);
    expect(MyTheme.accentFg(c), MyTheme.accent);
    expect(MyTheme.tint(c), MyTheme.accentTint);
    expect(MyTheme.tintText(c), MyTheme.accentTintText);
  });

  testWidgets('dark theme uses the dark variants', (tester) async {
    final c = await _context(tester, Brightness.dark);
    expect(MyTheme.isDarkOf(c), isTrue);
    expect(MyTheme.accentFg(c), MyTheme.accentDark);
    expect(MyTheme.tint(c), MyTheme.accentTintDarkBg);
    expect(MyTheme.tintText(c), MyTheme.accentDark);
  });
}
