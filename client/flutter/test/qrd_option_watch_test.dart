// An open settings page follows options changed elsewhere, but not what is typed.
import 'package:flutter/material.dart';
import 'package:flutter_hbb/common/qrd/qrd_option_watch.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('told once, and only when it stays changed', () {
    var now = '{"a":"1"}';
    var told = 0;
    final w = QrdOptionWatch(() => now);
    void listener() => told++;
    w.addListener(listener);
    w.look();
    expect(told, 0);
    now = '{"a":"2"}';
    w.look();
    expect(told, 0);
    // The old copy once more, right after a change.
    now = '{"a":"1"}';
    w.look();
    w.look();
    expect(told, 0);
    now = '{"a":"2"}';
    for (var i = 0; i < 3; i++) {
      w.look();
    }
    expect(told, 1);
    now = 'nonsense';
    w.look();
    expect(told, 1);
    w.removeListener(listener);
  });

  testWidgets('looks by itself while somebody listens', (tester) async {
    var reads = 0;
    var now = '{}';
    var told = 0;
    final w = QrdOptionWatch(() {
      reads++;
      return now;
    });
    void listener() => told++;
    w.addListener(listener);
    now = '{"a":"Y"}';
    await tester.pump(QrdOptionWatch.kEvery);
    await tester.pump(QrdOptionWatch.kEvery);
    expect(told, 1);
    w.removeListener(listener);
    final before = reads;
    await tester.pump(const Duration(seconds: 10));
    expect(reads, before);
  });

  testWidgets('what is typed stays until it is saved', (tester) async {
    final text = QrdOptionText('1');
    late StateSetter rebuild;
    var option = '1';
    await tester.pumpWidget(MaterialApp(home: Material(
      child: StatefulBuilder(builder: (_, set) {
        rebuild = set;
        text.follow(option);
        return TextField(
            controller: text.controller,
            onChanged: (_) => text.edited.value = true);
      }),
    )));
    Future<void> elsewhere(String v) async {
      rebuild(() => option = v);
      await tester.pump();
      await tester.pump();
    }

    await elsewhere('2');
    expect(find.text('2'), findsOneWidget);
    await tester.enterText(find.byType(TextField), '30');
    await elsewhere('4');
    expect(find.text('30'), findsOneWidget);
    // Typed on while it was being saved: still unsaved.
    await text.save((v) async {
      expect(v, '30');
      await tester.enterText(find.byType(TextField), '31');
    });
    expect(text.edited.value, true);
    await text.save((v) async => option = v);
    expect(text.edited.value, false);
    await elsewhere('5');
    expect(find.text('5'), findsOneWidget);
    await tester.pumpWidget(const SizedBox());
    text.dispose();
  });
}
