// The line at the bottom of the main window (doc 89a A6).
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/consts.dart';
import 'package:flutter_hbb/desktop/pages/connection_page.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:get/get.dart';

import 'qrd_fake_ffi.dart';

// As long as the longest translation.
final _other = 'It serves another login session of this computer. ' * 3;

class _FakeBind extends QrdFakeBind {
  final Map<String, dynamic> status;
  final bool noServer;
  _FakeBind(this.status, this.noServer)
      : super({'qrd_other_session_status': _other});

  @override
  dynamic noSuchMethod(Invocation i) {
    switch (i.memberName) {
      case #mainGetConnectStatus:
        return Future.value(jsonEncode(status));
      case #mainIsUsingPublicServer:
        return Future.value(noServer);
    }
    return super.noSuchMethod(i);
  }
}

void main() {
  final stopped = false.obs;
  setUpAll(() => Get.put<RxBool>(stopped, tag: 'stop-service'));

  Future<void> show(WidgetTester tester, Map<String, dynamic> status,
      {bool noServer = false}) async {
    platformFFI.ffiBind = _FakeBind(status, noServer);
    // The narrowest window, without the bar on the left.
    await tester.binding.setSurfaceSize(const Size(600, 400));
    await tester.pumpWidget(MaterialApp(
        home: Scaffold(body: Column(children: const [OnlineStatusWidget()]))));
    // It asks in a moment, and shows the answer.
    await tester.pump(const Duration(milliseconds: 1));
    await tester.pump(const Duration(milliseconds: 1));
  }

  Color? dot(WidgetTester tester) => tester
      .widgetList<Container>(find.byType(Container))
      .map((c) => c.decoration)
      .whereType<BoxDecoration>()
      .first
      .color;

  Future<void> close(WidgetTester tester) async {
    await tester.pumpWidget(const SizedBox());
    await tester.pump(const Duration(seconds: 1));
  }

  testWidgets('another session is served: that is said, not the network',
      (tester) async {
    await show(tester,
        {'status_num': -1, 'video_conn_count': 0, 'why': 'other_session'});
    expect(tester.takeException(), isNull);
    expect(find.text(_other), findsOneWidget);
    expect(find.text('not_ready_status'), findsNothing);
    expect(dot(tester), kColorWarn);
    await close(tester);
  });

  testWidgets('without a reason it is as before', (tester) async {
    await show(tester, {'status_num': -1, 'video_conn_count': 0});
    expect(find.text('not_ready_status'), findsOneWidget);
    expect(find.text(_other), findsNothing);
    expect(dot(tester), isNot(kColorWarn));
    await close(tester);
    // It answers: a reason left over says nothing.
    await show(tester,
        {'status_num': 1, 'video_conn_count': 0, 'why': 'other_session'});
    expect(find.text('Ready'), findsOneWidget);
    await close(tester);
  });

  testWidgets('no server is set: that comes first', (tester) async {
    await show(tester,
        {'status_num': -1, 'video_conn_count': 0, 'why': 'other_session'},
        noServer: true);
    expect(find.text(_other), findsNothing);
    expect(find.text('qrd_server_not_configured_tip'), findsOneWidget);
    await close(tester);
  });
}
