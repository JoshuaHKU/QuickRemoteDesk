// "Watch" on the home page and the device card, from the click to the session
// (doc 75b §4.4): the session has to know before it logs in.
import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/common/widgets/qrd_features.dart';
import 'package:flutter_hbb/consts.dart';
import 'package:flutter_hbb/generated_bridge.dart';
import 'package:flutter_hbb/main.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:flutter_test/flutter_test.dart';

import 'qrd_fake_ffi.dart';

class _FakeBind extends QrdFakeBind {
  @override
  dynamic noSuchMethod(Invocation i) {
    final a = i.namedArguments;
    switch (i.memberName) {
      case #mainHandleRelayId:
        // As `handle_relay_id` in ui_interface.rs.
        final id = a[#id] as String;
        return Future.value(id.endsWith('/r') || id.endsWith(r'\r')
            ? id.substring(0, id.length - 2)
            : id);
      case #mainGetMyId:
        return Future.value('100000009');
      case #mainAppLockIsUnlocked:
        return true;
      case #mainGetPeerSync:
        return '{}';
      case #mainGetAppNameSync:
        return 'QRDesk';
      case #mainSetPeerOption:
      case #mainSetCommon:
        return Future<void>.value();
    }
    return super.noSuchMethod(i);
  }
}

void main() {
  const channel = MethodChannel('mixin.one/flutter_multi_window');
  const events = MethodChannel('mixin.one/flutter_multi_window_channel');

  setUpAll(qrdFakeGlobalFFI);

  /// What the new session window is made with.
  Future<Map<String, dynamic>> window(
      WidgetTester t, String id, String intent) async {
    platformFFI.ffiBind = _FakeBind();
    desktopType = DesktopType.main;
    Map<String, dynamic>? made;
    final messenger = t.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(channel, (c) async {
      if (c.method != 'createWindow') return null;
      made = jsonDecode(c.arguments);
      return 7;
    });
    // To the window that is there already, from the second test on.
    messenger.setMockMethodCallHandler(events, (c) async {
      if (c.method != kWindowEventNewRemoteDesktop) return false;
      made = jsonDecode(c.arguments['arguments']);
      return null;
    });
    late BuildContext context;
    await t.pumpWidget(MaterialApp(home: Builder(builder: (c) {
      context = c;
      return const SizedBox.shrink();
    })));
    unawaited(qrdConnectWithIntent(context, id, intent));
    for (var i = 0; i < 20 && made == null; i++) {
      await t.pump(const Duration(milliseconds: 10));
    }
    return made!;
  }

  for (final (typed, id, relay) in [
    ('100000001', '100000001', false),
    ('100 000 001', '100000001', false),
    ('100000001/r', '100000001', true),
    ('100 000 001 /r', '100000001', true),
    (r'100000001\r', '100000001', true),
    ('100000001@example.com', '100000001@example.com', false),
    ('100000001/r@example.com?key=k', '100000001/r@example.com?key=k', false),
    ('192.0.2.7:21118', '192.0.2.7:21118', false),
  ]) {
    testWidgets('watching $typed', (t) async {
      final w = await window(t, typed, kQrdIntentWatch);
      expect((w['id'], w['forceRelay'], w['viewOnly']), (id, relay, true));
    });
  }

  testWidgets('other connections do not watch', (t) async {
    final w = await window(t, '100000001', kQrdIntentRestart);
    expect(w['viewOnly'] ?? false, false);
  });
}
