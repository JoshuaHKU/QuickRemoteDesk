// Doc 89f: the Android items of build 85 that the UI decides (3b, 4, 5b′, U1, U2).
// 文档 89f：b85 安卓部分里由界面决定的几项（3b、4、5b′、U1、U2）。
import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/common/hbbs/hbbs.dart';
import 'package:flutter_hbb/common/widgets/login.dart';
import 'package:flutter_hbb/common/widgets/qrd_features.dart';
import 'package:flutter_hbb/mobile/pages/server_page.dart';
import 'package:flutter_hbb/models/server_model.dart';
import 'package:flutter_hbb/models/user_model.dart';
import 'package:flutter_test/flutter_test.dart';

import 'qrd_fake_ffi.dart';

void main() {
  setUpAll(qrdFakeGlobalFFI);

  // T10 (3b): signing in releases a waiting key on Android too, as on the desktop.
  test('signing in releases the device key on Android as well', () {
    expect(qrdReleasesKeyAfterLogin(desktop: false, android: true), isTrue);
    expect(qrdReleasesKeyAfterLogin(desktop: true, android: false), isTrue);
    expect(qrdReleasesKeyAfterLogin(desktop: false, android: false), isFalse,
        reason: 'iOS and the web are never controlled');
  });

  // 5b′: port forwarding is no longer shown as screen sharing.
  test('the phone names a port forwarding connection', () {
    expect(qrdMobileCardTitle(ClientType.portForward), 'TCP tunneling');
    expect(qrdMobileCardTitle(ClientType.file), 'Transfer file');
    expect(qrdMobileCardTitle(ClientType.remote), 'Share screen');
    expect(qrdMobileCardIcon(ClientType.portForward), Icons.swap_horiz);
  });

  // U1: the switch always writes a channel, never an empty one.
  test('the test build switch writes the channel out', () {
    expect(qrdChannelOptionFor(true), 'test');
    expect(qrdChannelOptionFor(false), 'stable');
  });

  // T11 (U2): each kind has its text; no room on the disk still comes first; permission keeps the
  // plain text, its hint being shown once below it.
  group('why an update failed', () {
    test('each kind has its own text', () {
      for (final (kind, key) in [
        ('too_old', 'qrd_update_fail_too_old'),
        ('expired', 'qrd_update_fail_expired'),
        ('clock', 'qrd_update_fail_clock'),
        ('cancelled', 'qrd_update_fail_cancelled'),
        ('storage', 'qrd_update_fail_storage'),
        ('network', 'qrd_update_fail_network'),
        ('permission', 'qrd_update_failed'),
        ('other', 'qrd_update_failed'),
        (null, 'qrd_update_failed'),
      ]) {
        expect(qrdUpdateFailureKey(kind, android: true), key, reason: '$kind');
      }
      expect(qrdUpdateFailureKey('channel', android: true),
          'qrd_update_fail_channel_android');
      expect(qrdUpdateFailureKey('channel', android: false),
          'qrd_update_fail_channel_desktop');
    });
    test('no room on the disk comes first', () {
      final s = {
        'phase': 'failed',
        'failure': 'other',
        'no_room': {'volume': 'C:', 'need_mb': 650, 'free_mb': 12},
      };
      expect(qrdUpdateFailedText(s, android: false), 'qrd_update_no_room');
      expect(qrdUpdateFailedText({...s, 'no_room': null}, android: false),
          'qrd_update_failed');
      expect(
          qrdUpdateFailedText({'phase': 'failed', 'failure': 'channel'},
              android: true),
          'qrd_update_fail_channel_android');
    });
  });

  // T9 (4): the code dialog opened over the open sign-in dialog takes the keyboard.
  // Review S3: after the switch, the card shows what the check found, and does not wait for ever.
  // 审查 S3：拨开关后卡片显示检查的结果，且不会一直等下去。
  test('the switch waits for the check it started', () async {
    final asked = <String>[];
    var phases = ['checking', 'checking', 'failed'];
    Future<Map<String, dynamic>> command(String cmd) async {
      asked.add(cmd);
      return {'phase': phases.removeAt(0), 'failure': 'channel'};
    }

    final s = await qrdCheckAndWait(command: command, step: Duration.zero);
    expect(s['phase'], 'failed');
    expect(asked, ['check', 'state', 'state']);

    asked.clear();
    Future<Map<String, dynamic>> stuck(String cmd) async {
      asked.add(cmd);
      return {'phase': 'checking'};
    }

    final t =
        await qrdCheckAndWait(command: stuck, step: Duration.zero, tries: 3);
    expect(t['phase'], 'checking');
    expect(asked.length, 4, reason: 'one check, then at most three reads');
  });

  testWidgets('the code field over the sign-in dialog gets the focus',
      (t) async {
    final key = OverlayKeyState();
    gFFI.dialogManager.setOverlayState(key);
    await t.pumpWidget(MaterialApp(
        home: Overlay(key: key.key, initialEntries: [
      OverlayEntry(builder: (_) => const SizedBox.expand())
    ])));
    final signIn = TextEditingController();
    gFFI.dialogManager.show((setState, close, context) => CustomAlertDialog(
        content: TextField(controller: signIn, autofocus: true)));
    await t.pump(const Duration(milliseconds: 50));
    expect(find.byType(TextField), findsOneWidget);
    verificationCodeDialog(null, null, false,
        request: LoginRequest(username: 'a', password: 'b'));
    await t.pump(const Duration(milliseconds: 50));
    await t.pump(const Duration(milliseconds: 50));
    final fields = find.byType(EditableText);
    expect(fields, findsNWidgets(2));
    final code = t.widget<EditableText>(fields.last);
    expect(code.focusNode.hasFocus, isTrue,
        reason: 'the code field is the one on top');
    await t.enterText(fields.last, '123456');
    expect(code.controller.text, '123456');
    expect(signIn.text, isEmpty);
    gFFI.dialogManager.dismissAll();
    await t.pump(const Duration(milliseconds: 50));
  });
}
