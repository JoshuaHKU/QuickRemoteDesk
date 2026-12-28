// The session toolbar's "view only" switch and "disconnect and ask for a lock"
// (doc 75b §4.4).
import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/common/widgets/qrd_view_only.dart';
import 'package:flutter_hbb/desktop/widgets/remote_toolbar.dart';
import 'package:flutter_hbb/generated_bridge.dart';
import 'package:flutter_hbb/models/input_model.dart';
import 'package:flutter_hbb/models/model.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:uuid/uuid.dart';

/// Texts stay keys. Keeps the saved option and the choice for the session as the core does.
class _FakeBind implements RustdeskImpl {
  var saved = false;
  bool? once;

  /// What the core says against asking for a lock.
  var refusal = '';
  var lockAfter = false;

  /// Everything that was changed, in order.
  final calls = <String>[];

  @override
  dynamic noSuchMethod(Invocation i) {
    final a = i.namedArguments;
    switch (i.memberName) {
      case #translate:
        return a[#name];
      case #versionToNumber:
        final v = (a[#v] as String).split('.').map(int.tryParse).toList();
        return v.length < 3 ? 0 : v[0]! * 1000000 + v[1]! * 1000 + v[2]!;
      case #sessionGetToggleOptionSync:
        if (a[#arg] == 'lock-after-session-end') return lockAfter;
        return a[#arg] == 'view-only' && (once ?? saved);
      case #sessionGetToggleOption:
        return Future<bool?>.value(a[#arg] == 'view-only' && (once ?? saved));
      case #sessionToggleOption:
        calls.add('save ${a[#value]}');
        saved = !(once ?? saved);
        once = null;
        return Future<void>.value();
      case #sessionSetCommon:
        calls.add('${a[#key]} ${a[#value]}'.trim());
        if (a[#key] == 'qrd-view-only-once') once = a[#value] == 'Y';
        return Future<void>.value();
      case #sessionGetCommonSync:
        return a[#key] == 'qrd-lock-refusal' ? refusal : null;
    }
    return super.noSuchMethod(i);
  }
}

class _FakeInput implements InputModel {
  @override
  bool setRelativeMouseMode(bool enabled) => true;

  @override
  void refreshMousePos() {}

  @override
  dynamic noSuchMethod(Invocation i) => super.noSuchMethod(i);
}

class _FakeFFI implements FFI {
  @override
  String id = 'test-peer';
  @override
  var closed = false;
  @override
  var connType = ConnType.defaultConn;
  @override
  final sessionId = const Uuid().v4obj();
  @override
  final inputModel = _FakeInput();
  @override
  late final FfiModel ffiModel = FfiModel(WeakReference(this));

  @override
  dynamic noSuchMethod(Invocation i) => super.noSuchMethod(i);
}

void main() {
  late _FakeBind bind;
  late _FakeFFI ffi;

  setUp(() {
    platformFFI.ffiBind = bind = _FakeBind();
    ffi = _FakeFFI();
    ffi.ffiModel.pi.version = '1.4.9';
  });

  Future<void> show(WidgetTester t, Widget child) => t.pumpWidget(MaterialApp(
      theme: MyTheme.lightTheme, home: Scaffold(body: Center(child: child))));

  Future<void> showSwitch(WidgetTester t,
          {bool label = true, double size = 32}) =>
      show(t, QrdWatchSwitch(ffi: ffi, label: label, size: size));

  Color? background(WidgetTester t) => t
      .widget<Material>(find
          .ancestor(
              of: find.byIcon(Icons.visibility),
              matching: find.byType(Material))
          .first)
      .color;

  testWidgets('the switch turns watching on and off for this session only',
      (t) async {
    await showSwitch(t);
    expect(find.byType(Text), findsNothing);
    expect(background(t), Colors.transparent);
    await t.tap(find.byIcon(Icons.visibility));
    await t.pumpAndSettle();
    expect(ffi.ffiModel.viewOnly, true);
    expect(find.text('qrd_view_only_on'), findsOneWidget);
    expect(background(t), const Color(0xFFFFF3D9));
    await t.tap(find.text('qrd_view_only_on'));
    await t.pumpAndSettle();
    expect(ffi.ffiModel.viewOnly, false);
    expect(find.byType(Text), findsNothing);
    expect(bind.calls, ['qrd-view-only-once Y', 'qrd-view-only-once N']);
    expect(bind.saved, false);
  });

  testWidgets('one click takes control although "view only" is saved',
      (t) async {
    bind.saved = true;
    ffi.ffiModel.setViewOnly(ffi.id, true);
    await showSwitch(t);
    await t.tap(find.text('qrd_view_only_on'));
    await t.pumpAndSettle();
    expect(ffi.ffiModel.viewOnly, false);
    expect(bind.calls, ['qrd-view-only-once N']);
    expect(bind.saved, true);
  });

  testWidgets('it does nothing when the host only allows watching', (t) async {
    for (final watching in [false, true]) {
      ffi.ffiModel.setViewOnly(ffi.id, watching);
      ffi.ffiModel.updatePermissionForTest('keyboard', false);
      await showSwitch(t);
      expect(qrdControlOf(ffi.ffiModel), QrdControl.refused);
      expect(find.text('qrd_view_only_peer'), findsOneWidget);
      expect(find.byTooltip('qrd_no_input_perm'), findsOneWidget);
      await t.tap(find.text('qrd_view_only_peer'), warnIfMissed: false);
      await t.pumpAndSettle();
      await qrdToggleViewOnlyOnce(ffi);
      expect(bind.calls, isEmpty);
      expect(ffi.ffiModel.viewOnly, watching);
    }
    // Given again while the toolbar is up.
    ffi.ffiModel.setViewOnly(ffi.id, false);
    ffi.ffiModel.updatePermissionForTest('keyboard', true);
    await t.pumpAndSettle();
    expect(find.byType(Text), findsNothing);
  });

  testWidgets('folded or docked to a side: the eye alone', (t) async {
    ffi.ffiModel.setViewOnly(ffi.id, true);
    await showSwitch(t, label: false, size: 20);
    expect(find.byType(Text), findsNothing);
    expect(t.getSize(find.byType(QrdWatchSwitch)), const Size(20, 20));
    expect(background(t), const Color(0xFFFFF3D9));
    await t.tap(find.byIcon(Icons.visibility));
    await t.pumpAndSettle();
    expect(ffi.ffiModel.viewOnly, false);
  });

  testWidgets('not for cameras, second screens and old hosts', (t) async {
    final eye = find.byIcon(Icons.visibility);
    await showSwitch(t);
    expect(eye, findsOneWidget);
    // Known only after the toolbar is up.
    ffi.ffiModel.qrdSecondScreen = true;
    await t.pump();
    expect(eye, findsNothing);
    ffi.ffiModel.qrdSecondScreen = false;
    await t.pump();
    expect(eye, findsOneWidget);
    ffi.ffiModel.pi.version = '1.1.9';
    await showSwitch(t);
    expect(eye, findsNothing);
    ffi.ffiModel.pi.version = '1.4.9';
    ffi.connType = ConnType.viewCamera;
    await showSwitch(t);
    expect(eye, findsNothing);
  });

  testWidgets('the screen reader hears what the click does', (t) async {
    final handle = t.ensureSemantics();
    await showSwitch(t);
    expect(find.bySemanticsLabel('qrd_view_only_start'), findsOneWidget);
    ffi.ffiModel.updatePermissionForTest('keyboard', false);
    await t.pumpAndSettle();
    expect(find.bySemanticsLabel('qrd_view_only_peer'), findsOneWidget);
    handle.dispose();
  });

  test('the tick in the menu is the one that is saved', () async {
    await qrdSaveViewOnly(ffi, true);
    expect(bind.calls, ['save view-only']);
    expect((bind.saved, ffi.ffiModel.viewOnly), (true, true));
    // With the choice for this session against it, a click still gives what it shows.
    bind.once = false;
    ffi.ffiModel.setViewOnly(ffi.id, false);
    await qrdSaveViewOnly(ffi, true);
    expect((bind.saved, ffi.ffiModel.viewOnly), (true, true));
    // A second screen: only its own state is lifted.
    bind.calls.clear();
    bind.saved = false;
    ffi.ffiModel.qrdLocalViewOnly = true;
    await qrdSaveViewOnly(ffi, false);
    expect(bind.calls, isEmpty);
    expect(ffi.ffiModel.viewOnly, false);
  });

  test('another window taking control leaves a second screen as it is',
      () async {
    final m = ffi.ffiModel;
    final event = m.startEventListener(ffi.sessionId, ffi.id);
    Future<void> sync(bool v) =>
        event({'name': 'sync_peer_option', 'k': 'view-only', 'v': v});
    m.qrdLocalViewOnly = true;
    m.setViewOnly(ffi.id, true);
    await sync(true);
    await sync(false);
    expect(m.viewOnly, true);
    // Any other window follows.
    m.qrdLocalViewOnly = false;
    await sync(false);
    expect(m.viewOnly, false);
  });

  // ------------------------------------------------------------------ lock

  Future<void> showItem(WidgetTester t) =>
      show(t, QrdDisconnectAndLockItem(ffi: ffi));
  bool enabled(WidgetTester t) =>
      t.widget<MenuItemButton>(find.byType(MenuItemButton)).onPressed != null;

  testWidgets('disconnect and ask for a lock: says that nothing is confirmed',
      (t) async {
    // Watching by choice does not matter.
    ffi.ffiModel.setViewOnly(ffi.id, true);
    await showItem(t);
    expect(find.text('qrd_lock_unconfirmed'), findsOneWidget);
    await t.tap(find.text('qrd_disconnect_lock'));
    await t.pump();
    // One request; the core knows the order. No toggle, which would be saved.
    expect(bind.calls, ['qrd-disconnect-lock']);
  });

  testWidgets('it is grey without the permission and without a link',
      (t) async {
    ffi.ffiModel.updatePermissionForTest('keyboard', false);
    await showItem(t);
    expect(enabled(t), false);
    expect(find.text('qrd_lock_no_perm'), findsOneWidget);
    ffi.ffiModel.updatePermissionForTest('keyboard', true);
    await t.pump();
    expect(enabled(t), true);
    // The link breaks while the menu is open, or is up again without a login so far.
    bind.refusal = 'qrd_lock_no_link';
    await t.pump(const Duration(seconds: 1));
    expect(enabled(t), false);
    expect(find.text('qrd_lock_no_link'), findsOneWidget);
    await t.tap(find.text('qrd_disconnect_lock'), warnIfMissed: false);
    expect(bind.calls, isEmpty);
  });

  testWidgets('the arrow looks as large as it is', (t) async {
    for (final (horizontal, size) in [
      (true, const Size(16, 32)),
      (false, const Size(32, 32))
    ]) {
      await show(t, QrdCloseMoreMenu(ffi: ffi, isHorizontal: horizontal));
      expect(t.getSize(find.byType(SubmenuButton)), size);
      expect(t.getSize(find.byType(Ink)), size);
    }
  });

  test('while only watching, the lock for every disconnect can be taken back',
      () {
    final m = ffi.ffiModel;
    bool may(bool on) => qrdMayToggleLockAfter(m, on);
    expect((may(true), may(false)), (true, true));
    m.setViewOnly(ffi.id, true);
    expect((may(true), may(false)), (true, false));
    m.updatePermissionForTest('keyboard', false);
    expect((may(true), may(false)), (false, false));
  });

  testWidgets('the menu lets go of that tick', (t) async {
    bind.lockAfter = true;
    ffi.ffiModel.setViewOnly(ffi.id, true);
    await show(t, QrdCloseMoreMenu(ffi: ffi, isHorizontal: true));
    await t.tap(find.byType(SubmenuButton));
    await t.pump();
    await t.pump(const Duration(milliseconds: 300));
    await t.tap(find.text('qrd_lock_after_disconnect'));
    await t.pump();
    expect(bind.calls, ['save lock-after-session-end']);
    await t.pumpWidget(const SizedBox.shrink());
  });

  test('no arrow for cameras and Android', () {
    expect(qrdHasLockRequest(ffi), true);
    ffi.ffiModel.pi.platform = 'Android';
    expect(qrdHasLockRequest(ffi), false);
    ffi.ffiModel.pi.platform = 'Windows';
    ffi.connType = ConnType.viewCamera;
    expect(qrdHasLockRequest(ffi), false);
  });
}

extension on FfiModel {
  void updatePermissionForTest(String name, bool on) {
    permissions[name] = on;
    // As `updatePermission`, which needs the state of a real window.
    // ignore: invalid_use_of_protected_member, invalid_use_of_visible_for_testing_member
    notifyListeners();
  }
}
