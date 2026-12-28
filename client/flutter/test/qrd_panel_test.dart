import 'package:flutter/material.dart';
import 'package:flutter_hbb/common/qrd_quality.dart';
import 'package:flutter_hbb/common/widgets/qrd_diag_panel.dart';
import 'package:flutter_hbb/common/widgets/qrd_picture_hint.dart';
import 'package:flutter_hbb/generated_bridge.dart';
import 'package:flutter_hbb/models/input_model.dart';
import 'package:flutter_hbb/models/model.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:get/get.dart';
import 'package:uuid/uuid.dart';

/// Local options and `qrd-diag`; texts stay keys.
class _FakeBind implements RustdeskImpl {
  final options = <String, String>{};
  var polls = 0;

  @override
  dynamic noSuchMethod(Invocation i) {
    final a = i.namedArguments;
    switch (i.memberName) {
      case #translate:
        return a[#name];
      case #mainGetLocalOption:
        return options[a[#key]] ?? '';
      case #mainSetLocalOption:
        options[a[#key]] = a[#value];
        return Future<void>.value();
      case #sessionGetCommonSync:
        polls++;
        return '{"host":{"capture":"Mutter","hw":true},"echo":{"rtt_us":42000}}';
      case #sessionGetImageQuality:
      case #sessionGetOption:
        return Future<String?>.value();
    }
    return super.noSuchMethod(i);
  }
}

class _FakeInput implements InputModel {
  @override
  final relativeMouseMode = false.obs;

  @override
  dynamic noSuchMethod(Invocation i) => super.noSuchMethod(i);
}

class _FakeFFI implements FFI {
  @override
  String id = 'test-peer';
  @override
  var closed = false;
  @override
  final sessionId = const Uuid().v4obj();
  @override
  final inputModel = _FakeInput();
  @override
  late final CanvasModel canvasModel = CanvasModel(WeakReference(this));
  @override
  late final FfiModel ffiModel = FfiModel(WeakReference(this));
  @override
  late final QualityMonitorModel qualityMonitorModel =
      QualityMonitorModel(WeakReference(this));

  @override
  dynamic noSuchMethod(Invocation i) => super.noSuchMethod(i);
}

void main() {
  late _FakeBind bind;
  late _FakeFFI ffi;
  late QualityMonitorModel m;
  var clicks = 0;
  final keyboard = FocusNode();

  Future<void> show(WidgetTester t, {double text = 1}) async {
    clicks = 0;
    await t.pumpWidget(MaterialApp(
        home: MediaQuery(
      data: MediaQueryData(textScaler: TextScaler.linear(text)),
      child: Stack(children: [
        Positioned.fill(
            child: Focus(
                focusNode: keyboard,
                autofocus: true,
                child: Listener(
                    behavior: HitTestBehavior.opaque,
                    onPointerDown: (_) => clicks++))),
        Positioned.fill(child: QrdPanelLayer(ffi: ffi)),
      ]),
    )));
    await t.pump(const Duration(milliseconds: 200));
  }

  Finder panel() => find.byType(Material).last;

  setUp(() {
    platformFFI.ffiBind = bind = _FakeBind();
    ffi = _FakeFFI();
    m = ffi.qualityMonitorModel;
  });
  tearDown(() => m.close());

  test('a stopped picture says nothing about the link', () {
    final pi = ffi.ffiModel.pi;
    pi.currentDisplay = 0;
    Map<String, dynamic> evt(int fps) => {'fps': '{"0":$fps}', 'delay': '20'};
    m.updateQualityStatus(evt(30));
    expect((m.data.fps, m.sample().fps), ('30', 30));
    ffi.ffiModel.qrdPicture.value = kQrdPicturePaused;
    m.updateQualityStatus(evt(1));
    // What was shown stays, and is not judged.
    expect((m.data.fps, m.sample().fps), ('30', null));
    expect(m.sample().delayMs, 20);
    ffi.ffiModel.qrdPicture.value = kQrdPictureResuming;
    expect(m.sample().fps, null);
    ffi.ffiModel.qrdPicture.value = kQrdPictureLive;
    m.updateQualityStatus(evt(25));
    expect(m.sample().fps, 25);
  });

  testWidgets('a click outside closes the popup and still arrives', (t) async {
    await show(t);
    expect(find.text('Connecting...'), findsNothing);
    m.togglePanel();
    await t.pump(const Duration(milliseconds: 200));
    expect(find.text('Connecting...'), findsOneWidget);
    expect(find.text('0'), findsNothing);

    // Inside: stays open, nothing reaches the remote picture.
    await t.tap(find.text('qrd_q_fps'));
    await t.pump();
    expect((m.panel, clicks), (QrdPanelState.popup, 0));

    await t.tapAt(const Offset(20, 500));
    await t.pump();
    expect((m.panel, clicks), (QrdPanelState.closed, 1));
  });

  testWidgets('pinned: stays, drags, keeps its place, never the keyboard',
      (t) async {
    await show(t);
    m.togglePanel();
    await t.pump(const Duration(milliseconds: 200));
    final at = t.getTopLeft(panel());
    await t.tap(find.byIcon(Icons.push_pin_outlined));
    await t.pump();
    expect(m.panel, QrdPanelState.pinned);
    expect((t.getTopLeft(panel()) - at).distance < 0.5, true);
    await t.tapAt(const Offset(20, 500));
    m.closePopup(); // the window lost the focus
    await t.pump();
    expect((m.panel, clicks), (QrdPanelState.pinned, 1));
    expect(keyboard.hasPrimaryFocus, true);

    await t.drag(find.text('Connecting...'), const Offset(60, 90));
    await t.pump();
    expect((t.getTopLeft(panel()) - at - const Offset(60, 90)).distance < 25,
        true);
    expect(bind.options['qrd-diag-pos'], isNotEmpty);

    // Opened again and pinned: back to where it was put.
    final put = t.getTopLeft(panel());
    m.togglePanel();
    await t.pump();
    m.togglePanel();
    await t.pump(const Duration(milliseconds: 200));
    expect(m.panel, QrdPanelState.popup);
    await t.tap(find.byIcon(Icons.push_pin_outlined));
    await t.pump();
    expect((t.getTopLeft(panel()) - put).distance < 2, true);
  });

  testWidgets('pinned, never dragged: a reconnect leaves it in place',
      (t) async {
    await show(t);
    m.setPanel(QrdPanelState.popup);
    await t.pump();
    await t.pump(const Duration(milliseconds: 200));
    await t.tap(find.byIcon(Icons.push_pin_outlined));
    await t.pump();
    final at = t.getTopLeft(panel());
    expect(at, isNot(const Offset(12, 12)));
    await t.pumpWidget(const SizedBox());
    await show(t);
    await t.pump(const Duration(milliseconds: 200));
    expect(t.getTopLeft(panel()), at);
  });

  testWidgets('dragging the popup pins it', (t) async {
    await show(t);
    m.togglePanel();
    await t.pump(const Duration(milliseconds: 200));
    await t.drag(find.text('Connecting...'), const Offset(-50, 80));
    await t.pump();
    expect(m.panel, QrdPanelState.pinned);
  });

  testWidgets('diagnostics ask the host only while unfolded', (t) async {
    await show(t);
    m.togglePanel();
    await t.pump(const Duration(seconds: 3));
    expect(bind.polls, 0);
    await t.tap(find.text('qrd_diag_title'));
    await t.pump();
    await t.pump(const Duration(seconds: 2));
    expect(find.text('42.0 ms'), findsOneWidget);
    expect(find.text('qrd_diag_enc_hw'), findsOneWidget);
    final n = bind.polls;
    expect(n, greaterThan(1));
    m.toggleDiag();
    await t.pump();
    await t.pump(const Duration(seconds: 3));
    expect(bind.polls, n);
    m.toggleDiag();
    m.togglePanel();
    await t.pump();
    await t.pump(const Duration(seconds: 3));
    expect(bind.polls, n);
  });

  testWidgets('a narrow window with large text', (t) async {
    t.view.physicalSize = const Size(360, 640);
    t.view.devicePixelRatio = 1;
    addTearDown(t.view.reset);
    await show(t, text: 1.5);
    m.togglePanel();
    m.toggleDiag();
    await t.pump(const Duration(milliseconds: 200));
    expect(t.takeException(), null);
    await t.tap(find.byIcon(Icons.close));
    await t.pump();
    expect(m.panel, QrdPanelState.closed);
  });

  testWidgets('clicks go through in relative mouse mode', (t) async {
    await show(t);
    m.setPanel(QrdPanelState.pinned);
    await t.pump(const Duration(milliseconds: 200));
    ffi.inputModel.relativeMouseMode.value = true;
    await t.pump();
    await t.tapAt(t.getCenter(panel()));
    expect(clicks, 1);
  });

  test('a new connection shows nothing of the last one', () async {
    m.updateQualityStatus({'delay': '20', 'target_bitrate': '12000'});
    m.updateQualityStatus({'speed': '800.00kB/s', 'codec_format': 'H265'});
    expect(m.link.title, 'qrd_link_good');
    expect(qrdDelayText(m), '20 ms');
    m.reset();
    expect(m.link, QrdLink.connecting);
    expect((m.data.codecFormat, m.data.speed), (null, null));
    expect(qrdDelayText(m), '—');
  });

  test('the first delay of a connection, 0, is no measurement', () {
    m.updateQualityStatus({'delay': '0'});
    expect(m.sample().delayMs, null);
    m.updateQualityStatus({'delay': '0'});
    expect(m.sample().delayMs, 0);
    m.reset();
    m.updateQualityStatus({'delay': '300'});
    expect(m.sample().delayMs, 300);
    expect(m.link.title, 'qrd_link_poor', reason: 'number and level together');
  });

  test('a break turns the level red without any event', () async {
    m.updateQualityStatus({'delay': '20'});
    m.updateQualityStatus({'speed': '0.00kB/s'});
    expect(m.level, QrdQualityLevel.good);
    await Future.delayed(const Duration(milliseconds: 5300));
    expect(m.link.title, 'qrd_link_lost');
    expect(qrdDelayText(m), '—');
    m.updateQualityStatus({'delay': '22'});
    m.updateQualityStatus({'speed': '0.10kB/s'});
    expect(m.level, QrdQualityLevel.good);
  });
}
