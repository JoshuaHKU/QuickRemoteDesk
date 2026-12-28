// Of the pages of a window only the one in front takes dropped files, and none under a
// dialog (doc 89e §2.1). The events come from the plugin's channel, as from the system.
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/desktop/widgets/qrd_file_drop.dart';
import 'package:flutter_hbb/desktop/widgets/tabbar_widget.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:flutter_test/flutter_test.dart';

import 'qrd_fake_ffi.dart';

class _Page extends StatefulWidget {
  final Widget Function() build;
  const _Page(this.build);
  @override
  State<_Page> createState() => _PageState();
}

class _PageState extends State<_Page> with AutomaticKeepAliveClientMixin {
  @override
  bool get wantKeepAlive => true;
  @override
  Widget build(BuildContext context) {
    super.build(context);
    return widget.build();
  }
}

Future<void> _tell(WidgetTester t, String method, [Object? args]) async {
  await t.binding.defaultBinaryMessenger.handlePlatformMessage(
      'desktop_drop',
      const StandardMethodCodec().encodeMethodCall(MethodCall(method, args)),
      null);
  await t.pump();
}

void main() {
  late DesktopTabController tabs;
  late OverlayDialogManager dialogs;
  late List<String> got;

  Widget page(String key) {
    void take(List<String> paths) => got.add('$key ${paths.join(',')}');
    final child = Container(color: Colors.black);
    return QrdFileDrop(
        active: () => qrdIsFrontTab(tabs, key) && !dialogs.qrdAnyOpen,
        hover: () => (ok: true, text: 'hover $key'),
        onDrop: take,
        child: child);
  }

  setUp(() {
    platformFFI.ffiBind = QrdFakeBind();
    tabs = DesktopTabController(tabType: DesktopTabType.fileTransfer);
    dialogs = OverlayDialogManager();
    got = [];
    for (final key in ['a', 'b']) {
      tabs.state.value.tabs
          .add(TabInfo(key: key, label: key, page: _Page(() => page(key))));
    }
  });

  Future<void> show(WidgetTester t) async {
    final overlay = OverlayKeyState();
    dialogs.setOverlayState(overlay);
    final state = tabs.state.value;
    await t.pumpWidget(MaterialApp(
        home: Overlay(key: overlay.key, initialEntries: [
      OverlayEntry(
          builder: (_) => PageView(
              controller: state.pageController,
              children: state.tabs.map((i) => i.page).toList()))
    ])));
  }

  Future<void> select(WidgetTester t, int i) async {
    tabs.state.value.selected = i;
    tabs.state.value.pageController.jumpToPage(i);
    await t.pumpAndSettle();
  }

  Future<void> drop(WidgetTester t, String path) async {
    await _tell(t, 'entered', [50.0, 60.0]);
    await _tell(t, 'updated', [51.0, 60.0]);
    await _tell(t, 'performOperation', [path]);
  }

  testWidgets('only the tab in front', (t) async {
    await show(t);
    await select(t, 1);
    await drop(t, '/x/1');
    expect(got, ['b /x/1']);
    await select(t, 0);
    await drop(t, '/x/2');
    expect(got, ['b /x/1', 'a /x/2']);
  });

  testWidgets('not under a dialog, also one that opens meanwhile', (t) async {
    await show(t);
    await _tell(t, 'entered', [50.0, 60.0]);
    expect(find.text('hover a'), findsOneWidget);
    dialogs.show((setState, close, context) =>
        CustomAlertDialog(content: const Text('question')));
    await _tell(t, 'updated', [51.0, 60.0]);
    expect(find.text('hover a'), findsNothing);
    await _tell(t, 'performOperation', ['/x/1']);
    expect(got, isEmpty);
    dialogs.dismissAll();
    await t.pumpAndSettle();
    await drop(t, '/x/2');
    expect(got, ['a /x/2']);
  });
}
