part of '../remote_toolbar.dart';

// The toolbar's four menus pick their items from
// the shared lists in common/widgets/toolbar.dart by tag.

/// Menu buttons for the [tags] found in [all], in the order of [tags]; a
/// '-' in [tags] is a divider (dropped at the edges and when doubled).
List<Widget> _qrdTextItems(List<TTextMenu> all, List<String> tags, FFI ffi) {
  final byTag = {for (final e in all) e.tag: e};
  final out = <Widget>[];
  for (final t in tags) {
    if (t == '-') {
      if (out.isNotEmpty && out.last is! Divider) out.add(Divider());
      continue;
    }
    final e = byTag[t];
    if (e == null) continue;
    out.add(MenuButton(
        child: e.child,
        onPressed: e.onPressed,
        ffi: ffi,
        trailingIcon: e.trailingIcon));
  }
  while (out.isNotEmpty && out.last is Divider) {
    out.removeLast();
  }
  return out;
}

List<Widget> _qrdToggleItems(
    List<TToggleMenu> all, List<String> tags, FFI ffi) {
  final byTag = {for (final e in all) e.tag: e};
  return [
    for (final t in tags)
      if (byTag[t] != null)
        CkbMenuButton(
            value: byTag[t]!.value,
            onChanged: byTag[t]!.onChanged,
            child: byTag[t]!.child,
            ffi: ffi)
  ];
}

List<Widget> _qrdDivided(List<List<Widget>> groups) {
  final out = <Widget>[];
  for (final g in groups) {
    if (g.isEmpty) continue;
    if (out.isNotEmpty) out.add(Divider());
    out.addAll(g);
  }
  return out;
}

/// 会话: privacy, file transfer and the other session kinds, chat and voice,
/// recording, lock / restart, and what happens when the session ends.
class _ControlMenu extends StatefulWidget {
  final String id;
  final FFI ffi;
  final ToolbarState state;
  _ControlMenu(
      {Key? key, required this.id, required this.ffi, required this.state})
      : super(key: key);

  @override
  State<_ControlMenu> createState() => _ControlMenuState();
}

class _ControlMenuState extends State<_ControlMenu> {
  // The chat overlay opens next to this button.
  final _buttonKey = GlobalKey();

  FFI get ffi => widget.ffi;
  String get id => widget.id;

  void _textChat() {
    final box = _buttonKey.currentContext?.findRenderObject() as RenderBox?;
    Offset? initPos;
    if (box != null) {
      final pos = box.localToGlobal(Offset.zero);
      initPos = Offset(pos.dx, pos.dy + _ToolbarTheme.dividerHeight);
    }
    ffi.chatModel.changeCurrentKey(MessageKey(ffi.id, ChatModel.clientModeID));
    ffi.chatModel.toggleChatOverlay(chatInitPos: initPos);
  }

  List<Widget> _privacy(BuildContext context) {
    final pi = ffi.ffiModel.pi;
    final privacyModeState = PrivacyModeState.find(id);
    if (ffi.connType != ConnType.defaultConn ||
        !(pi.features.privacyMode || privacyModeState.isNotEmpty) ||
        !(ffi.ffiModel.keyboard || privacyModeState.isNotEmpty)) {
      return [];
    }
    final list = toolbarPrivacyMode(privacyModeState, context, id, ffi);
    if (list.length == 1) {
      return [
        CkbMenuButton(
            value: list[0].value,
            onChanged: list[0].onChanged,
            child: list[0].child,
            ffi: ffi)
      ];
    }
    if (list.length > 1) {
      return [
        _SubmenuButton(
            ffi: ffi,
            child: Text(translate('Privacy mode')),
            menuChildren: list
                .map((e) => CkbMenuButton(
                    value: e.value,
                    onChanged: e.onChanged,
                    child: e.child,
                    ffi: ffi))
                .toList()),
      ];
    }
    return [];
  }

  List<Widget> _record() {
    if (isWeb) return [];
    final perms = ffi.ffiModel.permissions;
    final start = ffi.recordingModel.start;
    final hidden =
        bind.mainGetLocalOption(key: kOptionHideRecordingButton) == 'Y';
    if (hidden || !(start || perms['recording'] != false)) return [];
    return [
      MenuButton(
        child: Text(translate(
            start ? 'Stop session recording' : 'Start session recording')),
        onPressed: () => ffi.recordingModel.toggle(),
        ffi: ffi,
      )
    ];
  }

  @override
  Widget build(BuildContext context) {
    return _IconSubmenuButton(
        key: _buttonKey,
        tooltip: 'qrd_menu_session',
        svg: "assets/actions.svg",
        color: _ToolbarTheme.blueColor,
        hoverColor: _ToolbarTheme.hoverBlueColor,
        ffi: ffi,
        menuChildrenGetter: (_) {
          final text = toolbarControls(context, id, ffi);
          return [
            ..._qrdDivided([
              [
                // The host's own connection window, on the screen shown here (doc 58).
                if (ffi.connType == ConnType.defaultConn &&
                    ffi.ffiModel.pi.qrdShowCm)
                  MenuButton(
                      child: Text(translate('qrd_cm_show_window')),
                      ffi: ffi,
                      onPressed: () => bind.sessionSetCommon(
                          sessionId: ffi.sessionId,
                          key: 'qrd-show-cm',
                          value: '')),
                MenuButton(
                    child: Text(translate('Text chat')),
                    ffi: ffi,
                    onPressed: _textChat),
                if (!isWeb)
                  MenuButton(
                    child: Text(translate('Voice call')),
                    ffi: ffi,
                    onPressed: () =>
                        bind.sessionRequestVoiceCall(sessionId: ffi.sessionId),
                  ),
              ],
              _qrdTextItems(
                  text, ['file', 'camera', 'terminal', 'tunnel'], ffi),
              [
                ..._privacy(context),
                ..._record(),
                ..._qrdTextItems(text, ['screenshot'], ffi),
              ],
              _qrdTextItems(
                  text,
                  [
                    'lock',
                    'restart',
                    'qrd_logout',
                    'switch_sides',
                    'elevation',
                    'refresh'
                  ],
                  ffi),
            ]),
            // QRDesk 1.0 b24: push the server's newer build to the device being
            // controlled (its own window is blocked while we control it).
            if (ffi.connType == ConnType.defaultConn)
              futureBuilder(
                  future: qrdPeerUpdateOffer(id),
                  hasData: (data) {
                    final o = data as ({int from, String to})?;
                    if (o == null) return Offstage();
                    return Column(children: [
                      Divider(),
                      MenuButton(
                          child: Text(translate('qrd_upgrade_device_to')
                              .replaceAll('{from}', '${o.from}')
                              .replaceAll('{to}', o.to)),
                          ffi: ffi,
                          onPressed: () => showDeviceUpdateDialog(
                              id,
                              ffi.ffiModel.pi.hostname.isNotEmpty
                                  ? ffi.ffiModel.pi.hostname
                                  : id,
                              dm: ffi.dialogManager)),
                    ]);
                  }),
            futureBuilder(
                future: toolbarDisplayToggle(context, id, ffi),
                hasData: (data) {
                  final v = _qrdToggleItems(data as List<TToggleMenu>,
                      ['mute', 'lock_after_end'], ffi);
                  if (v.isEmpty) return Offstage();
                  return Column(children: [Divider(), ...v]);
                }),
          ];
        });
  }
}
