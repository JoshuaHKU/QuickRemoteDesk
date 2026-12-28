part of '../remote_toolbar.dart';

class _ChatMenu extends StatefulWidget {
  final String id;
  final FFI ffi;
  _ChatMenu({
    Key? key,
    required this.id,
    required this.ffi,
  }) : super(key: key);

  @override
  State<_ChatMenu> createState() => _ChatMenuState();
}

class _ChatMenuState extends State<_ChatMenu> {
  // Using in StatelessWidget got `Looking up a deactivated widget's ancestor is unsafe`.
  final chatButtonKey = GlobalKey();

  @override
  Widget build(BuildContext context) {
    if (isWeb) {
      return buildTextChatButton();
    } else {
      return _IconSubmenuButton(
          tooltip: 'Chat',
          key: chatButtonKey,
          svg: 'assets/chat.svg',
          ffi: widget.ffi,
          color: _ToolbarTheme.blueColor,
          hoverColor: _ToolbarTheme.hoverBlueColor,
          menuChildrenGetter: (_) => [textChat(), voiceCall()]);
    }
  }

  buildTextChatButton() {
    return _IconMenuButton(
      assetName: 'assets/message_24dp_5F6368.svg',
      tooltip: 'Text chat',
      key: chatButtonKey,
      onPressed: _textChatOnPressed,
      color: _ToolbarTheme.blueColor,
      hoverColor: _ToolbarTheme.hoverBlueColor,
    );
  }

  textChat() {
    return MenuButton(
        child: Text(translate('Text chat')),
        ffi: widget.ffi,
        onPressed: _textChatOnPressed);
  }

  _textChatOnPressed() {
    RenderBox? renderBox =
        chatButtonKey.currentContext?.findRenderObject() as RenderBox?;
    Offset? initPos;
    if (renderBox != null) {
      final pos = renderBox.localToGlobal(Offset.zero);
      initPos = Offset(pos.dx, pos.dy + _ToolbarTheme.dividerHeight);
    }
    widget.ffi.chatModel
        .changeCurrentKey(MessageKey(widget.ffi.id, ChatModel.clientModeID));
    widget.ffi.chatModel.toggleChatOverlay(chatInitPos: initPos);
  }

  voiceCall() {
    return MenuButton(
      child: Text(translate('Voice call')),
      ffi: widget.ffi,
      onPressed: () =>
          bind.sessionRequestVoiceCall(sessionId: widget.ffi.sessionId),
    );
  }
}

class _VoiceCallMenu extends StatelessWidget {
  final String id;
  final FFI ffi;
  _VoiceCallMenu({
    Key? key,
    required this.id,
    required this.ffi,
  }) : super(key: key);

  @override
  Widget build(BuildContext context) {
    menuChildrenGetter(_IconSubmenuButtonState state) {
      final audioInput = AudioInput(
        builder: (devices, currentDevice, setDevice) {
          return Column(
            children: devices
                .map((d) => RdoMenuButton<String>(
                      child: Container(
                        child: Text(
                          d,
                          overflow: TextOverflow.ellipsis,
                        ),
                        constraints: BoxConstraints(maxWidth: 250),
                      ),
                      value: d,
                      groupValue: currentDevice,
                      onChanged: (v) {
                        if (v != null) setDevice(v);
                      },
                      ffi: ffi,
                    ))
                .toList(),
          );
        },
        isCm: false,
        isVoiceCall: true,
      );
      return [
        audioInput,
        Divider(),
        MenuButton(
          child: Text(translate('End call')),
          onPressed: () => bind.sessionCloseVoiceCall(sessionId: ffi.sessionId),
          ffi: ffi,
        ),
      ];
    }

    return Obx(
      () {
        switch (ffi.chatModel.voiceCallStatus.value) {
          case VoiceCallStatus.waitingForResponse:
            return buildCallWaiting(context);
          case VoiceCallStatus.connected:
            return _IconSubmenuButton(
              tooltip: 'Voice call',
              svg: 'assets/voice_call.svg',
              color: _ToolbarTheme.blueColor,
              hoverColor: _ToolbarTheme.hoverBlueColor,
              menuChildrenGetter: menuChildrenGetter,
              ffi: ffi,
            );
          default:
            return Offstage();
        }
      },
    );
  }

  Widget buildCallWaiting(BuildContext context) {
    return _IconMenuButton(
      assetName: "assets/call_wait.svg",
      tooltip: "Waiting",
      onPressed: () => bind.sessionCloseVoiceCall(sessionId: ffi.sessionId),
      color: _ToolbarTheme.redColor,
      hoverColor: _ToolbarTheme.hoverRedColor,
    );
  }
}

class _RecordMenu extends StatelessWidget {
  const _RecordMenu({Key? key}) : super(key: key);

  @override
  Widget build(BuildContext context) {
    var ffi = Provider.of<FfiModel>(context);
    var recordingModel = Provider.of<RecordingModel>(context);
    final hideRecordingButton =
        bind.mainGetLocalOption(key: kOptionHideRecordingButton) == 'Y';
    // Starting a recording is in the session menu; this button is
    // the indicator (and stop) while one runs.
    final visible = !hideRecordingButton &&
        recordingModel.start &&
        ffi.permissions['recording'] != false;
    if (!visible) return Offstage();
    return _IconMenuButton(
      assetName: 'assets/rec.svg',
      tooltip: recordingModel.start
          ? 'Stop session recording'
          : 'Start session recording',
      onPressed: () => recordingModel.toggle(),
      color: recordingModel.start
          ? _ToolbarTheme.redColor
          : _ToolbarTheme.blueColor,
      hoverColor: recordingModel.start
          ? _ToolbarTheme.hoverRedColor
          : _ToolbarTheme.hoverBlueColor,
    );
  }
}

class _CloseMenu extends StatelessWidget {
  final String id;
  final FFI ffi;
  const _CloseMenu({Key? key, required this.id, required this.ffi})
      : super(key: key);

  @override
  Widget build(BuildContext context) {
    final alias = bind.mainGetPeerOptionSync(id: id, key: 'alias');
    final hostname = ffi.ffiModel.pi.hostname;
    return _IconMenuButton(
      assetName: 'assets/close.svg',
      tooltip: 'qrd_disconnect',
      spoken: translate('qrd_say_disconnect').replaceAll(
          '{name}',
          alias.isNotEmpty
              ? alias
              : hostname.isNotEmpty
                  ? hostname
                  : id),
      onPressed: () => closeConnection(id: id),
      color: QrdTokens.danger,
      hoverColor: QrdTokens.dangerHover,
    );
  }
}

/// The arrow next to "Disconnect" (doc 75b §4.4): the same once more, and with a request to lock
/// the host.
class QrdCloseMoreMenu extends StatelessWidget {
  final FFI ffi;
  final bool isHorizontal;
  const QrdCloseMoreMenu(
      {Key? key, required this.ffi, required this.isHorizontal})
      : super(key: key);

  @override
  Widget build(BuildContext context) {
    return _IconSubmenuButton(
      tooltip: 'qrd_disconnect_more',
      // As large as what can be clicked: the red goes by the size of the icon.
      icon: SizedBox(
          width: isHorizontal ? 16 : _ToolbarTheme.buttonSize,
          height: _ToolbarTheme.buttonSize,
          child:
              const Icon(Icons.arrow_drop_down, color: Colors.white, size: 16)),
      color: QrdTokens.danger,
      hoverColor: QrdTokens.dangerHover,
      width: isHorizontal ? 16 : null,
      ffi: ffi,
      menuChildrenGetter: (_) => [
        MenuButton(
            child: Text(translate('qrd_disconnect')),
            ffi: ffi,
            onPressed: () => closeConnection(id: ffi.id)),
        QrdDisconnectAndLockItem(ffi: ffi),
        const Divider(),
        // Built when the menu opens, so the tick is the current one.
        ListenableBuilder(
            listenable: ffi.ffiModel,
            builder: (context, _) {
              final on = bind.sessionGetToggleOptionSync(
                  sessionId: ffi.sessionId, arg: 'lock-after-session-end');
              return CkbMenuButton(
                  value: on,
                  onChanged: qrdMayToggleLockAfter(ffi.ffiModel, on)
                      ? (_) => bind.sessionToggleOption(
                          sessionId: ffi.sessionId,
                          value: 'lock-after-session-end')
                      : null,
                  ffi: ffi,
                  child: Text(translate('qrd_lock_after_disconnect')));
            }),
      ],
    );
  }
}
