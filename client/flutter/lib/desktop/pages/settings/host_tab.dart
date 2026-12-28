part of 'settings_page.dart';

enum _AccessMode {
  custom,
  full,
  view,
}

/// "This device": everything about being controlled.
class _Host extends StatefulWidget {
  const _Host({Key? key}) : super(key: key);

  @override
  State<_Host> createState() => _HostState();
}

class _HostState extends State<_Host>
    with AutomaticKeepAliveClientMixin, _FollowsOptions {
  @override
  bool get wantKeepAlive => true;
  bool locked = bind.mainIsInstalled();
  final scrollController = ScrollController();

  @override
  Widget build(BuildContext context) {
    super.build(context);
    return SingleChildScrollView(
        controller: scrollController,
        child: Column(
          children: [
            _lock(locked, 'Unlock Security Settings', () {
              locked = false;
              setState(() => {});
            }),
            preventMouseKeyBuilder(
              block: locked,
              child: Column(children: [
                password(context),
                permissions(context),
                qrdSecurity(context),
                qrdBrowser(context),
                privacyModeImpl(context),
                sessionMedia(context),
                if (isMacOS) const _MacVirtualDisplays(),
                more(context),
                if (!isChangeIdDisabled())
                  _Card(title: 'ID', children: [changeId()]),
              ]),
            ),
            if (isWindows &&
                bind.mainGetBuildinOption(
                        key: kOptionHideRemotePrinterSetting) !=
                    'Y')
              const _Printer(),
          ],
        )).marginOnly(bottom: _kListViewBottomMargin);
  }

  /// What this device sends while it is controlled (was General > Other and
  /// General > Audio input).
  Widget sessionMedia(BuildContext context) {
    return Column(children: [
      _Card(title: 'qrd_settings_host_media', children: [
        _OptionCheckBox(context, 'Adaptive bitrate', kOptionEnableAbr,
            enabled: !locked),
        if (isWindows)
          _OptionCheckBox(
            context,
            'Capture screen using DirectX',
            kOptionDirectxCapture,
            enabled: !locked,
          ),
        wallpaper(),
      ]),
      audio(context),
    ]);
  }

  Widget privacyModeImpl(BuildContext context) {
    final supportedPrivacyModeImpls = bind.mainSupportedPrivacyModeImpls();
    late final List<dynamic> privacyModeImpls;
    try {
      privacyModeImpls = jsonDecode(supportedPrivacyModeImpls);
    } catch (e) {
      debugPrint('failed to parse supported privacy mode impls, err=$e');
      return Offstage();
    }
    if (privacyModeImpls.length < 2) {
      return Offstage();
    }

    final key = 'privacy-mode-impl-key';
    onChanged(String value) async {
      await bind.mainSetOption(key: key, value: value);
      setState(() {});
    }

    String groupValue = bind.mainGetOptionSync(key: key);
    if (groupValue.isEmpty) {
      groupValue = bind.mainDefaultPrivacyModeImpl();
    }
    return _Card(
      title: 'Privacy mode',
      children: privacyModeImpls.map((impl) {
        final d = impl as List<dynamic>;
        return _Radio(context,
            value: d[0] as String,
            groupValue: groupValue,
            label: d[1] as String,
            onChanged: onChanged);
      }).toList(),
    );
  }

  Widget wallpaper() {
    if (bind.isOutgoingOnly()) {
      return const Offstage();
    }

    return futureBuilder(future: () async {
      final support = await bind.mainSupportRemoveWallpaper();
      return support;
    }(), hasData: (data) {
      if (data is bool && data == true) {
        bool value = mainGetBoolOptionSync(kOptionAllowRemoveWallpaper);
        return Row(
          children: [
            Flexible(
              child: _OptionCheckBox(
                context,
                'Remove wallpaper during incoming sessions',
                kOptionAllowRemoveWallpaper,
                update: (bool v) {
                  setState(() {});
                },
              ),
            ),
            if (value)
              _CountDownButton(
                text: 'Test',
                second: 5,
                onPressed: () {
                  bind.mainTestWallpaper(second: 5);
                },
              )
          ],
        );
      }

      return Offstage();
    });
  }

  Widget audio(BuildContext context) {
    if (bind.isOutgoingOnly()) {
      return const Offstage();
    }

    builder(devices, currentDevice, setDevice) {
      final child = ComboBox(
        keys: devices,
        values: devices,
        initialKey: currentDevice,
        onChanged: (key) async {
          setDevice(key);
          setState(() {});
        },
      ).marginOnly(left: _kContentHMargin);
      return _Card(title: 'Audio Input Device', children: [child]);
    }

    return AudioInput(builder: builder, isCm: false, isVoiceCall: false);
  }

  /// legacy 1.6.0: extra security options (wake proxy; on macOS, lock on
  /// session end and the privacy-screen notice text).
  Widget qrdSecurity(BuildContext context) {
    final enabled = !locked;
    return _Card(title: 'qrd_security_extras', children: [
      _OptionCheckBox(context, 'qrd_opt_wake_proxy', 'qrd-wake-proxy',
          enabled: enabled),
      // Doc 38 B.7.
      _OptionCheckBox(context, 'qrd_opt_allow_agent', kOptQrdAllowAgent,
          enabled: enabled,
          optGetter: () =>
              bind.mainGetOptionSync(key: kOptQrdAllowAgent) != 'N',
          optSetter: (k, v) => bind.mainSetOption(key: k, value: v ? '' : 'N')),
      if (isMacOS)
        _OptionCheckBox(
            context, 'qrd_opt_lock_on_end', 'qrd-privacy-lock-on-end',
            enabled: enabled),
      // b50 (doc 32): Windows has the notice screen too.
      if (isMacOS || isWindows)
        Padding(
          padding: const EdgeInsets.fromLTRB(12, 4, 12, 8),
          child: _QrdNoticeField(enabled: enabled),
        ),
    ]);
  }

  /// Doc 63 §3.6: control from a browser, with what it means for this device.
  Widget qrdBrowser(BuildContext context) {
    return _Card(title: 'qrd_cm_from_browser', children: [
      _OptionCheckBox(context, 'qrd_opt_allow_browser', kOptQrdBrowser,
          enabled: !locked, update: (_) => setState(() {})),
      Text(
        translate('qrd_opt_allow_browser_tip'),
        style: TextStyle(
            fontSize: 12, color: Theme.of(context).textTheme.bodySmall?.color),
      ).marginOnly(left: _kContentHMargin, right: 12, bottom: 4),
      _OptionCheckBox(
          context, 'qrd_opt_browser_ask_password', kOptQrdBrowserAskPassword,
          enabled: !locked && mainGetBoolOptionSync(kOptQrdBrowser)),
      ...qrdBrowserFiles(context),
    ]);
  }

  /// Doc 71 §6.3, §6.6: files from a browser. Works only while "Enable file transfer" is on as well; the
  /// text says so.
  List<Widget> qrdBrowserFiles(BuildContext context) {
    final style = TextStyle(
        fontSize: 12, color: Theme.of(context).textTheme.bodySmall?.color);
    return [
      _OptionCheckBox(context, 'qrd_opt_browser_files', kOptQrdBrowserFiles,
          enabled: !locked && mainGetBoolOptionSync(kOptQrdBrowser)),
      Text(translate('qrd_opt_browser_files_tip'), style: style)
          .marginOnly(left: _kContentHMargin, right: 12, bottom: 4),
      Row(children: [
        TextButton(
            onPressed: () =>
                bind.mainSetCommon(key: 'qrd-web-folder', value: 'received'),
            child: Text(translate('qrd_open_named_folder')
                .replaceAll('{}', 'QRDesk-Web/Received'))),
      ]).marginOnly(left: _kContentHMargin, right: 12, bottom: 4),
    ];
  }

  Widget changeId() {
    return ChangeNotifierProvider.value(
        value: gFFI.serverModel,
        child: Consumer<ServerModel>(builder: ((context, model, child) {
          return _Button('Change ID', changeIdDialog,
              enabled: !locked && model.connectStatus > 0);
        })));
  }

  Widget permissions(context) {
    bool enabled = !locked;
    // Simple temp wrapper for PR check
    tmpWrapper() {
      String accessMode = bind.mainGetOptionSync(key: kOptionAccessMode);
      _AccessMode mode;
      if (accessMode == 'full') {
        mode = _AccessMode.full;
      } else if (accessMode == 'view') {
        mode = _AccessMode.view;
      } else {
        mode = _AccessMode.custom;
      }
      String initialKey;
      bool? fakeValue;
      switch (mode) {
        case _AccessMode.custom:
          initialKey = '';
          fakeValue = null;
          break;
        case _AccessMode.full:
          initialKey = 'full';
          fakeValue = true;
          break;
        case _AccessMode.view:
          initialKey = 'view';
          fakeValue = false;
          break;
      }

      return _Card(title: 'Permissions', children: [
        ComboBox(
            keys: [
              defaultOptionAccessMode,
              'full',
              'view',
            ],
            values: [
              translate('Custom'),
              translate('Full Access'),
              translate('Screen Share'),
            ],
            enabled: enabled && !isOptionFixed(kOptionAccessMode),
            initialKey: initialKey,
            onChanged: (mode) async {
              await bind.mainSetOption(key: kOptionAccessMode, value: mode);
              setState(() {});
            }).marginOnly(left: _kContentHMargin),
        _permGroup('qrd_perm_group_input', [
          _OptionCheckBox(
              context, 'Enable keyboard/mouse', kOptionEnableKeyboard,
              enabled: enabled, fakeValue: fakeValue),
          _OptionCheckBox(context, 'Enable clipboard', kOptionEnableClipboard,
              enabled: enabled, fakeValue: fakeValue),
          if (isWindows)
            _OptionCheckBox(
                context, 'Enable blocking user input', kOptionEnableBlockInput,
                enabled: enabled, fakeValue: fakeValue),
        ]),
        _permGroup('qrd_perm_group_data', [
          _OptionCheckBox(
              context, 'Enable file transfer', kOptionEnableFileTransfer,
              enabled: enabled, fakeValue: fakeValue),
          _OptionCheckBox(context, 'Enable audio', kOptionEnableAudio,
              enabled: enabled, fakeValue: fakeValue),
          _OptionCheckBox(context, 'Enable camera', kOptionEnableCamera,
              enabled: enabled, fakeValue: fakeValue),
          if (isWindows)
            _OptionCheckBox(
                context, 'Enable remote printer', kOptionEnableRemotePrinter,
                enabled: enabled, fakeValue: fakeValue),
          _OptionCheckBox(
              context, 'Enable recording session', kOptionEnableRecordSession,
              enabled: enabled, fakeValue: fakeValue),
          _OptionCheckBox(context, 'Enable TCP tunneling', kOptionEnableTunnel,
              enabled: enabled, fakeValue: fakeValue),
        ]),
        _permGroup('qrd_perm_group_system', [
          _OptionCheckBox(context, 'Enable terminal', kOptionEnableTerminal,
              enabled: enabled, fakeValue: fakeValue),
          _OptionCheckBox(
              context, 'Enable remote restart', kOptionEnableRemoteRestart,
              enabled: enabled, fakeValue: fakeValue),
          if (bind.mainSupportedPrivacyModeImpls() != '[]')
            _OptionCheckBox(
                context, 'Enable privacy mode', kOptionEnablePrivacyMode,
                enabled: enabled, fakeValue: fakeValue),
          _OptionCheckBox(context, 'Enable remote configuration modification',
              kOptionAllowRemoteConfigModification,
              enabled: enabled, fakeValue: fakeValue),
        ]),
      ]);
    }

    return tmpWrapper();
  }

  Widget _permGroup(String title, List<Widget> children) {
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Text(translate(title),
              style: TextStyle(
                  fontSize: 13,
                  color: Theme.of(context).textTheme.bodySmall?.color))
          .marginOnly(left: _kContentHMargin, top: 8),
      ...children,
    ]);
  }

  Widget password(BuildContext context) {
    return ChangeNotifierProvider.value(
        value: gFFI.serverModel,
        child: Consumer<ServerModel>(builder: ((context, model, child) {
          List<String> passwordKeys = [
            kUseTemporaryPassword,
            kUsePermanentPassword,
            kUseBothPasswords,
          ];
          List<String> passwordValues = [
            translate('Use one-time password'),
            translate('Use permanent password'),
            translate('Use both passwords'),
          ];
          bool tmpEnabled = model.verificationMethod != kUsePermanentPassword;
          bool permEnabled = model.verificationMethod != kUseTemporaryPassword;
          String currentValue =
              passwordValues[passwordKeys.indexOf(model.verificationMethod)];
          List<Widget> radios = passwordValues
              .map((value) => _Radio<String>(
                    context,
                    value: value,
                    groupValue: currentValue,
                    label: value,
                    onChanged: locked
                        ? null
                        : ((value) async {
                            callback() async {
                              await model.setVerificationMethod(
                                  passwordKeys[passwordValues.indexOf(value)]);
                              await model.updatePasswordModel();
                            }

                            if (value ==
                                    passwordValues[passwordKeys
                                        .indexOf(kUsePermanentPassword)] &&
                                (await bind.mainGetCommon(
                                        key: "permanent-password-set")) !=
                                    "true") {
                              if (isChangePermanentPasswordDisabled()) {
                                await callback();
                                return;
                              }
                              setPasswordDialog(notEmptyCallback: callback);
                            } else {
                              await callback();
                            }
                          }),
                  ))
              .toList();

          var onChanged = tmpEnabled && !locked
              ? (value) {
                  if (value != null) {
                    () async {
                      await model.setTemporaryPasswordLength(value.toString());
                      await model.updatePasswordModel();
                    }();
                  }
                }
              : null;
          List<Widget> lengthRadios = ['6', '8', '10']
              .map((value) => GestureDetector(
                    child: Row(
                      children: [
                        Radio(
                            value: value,
                            groupValue: model.temporaryPasswordLength,
                            onChanged: onChanged),
                        Text(
                          value,
                          style: TextStyle(
                              color: disabledTextColor(
                                  context, onChanged != null)),
                        ),
                      ],
                    ).paddingOnly(right: 10),
                    onTap: () => onChanged?.call(value),
                  ))
              .toList();

          final isOptFixedNumOTP =
              isOptionFixed(kOptionAllowNumericOneTimePassword);
          final isNumOPTChangable = !isOptFixedNumOTP && tmpEnabled && !locked;
          final numericOneTimePassword = GestureDetector(
            child: InkWell(
                child: Row(
              children: [
                Checkbox(
                        value: model.allowNumericOneTimePassword,
                        onChanged: isNumOPTChangable
                            ? (bool? v) {
                                model.switchAllowNumericOneTimePassword();
                              }
                            : null)
                    .marginOnly(right: 5),
                Expanded(
                    child: Text(
                  translate('Numeric one-time password'),
                  style: TextStyle(
                      color: disabledTextColor(context, isNumOPTChangable)),
                ))
              ],
            )),
            onTap: isNumOPTChangable
                ? () => model.switchAllowNumericOneTimePassword()
                : null,
          ).marginOnly(left: _kContentHSubMargin - 5);

          final modeKeys = <String>[
            'password',
            'click',
            defaultOptionApproveMode
          ];
          final modeValues = [
            translate('Accept sessions via password'),
            translate('Accept sessions via click'),
            translate('Accept sessions via both'),
          ];
          var modeInitialKey = model.approveMode;
          if (!modeKeys.contains(modeInitialKey)) {
            modeInitialKey = defaultOptionApproveMode;
          }
          final usePassword = model.approveMode != 'click';

          final isApproveModeFixed = isOptionFixed(kOptionApproveMode);
          return _Card(title: 'Password', children: [
            ComboBox(
              enabled: !locked && !isApproveModeFixed,
              keys: modeKeys,
              values: modeValues,
              initialKey: modeInitialKey,
              onChanged: (key) => model.setApproveMode(key),
            ).marginOnly(left: _kContentHMargin),
            if (usePassword) radios[0],
            if (usePassword)
              _SubLabeledWidget(
                  context,
                  'One-time password length',
                  Row(
                    children: [
                      ...lengthRadios,
                    ],
                  ),
                  enabled: tmpEnabled && !locked),
            if (usePassword) numericOneTimePassword,
            if (usePassword) radios[1],
            if (usePassword && !isChangePermanentPasswordDisabled())
              _SubButton('Set permanent password', setPasswordDialog,
                  permEnabled && !locked),
            // if (usePassword)
            //   hide_cm(!locked).marginOnly(left: _kContentHSubMargin - 6),
            if (usePassword) radios[2],
          ]);
        })));
  }

  Widget more(BuildContext context) {
    bool enabled = !locked;
    return _Card(title: 'Security', children: [
      shareRdp(context, enabled),
      _OptionCheckBox(context, 'Deny LAN discovery', 'enable-lan-discovery',
          reverse: true, enabled: enabled),
      ...directIp(context),
      // Doc 30 (b50): the encrypted LAN listener.
      if (!isWeb) _QrdLanListenTile(enabled: enabled),
      whitelist(),
      idWhitelist(),
      ...autoDisconnect(context),
      _OptionCheckBox(context, 'keep-awake-during-incoming-sessions-label',
          kOptionKeepAwakeDuringIncomingSessions,
          reverse: false, enabled: enabled),
      if (!isWeb && !bind.isOutgoingOnly()) _QrdStayAwakeTile(enabled: enabled),
      if (!isWeb && !bind.isOutgoingOnly()) _QrdPowerTile(enabled: enabled),
      if (bind.mainIsInstalled())
        _OptionCheckBox(context, 'allow-only-conn-window-open-tip',
            'allow-only-conn-window-open',
            reverse: false, enabled: enabled),
    ]);
  }

  shareRdp(BuildContext context, bool enabled) {
    onChanged(bool b) async {
      await bind.mainSetShareRdp(enable: b);
      setState(() {});
    }

    bool value = bind.mainIsShareRdp();
    return Offstage(
      offstage: !(isWindows && bind.mainIsInstalled()),
      child: GestureDetector(
          child: Row(
            children: [
              Checkbox(
                      value: value,
                      onChanged: enabled ? (_) => onChanged(!value) : null)
                  .marginOnly(right: 5),
              Expanded(
                child: Text(translate('Enable RDP session sharing'),
                    style:
                        TextStyle(color: disabledTextColor(context, enabled))),
              )
            ],
          ).marginOnly(left: _kCheckBoxLeftMargin),
          onTap: enabled ? () => onChanged(!value) : null),
    );
  }

  List<Widget> directIp(BuildContext context) {
    final on = option2bool(
        kOptionDirectServer, bind.mainGetOptionSync(key: kOptionDirectServer));
    return [
      _OptionCheckBox(context, 'Enable direct IP access', kOptionDirectServer,
          update: (_) => setState(() {}), enabled: !locked),
      // QRD (doc 29c C-1): direct IP sessions are not encrypted.
      Text(translate('qrd_direct_ip_plaintext_subtitle'),
              style: const TextStyle(fontSize: 12, color: Colors.grey))
          .marginOnly(left: _kCheckBoxLeftMargin + 45),
      _QrdNumberField(
          label: 'Port',
          hint: '21118',
          optionKey: kOptionDirectAccessPort,
          on: on,
          locked: locked),
    ];
  }

  Widget whitelist() {
    bool enabled = !locked;
    // Simple temp wrapper for PR check
    tmpWrapper() {
      RxBool hasWhitelist = whitelistNotEmpty().obs;
      update() async {
        hasWhitelist.value = whitelistNotEmpty();
      }

      onChanged(bool? checked) async {
        changeWhiteList(callback: update);
      }

      final isOptFixed = isOptionFixed(kOptionWhitelist);
      return GestureDetector(
        child: Tooltip(
          message: translate('whitelist_tip'),
          child: Obx(() => Row(
                children: [
                  Checkbox(
                          value: hasWhitelist.value,
                          onChanged: enabled && !isOptFixed ? onChanged : null)
                      .marginOnly(right: 5),
                  Offstage(
                    offstage: !hasWhitelist.value,
                    child: MouseRegion(
                      child: const Icon(Icons.warning_amber_rounded,
                              color: Color.fromARGB(255, 255, 204, 0))
                          .marginOnly(right: 5),
                      cursor: SystemMouseCursors.click,
                    ),
                  ),
                  Expanded(
                      child: Text(
                    translate('Use IP Whitelisting'),
                    style:
                        TextStyle(color: disabledTextColor(context, enabled)),
                  ))
                ],
              )),
        ),
        onTap: enabled
            ? () {
                onChanged(!hasWhitelist.value);
              }
            : null,
      ).marginOnly(left: _kCheckBoxLeftMargin);
    }

    return tmpWrapper();
  }

  Widget idWhitelist() {
    bool enabled = !locked;
    RxBool hasIdWhitelist = idWhitelistNotEmpty().obs;
    update() async {
      hasIdWhitelist.value = idWhitelistNotEmpty();
    }

    onChanged(bool? checked) async {
      changeIdWhiteList(callback: update);
    }

    final isOptFixed = isOptionFixed(kOptionIdWhitelist);
    return GestureDetector(
      child: Tooltip(
        message: translate('id_whitelist_tip'),
        child: Obx(() => Row(
              children: [
                Checkbox(
                        value: hasIdWhitelist.value,
                        onChanged: enabled && !isOptFixed ? onChanged : null)
                    .marginOnly(right: 5),
                Offstage(
                  offstage: !hasIdWhitelist.value,
                  child: MouseRegion(
                    child: const Icon(Icons.warning_amber_rounded,
                            color: Color.fromARGB(255, 255, 204, 0))
                        .marginOnly(right: 5),
                    cursor: SystemMouseCursors.click,
                  ),
                ),
                Expanded(
                    child: Text(
                  translate('Use ID whitelisting'),
                  style: TextStyle(color: disabledTextColor(context, enabled)),
                ))
              ],
            )),
      ),
      onTap: enabled
          ? () {
              onChanged(!hasIdWhitelist.value);
            }
          : null,
    ).marginOnly(left: _kCheckBoxLeftMargin);
  }

  Widget hide_cm(bool enabled) {
    return ChangeNotifierProvider.value(
        value: gFFI.serverModel,
        child: Consumer<ServerModel>(builder: (context, model, child) {
          final enableHideCm = model.approveMode == 'password' &&
              model.verificationMethod == kUsePermanentPassword;
          onHideCmChanged(bool? b) {
            if (b != null) {
              bind.mainSetOption(
                  key: 'allow-hide-cm', value: bool2option('allow-hide-cm', b));
            }
          }

          return Tooltip(
              message: enableHideCm ? "" : translate('hide_cm_tip'),
              child: GestureDetector(
                onTap:
                    enableHideCm ? () => onHideCmChanged(!model.hideCm) : null,
                child: Row(
                  children: [
                    Checkbox(
                            value: model.hideCm,
                            onChanged: enabled && enableHideCm
                                ? onHideCmChanged
                                : null)
                        .marginOnly(right: 5),
                    Expanded(
                      child: Text(
                        translate('Hide connection management window'),
                        style: TextStyle(
                            color: disabledTextColor(
                                context, enabled && enableHideCm)),
                      ),
                    ),
                  ],
                ),
              ));
        }));
  }

  List<Widget> autoDisconnect(BuildContext context) {
    final on = option2bool(kOptionAllowAutoDisconnect,
        bind.mainGetOptionSync(key: kOptionAllowAutoDisconnect));
    return [
      _OptionCheckBox(
          context, 'auto_disconnect_option_tip', kOptionAllowAutoDisconnect,
          update: (_) => setState(() {}), enabled: !locked),
      _QrdNumberField(
          label: 'Timeout in minutes',
          hint: '10',
          optionKey: kOptionAutoDisconnectTimeout,
          on: on,
          locked: locked),
    ];
  }
}

/// A number that belongs to a checkbox, saved with "Apply".
class _QrdNumberField extends StatefulWidget {
  final String label;
  final String hint;
  final String optionKey;

  /// The checkbox.
  final bool on;
  final bool locked;
  const _QrdNumberField(
      {required this.label,
      required this.hint,
      required this.optionKey,
      required this.on,
      required this.locked});

  @override
  State<_QrdNumberField> createState() => _QrdNumberFieldState();
}

class _QrdNumberFieldState extends State<_QrdNumberField> {
  String _read() => bind.mainGetOptionSync(key: widget.optionKey);
  late final _text = QrdOptionText(_read());

  @override
  void didUpdateWidget(_QrdNumberField old) {
    super.didUpdateWidget(old);
    if (!widget.on) _text.edited.value = false;
    _text.follow(_read());
  }

  @override
  void dispose() {
    _text.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final enabled =
        widget.on && !widget.locked && !isOptionFixed(widget.optionKey);
    return Offstage(
      offstage: !widget.on,
      child: _SubLabeledWidget(
        context,
        widget.label,
        Row(children: [
          SizedBox(
            width: 95,
            child: TextField(
              controller: _text.controller,
              enabled: enabled,
              onChanged: (_) => _text.edited.value = true,
              inputFormatters: [
                FilteringTextInputFormatter.allow(RegExp(
                    r'^([0-9]|[1-9]\d|[1-9]\d{2}|[1-9]\d{3}|[1-5]\d{4}|6[0-4]\d{3}|65[0-4]\d{2}|655[0-2]\d|6553[0-5])$')),
              ],
              decoration: InputDecoration(
                hintText: widget.hint,
                contentPadding:
                    const EdgeInsets.symmetric(vertical: 12, horizontal: 12),
              ),
            ).workaroundFreezeLinuxMint().marginOnly(right: 15),
          ),
          Obx(() {
            final apply = _text.edited.value && enabled;
            return ElevatedButton(
              onPressed: apply
                  ? () => _text.save((v) =>
                      bind.mainSetOption(key: widget.optionKey, value: v))
                  : null,
              child: Text(translate('Apply')),
            );
          }),
        ]),
        enabled: enabled,
      ),
    );
  }
}

/// The text of the privacy screen. Saved by Enter or a click elsewhere.
class _QrdNoticeField extends StatefulWidget {
  final bool enabled;
  const _QrdNoticeField({required this.enabled});

  @override
  State<_QrdNoticeField> createState() => _QrdNoticeFieldState();
}

class _QrdNoticeFieldState extends State<_QrdNoticeField> {
  static const _key = 'qrd-privacy-notice';
  final _text = QrdOptionText(bind.mainGetOptionSync(key: _key));

  @override
  void didUpdateWidget(_QrdNoticeField old) {
    super.didUpdateWidget(old);
    _text.follow(bind.mainGetOptionSync(key: _key));
  }

  @override
  void dispose() {
    _text.dispose();
    super.dispose();
  }

  void _save() {
    if (!_text.edited.value) return;
    _text.save((v) => bind.mainSetOption(key: _key, value: v.trim()));
  }

  @override
  Widget build(BuildContext context) => TextField(
        enabled: widget.enabled,
        controller: _text.controller,
        maxLines: 2,
        decoration: InputDecoration(
          isDense: true,
          labelText: translate('qrd_opt_notice_text'),
          hintText: translate('qrd_opt_notice_hint'),
        ),
        onChanged: (_) => _text.edited.value = true,
        onSubmitted: (_) => _save(),
        onTapOutside: (_) => _save(),
      );
}

class _Printer extends StatefulWidget {
  const _Printer({super.key});

  @override
  State<_Printer> createState() => __PrinterState();
}

class __PrinterState extends State<_Printer> {
  @override
  Widget build(BuildContext context) {
    final driverBundled = isPrinterDriverBundled();
    // `is-printer-installed` may fail, but it's rare case.
    // Add additional error message here if it's really needed.
    final isPrinterInstalled =
        bind.mainGetCommonSync(key: 'is-printer-installed') == 'true';
    return Column(children: [
      if (showOutgoingPrintJobs(
          driverBundled: driverBundled, printerInstalled: isPrinterInstalled))
        outgoing(context, driverBundled, isPrinterInstalled),
      incoming(context),
    ]);
  }

  Widget outgoing(
      BuildContext context, bool driverBundled, bool isPrinterInstalled) {
    final isSupportPrinterDriver =
        bind.mainGetCommonSync(key: 'is-support-printer-driver') == 'true';

    Widget tipOsNotSupported() {
      return Align(
        alignment: Alignment.topLeft,
        child: Text(translate('printer-os-requirement-tip')),
      ).marginOnly(left: _kCardLeftMargin);
    }

    Widget tipClientNotInstalled() {
      return Align(
        alignment: Alignment.topLeft,
        child:
            Text(translate('printer-requires-installed-{$appName}-client-tip')),
      ).marginOnly(left: _kCardLeftMargin);
    }

    Widget tipPrinterNotInstalled() {
      final failedMsg = ''.obs;
      platformFFI.registerEventHandler(
          'install-printer-res', 'install-printer-res', (evt) async {
        if (evt['success'] as bool) {
          setState(() {});
        } else {
          failedMsg.value = evt['msg'] as String;
        }
      }, replace: true);
      return Column(children: [
        Obx(
          () => failedMsg.value.isNotEmpty
              ? Offstage()
              : Align(
                  alignment: Alignment.topLeft,
                  child: Text(translate('printer-{$appName}-not-installed-tip'))
                      .marginOnly(bottom: 10.0),
                ),
        ),
        Obx(
          () => failedMsg.value.isEmpty
              ? Offstage()
              : Align(
                  alignment: Alignment.topLeft,
                  child: Text(failedMsg.value,
                          style: DefaultTextStyle.of(context)
                              .style
                              .copyWith(color: Colors.red))
                      .marginOnly(bottom: 10.0)),
        ),
        _Button('Install {$appName} Printer', () {
          failedMsg.value = '';
          bind.mainSetCommon(key: 'install-printer', value: '');
        })
      ]).marginOnly(left: _kCardLeftMargin, bottom: 2.0);
    }

    Widget tipReady() {
      return Align(
        alignment: Alignment.topLeft,
        child: Text(translate('printer-{$appName}-ready-tip')),
      ).marginOnly(left: _kCardLeftMargin);
    }

    final installed = bind.mainIsInstalled();
    final List<Widget> children = [];
    if (!isSupportPrinterDriver) {
      children.add(tipOsNotSupported());
    } else {
      children.addAll([
        if (!installed) tipClientNotInstalled(),
        if (installed && !isPrinterInstalled) tipPrinterNotInstalled(),
        if (installed && isPrinterInstalled) tipReady()
      ]);
    }
    return _Card(title: 'Outgoing Print Jobs', children: children);
  }

  Widget incoming(BuildContext context) {
    onRadioChanged(String value) async {
      await bind.mainSetLocalOption(
          key: kKeyPrinterIncomingJobAction, value: value);
      setState(() {});
    }

    PrinterOptions printerOptions = PrinterOptions.load();
    return _Card(title: 'Incoming Print Jobs', children: [
      _Radio(context,
          value: kValuePrinterIncomingJobDismiss,
          groupValue: printerOptions.action,
          label: 'Dismiss',
          onChanged: onRadioChanged),
      _Radio(context,
          value: kValuePrinterIncomingJobDefault,
          groupValue: printerOptions.action,
          label: 'use-the-default-printer-tip',
          onChanged: onRadioChanged),
      _Radio(context,
          value: kValuePrinterIncomingJobSelected,
          groupValue: printerOptions.action,
          label: 'use-the-selected-printer-tip',
          onChanged: onRadioChanged),
      if (printerOptions.printerNames.isNotEmpty)
        ComboBox(
          initialKey: printerOptions.printerName,
          keys: printerOptions.printerNames,
          values: printerOptions.printerNames,
          enabled: printerOptions.action == kValuePrinterIncomingJobSelected,
          onChanged: (value) async {
            await bind.mainSetLocalOption(
                key: kKeyPrinterSelected, value: value);
            setState(() {});
          },
        ).marginOnly(left: 10),
      _OptionCheckBox(
        context,
        'auto-print-tip',
        kKeyPrinterAllowAutoPrint,
        isServer: false,
        enabled: printerOptions.action != kValuePrinterIncomingJobDismiss,
      )
    ]);
  }
}

// ---------------------------------------------------------------------------
// QRDesk: "This Mac's virtual displays" (legacy virtual-display notes 8.2).
// Talks to the --server process through main_get_common("vdisplay-status") and
// main_get_common("vdisplay-cmd:<json>"), so no new bridge functions are needed.

class _MacVirtualDisplays extends StatefulWidget {
  const _MacVirtualDisplays({Key? key}) : super(key: key);

  @override
  State<_MacVirtualDisplays> createState() => _MacVirtualDisplaysState();
}

class _MacVirtualDisplaysState extends State<_MacVirtualDisplays> {
  Map<String, dynamic>? _status;
  // Why vdisplay-status failed ("" = no answer), null when it answered.
  String? _unavailable;
  String _error = '';
  bool _busy = false;
  Timer? _timer;

  @override
  void initState() {
    super.initState();
    _refresh();
    _timer = Timer.periodic(const Duration(seconds: 2), (_) => _refresh());
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  Future<void> _refresh() async {
    if (_busy) return;
    final s = await bind.mainGetCommon(key: 'vdisplay-status');
    if (!mounted) return;
    if (s.startsWith('ERR:') || s.isEmpty) {
      // Keep the card and say why (with a retry), instead of hiding it.
      setState(() {
        _status = null;
        _unavailable = s.startsWith('ERR:') ? s.substring(4) : '';
      });
      // if (s.isNotEmpty) debugPrint('vdisplay-status: $s'); // field-test only
      return;
    }
    _unavailable = null;
    try {
      setState(() => _status = json.decode(s) as Map<String, dynamic>);
    } catch (_) {}
  }

  Future<void> _cmd(Map<String, dynamic> c) async {
    setState(() {
      _busy = true;
      _error = '';
    });
    final r = await bind.mainGetCommon(key: 'vdisplay-cmd:${json.encode(c)}');
    if (!mounted) return;
    setState(() {
      _busy = false;
      if (r.startsWith('ERR:')) _error = translate(r.substring(4));
    });
    await _refresh();
  }

  @override
  Widget build(BuildContext context) {
    final st = _status;
    if (st == null && _unavailable != null && isMacOS) {
      return _Card(title: 'mac_vd_title', children: [
        Text('${translate('mac_vd_service_unavailable')}: ${translate(_unavailable!.contains('does not support') ? 'mac_vd_reason_old_server' : 'mac_vd_reason_no_service')}',
                style: const TextStyle(color: Colors.orange))
            .marginOnly(left: _kContentHMargin),
        Align(
          alignment: Alignment.centerLeft,
          child: OutlinedButton(
              onPressed: _refresh, child: Text(translate('qrd_retry'))),
        ).marginOnly(left: _kContentHMargin, top: 6),
      ]);
    }
    if (st == null) return Offstage();
    if (st['supported'] != true) {
      return _Card(title: 'mac_vd_title', children: [
        Text('${translate('mac_vd_unsupported')}: ${st['reason'] ?? ''}',
                style: const TextStyle(color: Colors.grey))
            .marginOnly(left: _kContentHMargin),
      ]);
    }
    final opts = (st['options'] ?? {}) as Map;
    final slots = List<Map<String, dynamic>>.from(
        (st['slots'] ?? []).map((e) => Map<String, dynamic>.from(e)));
    final maxSlots = (st['max_slots'] ?? 4) as int;

    Widget check(String label, String key, bool value) => Row(children: [
          Checkbox(
              value: value,
              onChanged: _busy
                  ? null
                  : (v) => _cmd({
                        'cmd': 'opt',
                        'key': key,
                        'value': (v ?? false) ? 'on' : 'off'
                      })),
          Expanded(child: Text(translate(label))),
        ]).marginOnly(left: _kCheckBoxLeftMargin);

    final keep = (opts['keep'] ?? 30) as int;
    final keepItems = <int, String>{
      0: translate('mac_vd_keep_now'),
      30: translate('mac_vd_keep_30s'),
      300: translate('mac_vd_keep_5m'),
      -1: translate('mac_vd_keep_never'),
    };
    if (!keepItems.containsKey(keep)) keepItems[keep] = '$keep s';

    return _Card(title: 'mac_vd_title', children: [
      check('mac_vd_opt_headless', 'headless', opts['headless'] == true),
      check('mac_vd_opt_allow_remote', 'allow-remote',
          opts['allow_remote'] == true),
      check('mac_vd_opt_hidpi', 'hidpi', opts['hidpi'] == true),
      Row(children: [
        Text(translate('mac_vd_opt_keep')),
        const SizedBox(width: 12),
        DropdownButton<int>(
          value: keep,
          items: keepItems.entries
              .map((e) => DropdownMenuItem(value: e.key, child: Text(e.value)))
              .toList(),
          onChanged: _busy
              ? null
              : (v) => _cmd({'cmd': 'opt', 'key': 'keep', 'value': '$v'}),
        ),
      ]).marginOnly(left: _kContentHMargin),
      const Divider(),
      if (slots.isEmpty)
        Text(translate('mac_vd_none'),
                style: const TextStyle(color: Colors.grey))
            .marginOnly(left: _kContentHMargin),
      ...slots.map((s) => _slotRow(context, s)),
      Row(children: [
        ElevatedButton.icon(
          icon: const Icon(Icons.add, size: 16),
          label: Text(translate('mac_vd_new')),
          onPressed: _busy || slots.length >= maxSlots
              ? null
              : () => _edit(context, null),
        ),
        const SizedBox(width: 12),
        if (_busy)
          const SizedBox(
              width: 16,
              height: 16,
              child: CircularProgressIndicator(strokeWidth: 2)),
        Expanded(
            child: Text(_error,
                style: const TextStyle(color: Colors.red),
                overflow: TextOverflow.ellipsis)),
      ]).marginOnly(left: _kContentHMargin, top: 6),
    ]);
  }

  Widget _slotRow(BuildContext context, Map<String, dynamic> s) {
    final active = s['active'] == true;
    final persistent = s['persistent'] == true;
    final slot = s['slot'];
    var sub = '${s['label'] ?? ''}';
    if (persistent) sub += ' · ${translate('Persistent')}';
    if (s['follow'] == true) sub += ' · ${translate('mac_vd_follow_short')}';
    return Row(children: [
      Icon(Icons.circle,
              size: 10, color: active ? Colors.green : Colors.grey.shade400)
          .marginOnly(right: 8),
      Expanded(
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text('$slot. ${s['name'] ?? ''}', overflow: TextOverflow.ellipsis),
          Text(sub, style: const TextStyle(fontSize: 12, color: Colors.grey)),
        ]),
      ),
      Tooltip(
        message: persistent && active
            ? translate('mac_vd_persistent_tip')
            : (active
                ? translate('mac_vd_turn_off')
                : translate('mac_vd_turn_on')),
        child: Switch(
          value: active,
          onChanged: _busy || (persistent && active)
              ? null
              : (v) => _cmd({'cmd': v ? 'on' : 'off', 'slot': slot}),
        ),
      ),
      IconButton(
          icon: const Icon(Icons.edit, size: 18),
          tooltip: translate('Edit'),
          onPressed: _busy ? null : () => _edit(context, s)),
      IconButton(
          icon: const Icon(Icons.delete_outline, size: 18),
          tooltip: translate('Delete'),
          onPressed: _busy ? null : () => _delete(context, s)),
    ]).marginOnly(left: _kContentHMargin);
  }

  Future<void> _delete(BuildContext context, Map<String, dynamic> s) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(translate('Delete')),
        content: Text(s['active'] == true
            ? translate('mac_vd_delete_active_tip')
            : translate('mac_vd_delete_tip')),
        actions: [
          TextButton(
              onPressed: () => Navigator.pop(ctx, false),
              child: Text(translate('Cancel'))),
          TextButton(
              onPressed: () => Navigator.pop(ctx, true),
              child: Text(translate('Delete'))),
        ],
      ),
    );
    if (ok == true) await _cmd({'cmd': 'rm', 'slot': s['slot']});
  }

  static const _presets = <List<int>>[
    [1280, 720],
    [1440, 900],
    [1680, 1050],
    [1920, 1080],
    [1920, 1200],
    [2560, 1440],
    [2560, 1600],
    [3840, 2160],
  ];

  Future<void> _edit(BuildContext context, Map<String, dynamic>? s) async {
    final name = TextEditingController(text: s?['name'] ?? '');
    final cw = TextEditingController(text: '${s?['w'] ?? 1920}');
    final ch = TextEditingController(text: '${s?['h'] ?? 1080}');
    var hidpi = s?['hidpi'] ?? true;
    var refresh = s?['refresh'] ?? 60;
    var persistent = s?['persistent'] ?? false;
    var follow = s?['follow'] ?? false;
    String preset() {
      final k = '${cw.text}x${ch.text}';
      return _presets.any((p) => '${p[0]}x${p[1]}' == k) ? k : 'custom';
    }

    var sel = preset();
    String err = '';
    final res = await showDialog<Map<String, dynamic>>(
      context: context,
      builder: (ctx) => StatefulBuilder(builder: (ctx, setS) {
        final w = int.tryParse(cw.text) ?? 0;
        final h = int.tryParse(ch.text) ?? 0;
        final hidpiAllowed = w * 2 <= 6144 && h * 2 <= 3840;
        return AlertDialog(
          title: Text(translate(s == null ? 'mac_vd_new' : 'mac_vd_edit')),
          content: SizedBox(
            width: 420,
            child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  TextField(
                      controller: name,
                      decoration:
                          InputDecoration(labelText: translate('mac_vd_name'))),
                  const SizedBox(height: 12),
                  Row(children: [
                    Text(translate('Resolution')),
                    const SizedBox(width: 12),
                    DropdownButton<String>(
                      value: sel,
                      items: [
                        ..._presets.map((p) => DropdownMenuItem(
                            value: '${p[0]}x${p[1]}',
                            child: Text('${p[0]}×${p[1]}'))),
                        DropdownMenuItem(
                            value: 'custom',
                            child: Text(translate('resolution_custom_tip'))),
                      ],
                      onChanged: (v) => setS(() {
                        sel = v ?? 'custom';
                        if (sel != 'custom') {
                          final p = sel.split('x');
                          cw.text = p[0];
                          ch.text = p[1];
                        }
                      }),
                    ),
                  ]),
                  Row(children: [
                    SizedBox(
                        width: 90,
                        child: TextField(
                            controller: cw,
                            enabled: sel == 'custom',
                            keyboardType: TextInputType.number,
                            onChanged: (_) => setS(() {}))),
                    const Text('  ×  '),
                    SizedBox(
                        width: 90,
                        child: TextField(
                            controller: ch,
                            enabled: sel == 'custom',
                            keyboardType: TextInputType.number,
                            onChanged: (_) => setS(() {}))),
                  ]),
                  CheckboxListTile(
                    contentPadding: EdgeInsets.zero,
                    value: hidpi && hidpiAllowed,
                    onChanged: hidpiAllowed
                        ? (v) => setS(() => hidpi = v ?? false)
                        : null,
                    title: Text(translate('mac_vd_hidpi_label')),
                  ),
                  Row(children: [
                    Text(translate('mac_vd_refresh')),
                    const SizedBox(width: 12),
                    DropdownButton<int>(
                        value: refresh == 30 ? 30 : 60,
                        items: const [
                          DropdownMenuItem(value: 30, child: Text('30 Hz')),
                          DropdownMenuItem(value: 60, child: Text('60 Hz')),
                        ],
                        onChanged: (v) => setS(() => refresh = v ?? 60)),
                  ]),
                  CheckboxListTile(
                    contentPadding: EdgeInsets.zero,
                    value: persistent,
                    onChanged: (v) => setS(() => persistent = v ?? false),
                    title: Text(translate('mac_vd_persistent_label')),
                  ),
                  CheckboxListTile(
                    contentPadding: EdgeInsets.zero,
                    value: follow,
                    onChanged: (v) => setS(() => follow = v ?? false),
                    title: Text(translate('mac_vd_follow_label')),
                  ),
                  if (err.isNotEmpty)
                    Text(err, style: const TextStyle(color: Colors.red)),
                ]),
          ),
          actions: [
            TextButton(
                onPressed: () => Navigator.pop(ctx),
                child: Text(translate('Cancel'))),
            TextButton(
              onPressed: () {
                if (w < 640 || h < 480 || w > 6144 || h > 3840) {
                  setS(() => err = translate('mac_vd_bad_res'));
                  return;
                }
                Navigator.pop(ctx, {
                  'name': name.text.trim(),
                  'w': w,
                  'h': h,
                  'hidpi': hidpi && hidpiAllowed,
                  'refresh': refresh,
                  'persistent': persistent,
                  'follow': follow,
                });
              },
              child: Text(translate('Save')),
            ),
          ],
        );
      }),
    );
    if (res == null) return;
    if (s == null) {
      await _cmd({'cmd': 'add', ...res});
    } else {
      await _cmd({'cmd': 'set', 'slot': s['slot'], ...res});
    }
  }
}
