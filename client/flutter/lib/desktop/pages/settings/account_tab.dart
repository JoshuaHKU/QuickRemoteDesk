part of 'settings_page.dart';

class _Account extends StatefulWidget {
  const _Account({Key? key}) : super(key: key);

  @override
  State<_Account> createState() => _AccountState();
}

class _AccountState extends State<_Account> with _FollowsOptions {
  // 2FA, the Telegram bot and the PIN guard the settings themselves, so they
  // stay behind the same unlock as "This device" (moved here from Security).
  bool locked = !isWeb && bind.mainIsInstalled();

  @override
  Widget build(BuildContext context) {
    final scrollController = ScrollController();
    return ListView(
      controller: scrollController,
      children: [
        // Doc 72 §6.4: here one signs in to release this device's new key.
        if (isDesktop && !bind.isOutgoingOnly())
          const QrdKeyPendingBanner(onReleased: UserModel.bindAgain)
              .marginOnly(left: _kCardLeftMargin, right: _kCardLeftMargin),
        // Doc 30 (b50): no account without a server.
        if (!bind.isDisableAccount() && !qrdLanMode.value)
          _Card(
              title: 'Account',
              children: [accountAction(), changePasswordAction(), useInfo()]),
        // legacy 1.6.0: needs legacy server 1.6.0 and a signed-in account.
        Obx(() => Offstage(
              offstage: gFFI.userModel.userName.value.isEmpty,
              child: _Card(title: 'qrd_records_and_alerts', children: [
                _Button('qrd_access_records', () => showAccessRecordsDialog()),
                _Button('qrd_notify_settings', showNotifySettingsDialog),
                _Button('qrd_blacklist', showBlacklistDialog),
              ]),
            )),
        // Per-user, so not behind the admin unlock below.
        if (isDesktop) const _AppLockCard(),
        if (!isWeb) ...[
          _lock(locked, 'Unlock Security Settings', () {
            locked = false;
            setState(() => {});
          }),
          preventMouseKeyBuilder(
            block: locked,
            child: _Card(title: 'qrd_settings_signin_security', children: [
              tfa(),
              if (bind.mainIsInstalled() && !isUnlockPinDisabled()) unlockPin(),
            ]),
          ),
        ],
      ],
    ).marginOnly(bottom: _kListViewBottomMargin);
  }

  Widget tfa() {
    bool enabled = !locked;
    // Simple temp wrapper for PR check
    tmpWrapper() {
      RxBool has2fa = bind.mainHasValid2FaSync().obs;
      RxBool hasBot = bind.mainHasValidBotSync().obs;
      update() async {
        has2fa.value = bind.mainHasValid2FaSync();
        setState(() {});
      }

      onChanged(bool? checked) async {
        if (checked == false) {
          CommonConfirmDialog(
              gFFI.dialogManager, translate('cancel-2fa-confirm-tip'), () {
            change2fa(callback: update);
          });
        } else {
          change2fa(callback: update);
        }
      }

      final tfa = GestureDetector(
        child: InkWell(
          child: Obx(() => Row(
                children: [
                  Checkbox(
                          value: has2fa.value,
                          onChanged: enabled ? onChanged : null)
                      .marginOnly(right: 5),
                  Expanded(
                      child: Text(
                    translate('enable-2fa-title'),
                    style:
                        TextStyle(color: disabledTextColor(context, enabled)),
                  ))
                ],
              )),
        ),
        onTap: () {
          onChanged(!has2fa.value);
        },
      ).marginOnly(left: _kCheckBoxLeftMargin);
      if (!has2fa.value) {
        return tfa;
      }
      updateBot() async {
        hasBot.value = bind.mainHasValidBotSync();
        setState(() {});
      }

      onChangedBot(bool? checked) async {
        if (checked == false) {
          CommonConfirmDialog(
              gFFI.dialogManager, translate('cancel-bot-confirm-tip'), () {
            changeBot(callback: updateBot);
          });
        } else {
          changeBot(callback: updateBot);
        }
      }

      final bot = GestureDetector(
        child: Tooltip(
          waitDuration: Duration(milliseconds: 300),
          message: translate("enable-bot-tip"),
          child: InkWell(
              child: Obx(() => Row(
                    children: [
                      Checkbox(
                              value: hasBot.value,
                              onChanged: enabled ? onChangedBot : null)
                          .marginOnly(right: 5),
                      Expanded(
                          child: Text(
                        translate('Telegram bot'),
                        style: TextStyle(
                            color: disabledTextColor(context, enabled)),
                      ))
                    ],
                  ))),
        ),
        onTap: () {
          onChangedBot(!hasBot.value);
        },
      ).marginOnly(left: _kCheckBoxLeftMargin + 30);

      final trust = Row(
        children: [
          Flexible(
            child: Tooltip(
              waitDuration: Duration(milliseconds: 300),
              message: translate("enable-trusted-devices-tip"),
              child: _OptionCheckBox(context, "Enable trusted devices",
                  kOptionEnableTrustedDevices,
                  enabled: !locked, update: (v) {
                setState(() {});
              }),
            ),
          ),
          if (mainGetBoolOptionSync(kOptionEnableTrustedDevices))
            ElevatedButton(
                onPressed: locked
                    ? null
                    : () {
                        manageTrustedDeviceDialog();
                      },
                child: Text(translate('Manage trusted devices')))
        ],
      ).marginOnly(left: 30);

      return Column(
        children: [tfa, bot, trust],
      );
    }

    return tmpWrapper();
  }

  Widget unlockPin() {
    bool enabled = !locked;
    RxString unlockPin = bind.mainGetUnlockPin().obs;
    update() async {
      unlockPin.value = bind.mainGetUnlockPin();
    }

    onChanged(bool? checked) async {
      changeUnlockPinDialog(unlockPin.value, update);
    }

    final isOptFixed = isOptionFixed(kOptionWhitelist);
    return GestureDetector(
      child: Obx(() => Row(
            children: [
              Checkbox(
                      value: unlockPin.isNotEmpty,
                      onChanged: enabled && !isOptFixed ? onChanged : null)
                  .marginOnly(right: 5),
              Expanded(
                  child: Text(
                translate('Unlock with PIN'),
                style: TextStyle(color: disabledTextColor(context, enabled)),
              ))
            ],
          )),
      onTap: enabled
          ? () {
              onChanged(!unlockPin.isNotEmpty);
            }
          : null,
    ).marginOnly(left: _kCheckBoxLeftMargin);
  }

  Widget accountAction() {
    return Obx(() => _Button(
        gFFI.userModel.userName.value.isEmpty
            ? 'Login'
            : '${translate('Logout')} (${gFFI.userModel.accountLabelWithHandle})',
        () => {
              gFFI.userModel.userName.value.isEmpty
                  ? loginDialog()
                  : logOutConfirmDialog()
            }));
  }

  /// b31: only for a signed-in user; needs the server's `/api/password`.
  Widget changePasswordAction() {
    return Obx(() => Offstage(
          offstage: gFFI.userModel.userName.value.isEmpty,
          child: _Button('qrd_change_password', showChangePasswordDialog),
        ));
  }

  Widget useInfo() {
    return Obx(() => Offstage(
          offstage: gFFI.userModel.userName.value.isEmpty,
          child: Container(
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: Theme.of(context).colorScheme.surfaceContainerHighest,
              borderRadius: BorderRadius.circular(10),
            ),
            child: Builder(builder: (context) {
              final avatarWidget = _buildUserAvatar();
              return Row(
                children: [
                  if (avatarWidget != null) avatarWidget,
                  const SizedBox(width: 12),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          gFFI.userModel.displayNameOrUserName,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(
                            fontSize: 16,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                        const SizedBox(height: 2),
                        SelectionArea(
                          child: Text(
                            '@${gFFI.userModel.userName.value}',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              fontSize: 13,
                              color:
                                  Theme.of(context).textTheme.bodySmall?.color,
                            ),
                          ),
                        ),
                      ],
                    ),
                  ),
                ],
              );
            }),
          ),
        )).marginOnly(left: 18, top: 16);
  }

  Widget? _buildUserAvatar() {
    // Resolve relative avatar path at display time
    final avatar =
        bind.mainResolveAvatarUrl(avatar: gFFI.userModel.avatar.value);
    return buildAvatarWidget(
      avatar: avatar,
      size: 44,
    );
  }
}

/// 进入密码 (app password). Turning it off or changing it needs the current
/// password; Rust enforces that and the lockout.
class _AppLockCard extends StatefulWidget {
  const _AppLockCard();

  @override
  State<_AppLockCard> createState() => _AppLockCardState();
}

class _AppLockCardState extends State<_AppLockCard> {
  bool _enabled = bind.mainAppLockEnabled();

  void _reload() {
    if (mounted) setState(() => _enabled = bind.mainAppLockEnabled());
  }

  void _toggle() {
    if (_enabled) {
      showQrdAppLockDisableDialog(onDone: _reload);
    } else {
      showQrdAppLockSetDialog(enabled: false, onDone: _reload);
    }
  }

  @override
  Widget build(BuildContext context) {
    return _Card(title: 'qrd_app_lock_title', children: [
      GestureDetector(
        onTap: _toggle,
        child: Row(children: [
          Checkbox(value: _enabled, onChanged: (_) => _toggle())
              .marginOnly(right: 5),
          Expanded(child: Text(translate('qrd_app_lock_enable'))),
        ]),
      ).marginOnly(left: _kCheckBoxLeftMargin),
      if (_enabled)
        _Button('qrd_app_lock_change',
            () => showQrdAppLockSetDialog(enabled: true, onDone: _reload)),
      Text(translate('qrd_app_lock_note'),
              style:
                  TextStyle(fontSize: 12, color: Theme.of(context).hintColor))
          .marginOnly(left: _kContentHMargin, top: 4),
    ]);
  }
}
