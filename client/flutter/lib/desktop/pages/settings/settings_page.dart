// The desktop settings page, split by tab.
library settings_page;

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/common/qrd/qrd_diagpack.dart';
import 'package:flutter_hbb/common/qrd/qrd_app_lock.dart';
import 'package:flutter_hbb/common/qrd/qrd_option_watch.dart';
import 'package:flutter_hbb/common/qrd/qrd_power.dart';
import 'package:flutter_hbb/common/qrd/qrd_stay_awake.dart';
import 'package:flutter_hbb/common/widgets/qrd_websocket_notice.dart';
import 'package:flutter_hbb/common/widgets/audio_input.dart';
import 'package:flutter_hbb/common/widgets/setting_widgets.dart';
import 'package:flutter_hbb/common/widgets/qrd_features.dart';
import 'package:flutter_hbb/common/widgets/qrd_agent.dart';
import 'package:flutter_hbb/common/widgets/qrd_change_password.dart';
import 'package:flutter_hbb/common/widgets/qrd_key_pending.dart';
import 'package:flutter_hbb/common/widgets/qrd_lan.dart';
import 'package:flutter_hbb/common/widgets/qrd_server_setup.dart';
import 'package:flutter_hbb/consts.dart';
import 'package:flutter_hbb/desktop/pages/desktop_home_page.dart';
import 'package:flutter_hbb/desktop/pages/desktop_tab_page.dart';
import 'package:flutter_hbb/desktop/widgets/remote_toolbar.dart';
import 'package:flutter_hbb/mobile/widgets/dialog.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:flutter_hbb/models/printer_model.dart';
import 'package:flutter_hbb/models/server_model.dart';
import 'package:flutter_hbb/models/state_model.dart';
import 'package:flutter_hbb/models/user_model.dart';
import 'package:get/get.dart';
import 'package:provider/provider.dart';
import 'package:url_launcher/url_launcher.dart';
import 'package:url_launcher/url_launcher_string.dart';

import 'package:flutter_hbb/common/widgets/dialog.dart';
import 'package:flutter_hbb/common/widgets/login.dart';

part 'components.dart';
part 'general_tab.dart';
part 'host_tab.dart';
part 'control_tab.dart';
part 'network_tab.dart';
part 'account_tab.dart';
part 'update_tab.dart';
part 'about_tab.dart';
part 'lan_settings.dart';
part 'qrd_power_tile.dart';
part 'qrd_stay_awake_tile.dart';

const double _kTabWidth = 200;
const double _kTabHeight = 42;
const double _kCardFixedWidth = 540;
const double _kCardLeftMargin = 15;
const double _kContentHMargin = 15;
const double _kContentHSubMargin = _kContentHMargin + 33;
const double _kCheckBoxLeftMargin = 10;
const double _kRadioLeftMargin = 10;
const double _kListViewBottomMargin = 15;
const double _kTitleFontSize = 20;
const double _kContentFontSize = 15;
const Color _accentColor = MyTheme.accent;
const String _kSettingPageControllerTag = 'settingPageController';
const String _kSettingPageTabKeyTag = 'settingPageTabKey';

final _optionWatch = QrdOptionWatch(() => bind.mainGetOptionsSync());

/// Shows a tab anew when an option was changed elsewhere. Text fields on it
/// must keep their text in a state (`QrdOptionText`).
///
/// 别处改了选项时重新显示本页签。其中的输入框必须把文字存放在 State 里
/// （`QrdOptionText`）。
mixin _FollowsOptions<T extends StatefulWidget> on State<T> {
  void _optionsChanged() {
    if (mounted) setState(() {});
  }

  @override
  void initState() {
    super.initState();
    if (!isWeb) _optionWatch.addListener(_optionsChanged);
  }

  @override
  void dispose() {
    if (!isWeb) _optionWatch.removeListener(_optionsChanged);
    super.dispose();
  }
}

class _TabInfo {
  late final SettingsTabKey key;
  late final String label;
  late final IconData unselected;
  late final IconData selected;
  _TabInfo(this.key, this.label, this.unselected, this.selected);
}

/// The settings tabs, in display order: General, This device (incoming),
/// Remote control (outgoing), Network, Account & security, Updates, About.
/// Option keys did not change, only where they are shown.
enum SettingsTabKey {
  general,
  host,
  control,
  network,
  account,
  update,
  about,
}

/// The desktop settings page, opened as its own tab of the main window.
/// [tabKeys] lists the tabs this build and configuration show.
class DesktopSettingPage extends StatefulWidget {
  final SettingsTabKey initialTabkey;
  static final List<SettingsTabKey> tabKeys = [
    SettingsTabKey.general,
    if (!isWeb &&
        !bind.isOutgoingOnly() &&
        !bind.isDisableSettings() &&
        bind.mainGetBuildinOption(key: kOptionHideSecuritySetting) != 'Y')
      SettingsTabKey.host,
    if (!bind.isIncomingOnly()) SettingsTabKey.control,
    if (!bind.isDisableSettings() &&
        bind.mainGetBuildinOption(key: kOptionHideNetworkSetting) != 'Y')
      SettingsTabKey.network,
    if (!bind.isDisableAccount() || !isWeb) SettingsTabKey.account,
    if (isDesktop) SettingsTabKey.update,
    SettingsTabKey.about,
  ];

  DesktopSettingPage({Key? key, required this.initialTabkey}) : super(key: key);

  @override
  State<DesktopSettingPage> createState() =>
      _DesktopSettingPageState(initialTabkey);

  static void switch2page(SettingsTabKey page) {
    try {
      int index = tabKeys.indexOf(page);
      if (index == -1) {
        return;
      }
      if (Get.isRegistered<PageController>(tag: _kSettingPageControllerTag)) {
        DesktopTabPage.onAddSetting(initialPage: page);
        PageController controller =
            Get.find<PageController>(tag: _kSettingPageControllerTag);
        Rx<SettingsTabKey> selected =
            Get.find<Rx<SettingsTabKey>>(tag: _kSettingPageTabKeyTag);
        selected.value = page;
        controller.jumpToPage(index);
      } else {
        DesktopTabPage.onAddSetting(initialPage: page);
      }
    } catch (e) {
      debugPrintStack(label: '$e');
    }
  }
}

class _DesktopSettingPageState extends State<DesktopSettingPage>
    with
        TickerProviderStateMixin,
        AutomaticKeepAliveClientMixin,
        WidgetsBindingObserver {
  late PageController controller;
  late Rx<SettingsTabKey> selectedTab;

  @override
  bool get wantKeepAlive => true;

  final RxBool _block = false.obs;
  final RxBool _canBeBlocked = false.obs;
  Timer? _videoConnTimer;

  _DesktopSettingPageState(SettingsTabKey initialTabkey) {
    var initialIndex = DesktopSettingPage.tabKeys.indexOf(initialTabkey);
    if (initialIndex == -1) {
      initialIndex = 0;
    }
    selectedTab = DesktopSettingPage.tabKeys[initialIndex].obs;
    Get.put<Rx<SettingsTabKey>>(selectedTab, tag: _kSettingPageTabKeyTag);
    controller = PageController(initialPage: initialIndex);
    Get.put<PageController>(controller, tag: _kSettingPageControllerTag);
    controller.addListener(() {
      if (controller.page != null) {
        int page = controller.page!.toInt();
        if (page < DesktopSettingPage.tabKeys.length) {
          selectedTab.value = DesktopSettingPage.tabKeys[page];
        }
      }
    });
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    super.didChangeAppLifecycleState(state);
    if (state == AppLifecycleState.resumed) {
      shouldBeBlocked(_block, canBeBlocked);
    }
  }

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _videoConnTimer =
        periodic_immediate(Duration(milliseconds: 1000), () async {
      if (!mounted) {
        return;
      }
      _canBeBlocked.value = await canBeBlocked();
    });
  }

  @override
  void dispose() {
    super.dispose();
    Get.delete<PageController>(tag: _kSettingPageControllerTag);
    Get.delete<RxInt>(tag: _kSettingPageTabKeyTag);
    WidgetsBinding.instance.removeObserver(this);
    _videoConnTimer?.cancel();
  }

  List<_TabInfo> _settingTabs() {
    _TabInfo info(SettingsTabKey tab) {
      switch (tab) {
        case SettingsTabKey.general:
          return _TabInfo(
              tab, 'General', Icons.settings_outlined, Icons.settings);
        case SettingsTabKey.host:
          return _TabInfo(tab, 'qrd_settings_host', Icons.screen_share_outlined,
              Icons.screen_share);
        case SettingsTabKey.control:
          return _TabInfo(tab, 'qrd_settings_control',
              Icons.desktop_windows_outlined, Icons.desktop_windows);
        case SettingsTabKey.network:
          return _TabInfo(tab, 'Network', Icons.link_outlined, Icons.link);
        case SettingsTabKey.account:
          return _TabInfo(tab, 'qrd_settings_account',
              Icons.verified_user_outlined, Icons.verified_user);
        case SettingsTabKey.update:
          return _TabInfo(tab, 'qrd_settings_update',
              Icons.system_update_alt_outlined, Icons.system_update_alt);
        case SettingsTabKey.about:
          return _TabInfo(tab, 'About', Icons.info_outline, Icons.info);
      }
    }

    return DesktopSettingPage.tabKeys.map(info).toList();
  }

  List<Widget> _children() {
    Widget page(SettingsTabKey tab) {
      switch (tab) {
        case SettingsTabKey.general:
          return const _General();
        case SettingsTabKey.host:
          return const _Host();
        case SettingsTabKey.control:
          return const _Control();
        case SettingsTabKey.network:
          return const _Network();
        case SettingsTabKey.account:
          return const _Account();
        case SettingsTabKey.update:
          return const _Update();
        case SettingsTabKey.about:
          return const _About();
      }
    }

    return DesktopSettingPage.tabKeys.map(page).toList();
  }

  Widget _buildBlock({required List<Widget> children}) {
    // check both mouseMoveTime and videoConnCount
    return Obx(() {
      final videoConnBlock =
          _canBeBlocked.value && stateGlobal.videoConnCount > 0;
      return Stack(children: [
        buildRemoteBlock(
          block: _block,
          mask: false,
          use: canBeBlocked,
          child: preventMouseKeyBuilder(
            child: Row(children: children),
            block: videoConnBlock,
          ),
        ),
        if (videoConnBlock)
          Container(
            color: Colors.black.withOpacity(0.5),
          )
      ]);
    });
  }

  @override
  Widget build(BuildContext context) {
    super.build(context);
    return Scaffold(
      backgroundColor: Theme.of(context).colorScheme.background,
      body: _buildBlock(
        children: <Widget>[
          SizedBox(
            width: _kTabWidth,
            child: Column(
              children: [
                _header(context),
                Flexible(child: _listView(tabs: _settingTabs())),
              ],
            ),
          ),
          const VerticalDivider(width: 1),
          Expanded(
            child: Container(
              color: Theme.of(context).scaffoldBackgroundColor,
              child: PageView(
                controller: controller,
                physics: NeverScrollableScrollPhysics(),
                children: _children(),
              ),
            ),
          )
        ],
      ),
    );
  }

  Widget _header(BuildContext context) {
    final settingsText = Text(
      translate('Settings'),
      textAlign: TextAlign.left,
      style: const TextStyle(
        color: _accentColor,
        fontSize: _kTitleFontSize,
        fontWeight: FontWeight.w400,
      ),
    );
    return Row(
      children: [
        if (isWeb)
          IconButton(
            onPressed: () {
              if (Navigator.canPop(context)) {
                Navigator.pop(context);
              }
            },
            icon: Icon(Icons.arrow_back),
          ).marginOnly(left: 5),
        if (isWeb)
          SizedBox(
            height: 62,
            child: Align(
              alignment: Alignment.center,
              child: settingsText,
            ),
          ).marginOnly(left: 20),
        if (!isWeb)
          SizedBox(
            height: 62,
            child: settingsText,
          ).marginOnly(left: 20, top: 10),
        const Spacer(),
      ],
    );
  }

  Widget _listView({required List<_TabInfo> tabs}) {
    final scrollController = ScrollController();
    return ListView(
      controller: scrollController,
      children: tabs.map((tab) => _listItem(tab: tab)).toList(),
    );
  }

  Widget _listItem({required _TabInfo tab}) {
    return Obx(() {
      bool selected = tab.key == selectedTab.value;
      return SizedBox(
        width: _kTabWidth,
        height: _kTabHeight,
        child: InkWell(
          onTap: () {
            if (selectedTab.value != tab.key) {
              int index = DesktopSettingPage.tabKeys.indexOf(tab.key);
              if (index == -1) {
                return;
              }
              controller.jumpToPage(index);
            }
            selectedTab.value = tab.key;
          },
          child: Row(children: [
            Container(
              width: 4,
              height: _kTabHeight * 0.7,
              color: selected ? _accentColor : null,
            ),
            Icon(
              selected ? tab.selected : tab.unselected,
              color: selected ? _accentColor : null,
              size: 20,
            ).marginOnly(left: 13, right: 10),
            Text(
              translate(tab.label),
              style: TextStyle(
                  color: selected ? _accentColor : null,
                  fontWeight: FontWeight.w400,
                  fontSize: _kContentFontSize),
            ),
          ]),
        ),
      );
    });
  }
}
