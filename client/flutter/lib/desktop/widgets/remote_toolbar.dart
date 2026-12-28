// One file per menu under remote_toolbar/.
library remote_toolbar;

import 'dart:convert';
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_hbb/common/widgets/audio_input.dart';
import 'package:flutter_hbb/common/widgets/dialog.dart';
import 'package:flutter_hbb/common/widgets/toolbar.dart';
import 'package:flutter_hbb/common/widgets/overlay.dart' show QrdQualityDot;
import 'package:flutter_hbb/common/qrd_quality.dart';
import 'package:flutter_hbb/common/qrd_resolution_steps.dart';
import 'package:flutter_hbb/common/widgets/qrd_diag_panel.dart';
import 'package:flutter_hbb/common/widgets/qrd_features.dart'
    show qrdPeerUpdateOffer, showDeviceUpdateDialog;
import 'package:flutter_hbb/common/widgets/qrd_multi_display.dart';
import 'package:flutter_hbb/common/widgets/qrd_resolution_slider.dart';
import 'package:flutter_hbb/common/widgets/qrd_view_only.dart';
import 'package:flutter_hbb/models/chat_model.dart';
import 'package:flutter_hbb/models/state_model.dart';
import 'package:flutter_hbb/consts.dart';
import 'package:flutter_hbb/utils/multi_window_manager.dart';
import 'package:flutter_hbb/utils/platform_channel.dart';
import 'package:flutter_svg/flutter_svg.dart';
import 'package:get/get.dart';
import 'package:provider/provider.dart';
import 'package:debounce_throttle/debounce_throttle.dart';
import 'package:desktop_multi_window/desktop_multi_window.dart';
import 'package:window_size/window_size.dart' as window_size;

import '../../common.dart';
import '../../models/model.dart';
import '../../models/platform_model.dart';
import '../../common/shared_state.dart';
import './popup_menu.dart';
import './kb_layout_type_chooser.dart';
import 'package:flutter_hbb/utils/scale.dart';
import 'package:flutter_hbb/common/widgets/custom_scale_base.dart';

part 'remote_toolbar/docking.dart';
part 'remote_toolbar/toolbar.dart';
part 'remote_toolbar/monitor_menu.dart';
part 'remote_toolbar/control_menu.dart';
part 'remote_toolbar/quality_menu.dart';
part 'remote_toolbar/display_menu.dart';
part 'remote_toolbar/keyboard_menu.dart';
part 'remote_toolbar/chat_menu.dart';
part 'remote_toolbar/menu_buttons.dart';
part 'remote_toolbar/show_hide.dart';
