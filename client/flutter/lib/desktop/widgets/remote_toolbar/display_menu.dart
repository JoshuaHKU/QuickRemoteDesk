part of '../remote_toolbar.dart';

class ScreenAdjustor {
  final String id;
  final FFI ffi;
  final VoidCallback cbExitFullscreen;
  window_size.Screen? _screen;

  ScreenAdjustor({
    required this.id,
    required this.ffi,
    required this.cbExitFullscreen,
  });

  bool get isFullscreen => stateGlobal.fullscreen.isTrue;
  int get windowId => stateGlobal.windowId;

  adjustWindow(BuildContext context) {
    return futureBuilder(
        future: isWindowCanBeAdjusted(),
        hasData: (data) {
          final visible = data as bool;
          if (!visible) return Offstage();
          return Column(
            children: [
              MenuButton(
                  child: Text(translate('Adjust Window')),
                  onPressed: () => doAdjustWindow(context),
                  ffi: ffi),
              Divider(),
            ],
          );
        });
  }

  doAdjustWindow(BuildContext context) async {
    await updateScreen();
    if (_screen != null) {
      cbExitFullscreen();
      double scale = _screen!.scaleFactor;
      final wndRect = await WindowController.fromWindowId(windowId).getFrame();
      final mediaSize = MediaQueryData.fromView(View.of(context)).size;
      // On windows, wndRect is equal to GetWindowRect and mediaSize is equal to GetClientRect.
      // https://stackoverflow.com/a/7561083
      double magicWidth =
          wndRect.right - wndRect.left - mediaSize.width * scale;
      double magicHeight =
          wndRect.bottom - wndRect.top - mediaSize.height * scale;
      final canvasModel = ffi.canvasModel;
      final width = (canvasModel.getDisplayWidth() * canvasModel.scale +
                  CanvasModel.leftToEdge +
                  CanvasModel.rightToEdge) *
              scale +
          magicWidth;
      final height = (canvasModel.getDisplayHeight() * canvasModel.scale +
                  CanvasModel.topToEdge +
                  CanvasModel.bottomToEdge) *
              scale +
          magicHeight;
      double left = wndRect.left + (wndRect.width - width) / 2;
      double top = wndRect.top + (wndRect.height - height) / 2;

      Rect frameRect = _screen!.frame;
      if (!isFullscreen) {
        frameRect = _screen!.visibleFrame;
      }
      if (left < frameRect.left) {
        left = frameRect.left;
      }
      if (top < frameRect.top) {
        top = frameRect.top;
      }
      if ((left + width) > frameRect.right) {
        left = frameRect.right - width;
      }
      if ((top + height) > frameRect.bottom) {
        top = frameRect.bottom - height;
      }
      await WindowController.fromWindowId(windowId)
          .setFrame(Rect.fromLTWH(left, top, width, height));
      stateGlobal.setMaximized(false);
    }
  }

  updateScreen() async {
    final String info =
        isWeb ? screenInfo : await _getScreenInfoDesktop() ?? '';
    if (info.isEmpty) {
      _screen = null;
    } else {
      final screenMap = jsonDecode(info);
      _screen = window_size.Screen(
          Rect.fromLTRB(screenMap['frame']['l'], screenMap['frame']['t'],
              screenMap['frame']['r'], screenMap['frame']['b']),
          Rect.fromLTRB(
              screenMap['visibleFrame']['l'],
              screenMap['visibleFrame']['t'],
              screenMap['visibleFrame']['r'],
              screenMap['visibleFrame']['b']),
          screenMap['scaleFactor']);
    }
  }

  _getScreenInfoDesktop() async {
    final v = await rustDeskWinManager.call(
        WindowType.Main, kWindowGetWindowInfo, '');
    return v.result;
  }

  Future<bool> isWindowCanBeAdjusted() async {
    final viewStyle =
        await bind.sessionGetViewStyle(sessionId: ffi.sessionId) ?? '';
    if (viewStyle != kRemoteViewStyleOriginal) {
      return false;
    }
    if (!isWeb) {
      final remoteCount = RemoteCountState.find().value;
      if (remoteCount != 1) {
        return false;
      }
    }
    if (_screen == null) {
      return false;
    }
    final scale = kIgnoreDpi ? 1.0 : _screen!.scaleFactor;
    double selfWidth = _screen!.visibleFrame.width;
    double selfHeight = _screen!.visibleFrame.height;
    if (isFullscreen) {
      selfWidth = _screen!.frame.width;
      selfHeight = _screen!.frame.height;
    }

    final canvasModel = ffi.canvasModel;
    final displayWidth = canvasModel.getDisplayWidth();
    final displayHeight = canvasModel.getDisplayHeight();
    final requiredWidth =
        CanvasModel.leftToEdge + displayWidth + CanvasModel.rightToEdge;
    final requiredHeight =
        CanvasModel.topToEdge + displayHeight + CanvasModel.bottomToEdge;
    return selfWidth > (requiredWidth * scale) &&
        selfHeight > (requiredHeight * scale);
  }
}

class _DisplayMenu extends StatefulWidget {
  final String id;
  final FFI ffi;
  final ToolbarState state;
  final Function(bool) setFullscreen;
  _DisplayMenu(
      {Key? key,
      required this.id,
      required this.ffi,
      required this.state,
      required this.setFullscreen})
      : super(key: key);

  @override
  State<_DisplayMenu> createState() => _DisplayMenuState();
}

class _DisplayMenuState extends State<_DisplayMenu> {
  final RxInt _customPercent = 100.obs;
  late final ScreenAdjustor _screenAdjustor = ScreenAdjustor(
    id: widget.id,
    ffi: widget.ffi,
    cbExitFullscreen: () => widget.setFullscreen(false),
  );

  int get windowId => stateGlobal.windowId;
  Map<String, bool> get perms => widget.ffi.ffiModel.permissions;
  PeerInfo get pi => widget.ffi.ffiModel.pi;
  FfiModel get ffiModel => widget.ffi.ffiModel;
  FFI get ffi => widget.ffi;
  String get id => widget.id;

  @override
  void initState() {
    super.initState();
    // Initialize custom percent from stored option once
    WidgetsBinding.instance.addPostFrameCallback((_) async {
      try {
        final v = await getSessionCustomScalePercent(widget.ffi.sessionId);
        if (_customPercent.value != v) {
          _customPercent.value = v;
        }
      } catch (_) {}
    });
  }

  @override
  Widget build(BuildContext context) {
    final colorScheme = Theme.of(context).colorScheme;
    _screenAdjustor.updateScreen();
    menuChildrenGetter(_IconSubmenuButtonState state) {
      final menuChildren = <Widget>[
        _screenAdjustor.adjustWindow(context),
        viewStyle(customPercent: _customPercent),
        scrollStyle(state, colorScheme),
        if (ffi.connType == ConnType.defaultConn)
          _ResolutionsMenu(
            id: widget.id,
            ffi: widget.ffi,
            screenAdjustor: _screenAdjustor,
          ),
        if (showVirtualDisplayMenu(ffi) && ffi.connType == ConnType.defaultConn)
          _SubmenuButton(
            ffi: widget.ffi,
            menuChildren: getVirtualDisplayMenuChildren(ffi, id, null),
            child: Text(translate("Virtual display")),
          ),
        if (ffi.connType == ConnType.defaultConn &&
            pi.isSupportMultiDisplay &&
            pi.displays.length > 1)
          _multiDisplayMode(),
        if (ffi.connType == ConnType.defaultConn) cursorToggles(),
        Divider(),
        toggles(),
      ];
      // Privacy mode moved to the session menu.
      return menuChildren;
    }

    return _IconSubmenuButton(
      tooltip: 'qrd_menu_display',
      svg: "assets/display.svg",
      ffi: widget.ffi,
      color: _ToolbarTheme.blueColor,
      hoverColor: _ToolbarTheme.hoverBlueColor,
      menuChildrenGetter: menuChildrenGetter,
    );
  }

  viewStyle({required RxInt customPercent}) {
    return futureBuilder(
        future: toolbarViewStyle(context, widget.id, widget.ffi),
        hasData: (data) {
          final v = data as List<TRadioMenu<String>>;
          final bool isCustomSelected = v.isNotEmpty
              ? v.first.groupValue == kRemoteViewStyleCustom
              : false;
          return Column(children: [
            ...v.map((e) {
              final isCustom = e.value == kRemoteViewStyleCustom;
              final child =
                  isCustom ? Text(translate('Scale custom')) : e.child;
              // Whether the current selection is already custom
              final bool isGroupCustomSelected =
                  e.groupValue == kRemoteViewStyleCustom;
              // Keep menu open when switching INTO custom so the slider is visible immediately
              final bool keepOpenForThisItem =
                  isCustom && !isGroupCustomSelected;
              return RdoMenuButton<String>(
                  value: e.value,
                  groupValue: e.groupValue,
                  onChanged: (value) {
                    // Perform the original change
                    e.onChanged?.call(value);
                    // Only force a rebuild when we keep the menu open to reveal the slider
                    if (keepOpenForThisItem) {
                      setState(() {});
                    }
                  },
                  child: child,
                  ffi: ffi,
                  // When entering custom, keep submenu open to show the slider controls
                  closeOnActivate: !keepOpenForThisItem);
            }).toList(),
            // Only show a divider when custom is NOT selected
            if (!isCustomSelected) Divider(),
            _customControlsIfCustomSelected(
                onChanged: (v) => customPercent.value = v),
          ]);
        });
  }

  Widget _customControlsIfCustomSelected({ValueChanged<int>? onChanged}) {
    return futureBuilder(future: () async {
      final current = await bind.sessionGetViewStyle(sessionId: ffi.sessionId);
      return current == kRemoteViewStyleCustom;
    }(), hasData: (data) {
      final isCustom = data as bool;
      return AnimatedSwitcher(
        duration: Duration(milliseconds: 220),
        switchInCurve: Curves.easeOut,
        switchOutCurve: Curves.easeIn,
        child: isCustom
            ? _CustomScaleMenuControls(ffi: ffi, onChanged: onChanged)
            : SizedBox.shrink(),
      );
    });
  }

  scrollStyle(_IconSubmenuButtonState state, ColorScheme colorScheme) {
    return futureBuilder(future: () async {
      final viewStyle =
          await bind.sessionGetViewStyle(sessionId: ffi.sessionId) ?? '';
      final visible = viewStyle == kRemoteViewStyleOriginal ||
          viewStyle == kRemoteViewStyleCustom;
      final scrollStyle =
          await bind.sessionGetScrollStyle(sessionId: ffi.sessionId) ?? '';
      final edgeScrollEdgeThickness = await bind
          .sessionGetEdgeScrollEdgeThickness(sessionId: ffi.sessionId);
      return {
        'visible': visible,
        'scrollStyle': scrollStyle,
        'edgeScrollEdgeThickness': edgeScrollEdgeThickness,
      };
    }(), hasData: (data) {
      final visible = data['visible'] as bool;
      if (!visible) return Offstage();
      final groupValue = data['scrollStyle'] as String;
      final edgeScrollEdgeThickness = data['edgeScrollEdgeThickness'] as int;

      onChangeScrollStyle(String? value) async {
        if (value == null) return;
        await bind.sessionSetScrollStyle(
            sessionId: ffi.sessionId, value: value);
        widget.ffi.canvasModel.updateScrollStyle();
        state.setState(() {});
      }

      onChangeEdgeScrollEdgeThickness(double? value) async {
        if (value == null) return;
        final newThickness = value.round();
        await bind.sessionSetEdgeScrollEdgeThickness(
            sessionId: ffi.sessionId, value: newThickness);
        widget.ffi.canvasModel.updateEdgeScrollEdgeThickness(newThickness);
        state.setState(() {});
      }

      return Obx(() => Column(children: [
            RdoMenuButton<String>(
              child: Text(translate('ScrollAuto')),
              value: kRemoteScrollStyleAuto,
              groupValue: groupValue,
              onChanged: widget.ffi.canvasModel.imageOverflow.value
                  ? (value) => onChangeScrollStyle(value)
                  : null,
              closeOnActivate: groupValue != kRemoteScrollStyleEdge,
              ffi: widget.ffi,
            ),
            RdoMenuButton<String>(
              child: Text(translate('Scrollbar')),
              value: kRemoteScrollStyleBar,
              groupValue: groupValue,
              onChanged: widget.ffi.canvasModel.imageOverflow.value
                  ? (value) => onChangeScrollStyle(value)
                  : null,
              closeOnActivate: groupValue != kRemoteScrollStyleEdge,
              ffi: widget.ffi,
            ),
            if (!isWeb) ...[
              RdoMenuButton<String>(
                child: Text(translate('ScrollEdge')),
                value: kRemoteScrollStyleEdge,
                groupValue: groupValue,
                closeOnActivate: false,
                onChanged: widget.ffi.canvasModel.imageOverflow.value
                    ? (value) => onChangeScrollStyle(value)
                    : null,
                ffi: widget.ffi,
              ),
              Offstage(
                  offstage: groupValue != kRemoteScrollStyleEdge,
                  child: EdgeThicknessControl(
                    value: edgeScrollEdgeThickness.toDouble(),
                    onChanged: onChangeEdgeScrollEdgeThickness,
                    colorScheme: colorScheme,
                  )),
            ],
            Divider(),
          ]));
    });
  }

  /// The remembered multi-display choice.
  Widget _multiDisplayMode() {
    final cur = qrdMultiDisplayMode(id);
    RdoMenuButton<String> item(String mode, String label) =>
        RdoMenuButton<String>(
          value: mode,
          groupValue: cur,
          onChanged: (v) async {
            if (v == null) return;
            await qrdSetMultiDisplayMode(id, v);
            if (v.isNotEmpty) qrdApplyMultiDisplayMode(ffi, v);
          },
          child: Text(translate(label)),
          ffi: ffi,
        );
    return _SubmenuButton(
        ffi: ffi,
        child: Text(translate('qrd_md_menu')),
        menuChildren: [
          item('primary', 'qrd_md_primary'),
          item('combined', 'qrd_md_combined'),
          item('separate', 'qrd_md_separate'),
          item('', 'qrd_md_ask'),
        ]);
  }

  cursorToggles() {
    return futureBuilder(
        future: toolbarCursor(context, id, ffi),
        hasData: (data) {
          final v = data as List<TToggleMenu>;
          if (v.isEmpty) return Offstage();
          return Column(children: [
            Divider(),
            ...v
                .map((e) => CkbMenuButton(
                    value: e.value,
                    onChanged: e.onChanged,
                    child: e.child,
                    ffi: ffi))
                .toList(),
          ]);
        });
  }

  toggles() {
    return futureBuilder(
        future: toolbarDisplayToggle(context, id, ffi),
        hasData: (data) {
          // Only the display toggles; the rest live in the quality,
          // input and session menus.
          final v = _qrdToggleItems(data as List<TToggleMenu>,
              ['individual_windows', 'all_my_displays'], ffi);
          if (v.isEmpty) return Offstage();
          return Column(children: v);
        });
  }
}

class _CustomScaleMenuControls extends StatefulWidget {
  final FFI ffi;
  final ValueChanged<int>? onChanged;
  const _CustomScaleMenuControls({Key? key, required this.ffi, this.onChanged})
      : super(key: key);

  @override
  State<_CustomScaleMenuControls> createState() =>
      _CustomScaleMenuControlsState();
}

class _CustomScaleMenuControlsState
    extends CustomScaleControls<_CustomScaleMenuControls> {
  @override
  FFI get ffi => widget.ffi;

  @override
  ValueChanged<int>? get onScaleChanged => widget.onChanged;

  @override
  Widget build(BuildContext context) {
    final colorScheme = Theme.of(context).colorScheme;
    const smallBtnConstraints = BoxConstraints(minWidth: 28, minHeight: 28);

    final sliderControl = Semantics(
      label: translate('Custom scale slider'),
      value: '$scaleValue%',
      child: SliderTheme(
        data: SliderTheme.of(context).copyWith(
          activeTrackColor: colorScheme.primary,
          thumbColor: colorScheme.primary,
          overlayColor: colorScheme.primary.withOpacity(0.1),
          showValueIndicator: ShowValueIndicator.never,
          thumbShape: _RectValueThumbShape(
            min: CustomScaleControls.minPercent.toDouble(),
            max: CustomScaleControls.maxPercent.toDouble(),
            width: 52,
            height: 24,
            radius: 4,
            displayValueForNormalized: (t) => mapPosToPercent(t),
          ),
        ),
        child: Slider(
          value: scalePos,
          min: 0.0,
          max: 1.0,
          // Use a wide range of divisions (calculated as (CustomScaleControls.maxPercent - CustomScaleControls.minPercent)) to provide ~1% precision increments.
          // This allows users to set precise scale values. Lower values would require more fine-tuning via the +/- buttons, which is undesirable for big ranges.
          divisions:
              (CustomScaleControls.maxPercent - CustomScaleControls.minPercent)
                  .round(),
          onChanged: onSliderChanged,
        ),
      ),
    );

    return Column(children: [
      Padding(
        padding: const EdgeInsets.symmetric(horizontal: 12.0),
        child: Row(children: [
          Tooltip(
            message: translate('Decrease'),
            child: IconButton(
              iconSize: 16,
              padding: EdgeInsets.all(1),
              constraints: smallBtnConstraints,
              icon: const Icon(Icons.remove),
              onPressed: () => nudgeScale(-1),
            ),
          ),
          Expanded(child: sliderControl),
          Tooltip(
            message: translate('Increase'),
            child: IconButton(
              iconSize: 16,
              padding: EdgeInsets.all(1),
              constraints: smallBtnConstraints,
              icon: const Icon(Icons.add),
              onPressed: () => nudgeScale(1),
            ),
          ),
        ]),
      ),
      Divider(),
    ]);
  }
}

// Lightweight rectangular thumb that paints the current percentage.
// Stateless and uses only SliderTheme colors; avoids allocations beyond a TextPainter per frame.
class _RectValueThumbShape extends SliderComponentShape {
  final double min;
  final double max;
  final double width;
  final double height;
  final double radius;
  final String unit;
  // Optional mapper to compute display value from normalized position [0,1]
  // If null, falls back to linear interpolation between min and max.
  final int Function(double normalized)? displayValueForNormalized;

  const _RectValueThumbShape({
    required this.min,
    required this.max,
    required this.width,
    required this.height,
    required this.radius,
    this.displayValueForNormalized,
    this.unit = '%',
  });

  @override
  Size getPreferredSize(bool isEnabled, bool isDiscrete) {
    return Size(width, height);
  }

  @override
  void paint(
    PaintingContext context,
    Offset center, {
    required Animation<double> activationAnimation,
    required Animation<double> enableAnimation,
    required bool isDiscrete,
    required TextPainter labelPainter,
    required RenderBox parentBox,
    required SliderThemeData sliderTheme,
    required TextDirection textDirection,
    required double value,
    required double textScaleFactor,
    required Size sizeWithOverflow,
  }) {
    final Canvas canvas = context.canvas;

    // Resolve color based on enabled/disabled animation, with safe fallbacks.
    final ColorTween colorTween = ColorTween(
      begin: sliderTheme.disabledThumbColor,
      end: sliderTheme.thumbColor,
    );
    final Color? evaluatedColor = colorTween.evaluate(enableAnimation);
    final Color? thumbColor = sliderTheme.thumbColor;
    final Color fillColor = evaluatedColor ?? thumbColor ?? Colors.blueAccent;

    final RRect rrect = RRect.fromRectAndRadius(
      Rect.fromCenter(center: center, width: width, height: height),
      Radius.circular(radius),
    );
    final Paint paint = Paint()..color = fillColor;
    canvas.drawRRect(rrect, paint);

    // Compute displayed value from normalized slider value.
    final int displayValue = displayValueForNormalized != null
        ? displayValueForNormalized!(value)
        : (min + value * (max - min)).round();
    final TextSpan span = TextSpan(
      text: '$displayValue$unit',
      style: const TextStyle(
        color: Colors.white,
        fontSize: 12,
        fontWeight: FontWeight.w600,
      ),
    );
    final TextPainter tp = TextPainter(
      text: span,
      textAlign: TextAlign.center,
      textDirection: textDirection,
    );
    tp.layout(maxWidth: width - 4);
    tp.paint(
        canvas, Offset(center.dx - tp.width / 2, center.dy - tp.height / 2));
  }
}

class _ResolutionsMenu extends StatefulWidget {
  final String id;
  final FFI ffi;
  final ScreenAdjustor screenAdjustor;

  _ResolutionsMenu({
    Key? key,
    required this.id,
    required this.ffi,
    required this.screenAdjustor,
  }) : super(key: key);

  @override
  State<_ResolutionsMenu> createState() => _ResolutionsMenuState();
}

const double _kCustomResolutionEditingWidth = 42;
const _kCustomResolutionValue = 'custom';

/// How long the remote side has to reach a requested size.
const _kResolutionTimeout = Duration(seconds: 5);

/// Per session, so that a failure is still noticed after the menu closed.
final _resolutionTrackers = Expando<QrdResolutionTracker>();

class _ResolutionsMenuState extends State<_ResolutionsMenu> {
  String _groupValue = '';

  /// Pixels of the screen this session window is on.
  QrdSize? _local;
  QrdSize? _lastSize;

  late final TextEditingController _customWidth =
      TextEditingController(text: _current?.width.toString() ?? '');
  late final TextEditingController _customHeight =
      TextEditingController(text: _current?.height.toString() ?? '');

  FFI get ffi => widget.ffi;
  PeerInfo get pi => widget.ffi.ffiModel.pi;
  FfiModel get ffiModel => widget.ffi.ffiModel;
  QrdSize? get _current => _sizeOf(pi.currentDisplay);
  List<QrdSize> get _modes =>
      pi.resolutions.map((r) => QrdSize(r.width, r.height)).toList();
  QrdResolutionTracker get _tracker =>
      _resolutionTrackers[ffi] ??= QrdResolutionTracker();

  @override
  void initState() {
    super.initState();
    _lastSize = _current;
    ffiModel.addListener(_onFfiModel);
    WidgetsBinding.instance.addPostFrameCallback((_) => _loadLocalScreen());
  }

  @override
  void dispose() {
    ffiModel.removeListener(_onFfiModel);
    _customWidth.dispose();
    _customHeight.dispose();
    super.dispose();
  }

  void _onFfiModel() {
    final size = _current;
    if (!mounted || size == null) return;
    final reached = _tracker.onSize(pi.currentDisplay, size);
    if (reached || size != _lastSize) {
      setState(() => _lastSize = size);
    }
  }

  /// The desktop size of a display: the picture size without its HiDPI scale.
  QrdSize? _sizeOf(int display) {
    final rect = pi.getDisplayRect(display);
    if (rect == null) return null;
    final scale = pi.scaleOfDisplay(display);
    return QrdSize((rect.width / scale).round(), (rect.height / scale).round());
  }

  @override
  Widget build(BuildContext context) {
    final isVirtualDisplay = ffiModel.isVirtualDisplayResolution;
    final visible = ffiModel.keyboard &&
        (isVirtualDisplay || pi.resolutions.length > 1) &&
        pi.currentDisplay != kAllDisplayValue;
    if (!visible) return Offstage();
    final modes = _modes;
    final stops = _stops(modes, isVirtualDisplay);
    final showOriginalBtn =
        ffiModel.isOriginalResolutionSet && !ffiModel.isOriginalResolution;
    // The slider's 100% is the same thing.
    final showFitLocalBtn = !(stops.isNotEmpty && stops.last.size == _local) &&
        !_isRemoteResolutionFitLocal();
    _setGroupValue();
    final others = _otherSizeButtons(modes, stops);
    return _SubmenuButton(
      ffi: widget.ffi,
      // The window may have moved to another screen since the last time.
      onOpen: _loadLocalScreen,
      menuChildren: <Widget>[
        _transmitResolutionItem(),
        if (stops.isNotEmpty) _slider(stops, isVirtualDisplay),
        _OriginalResolutionMenuButton(context, showOriginalBtn),
        _FitLocalResolutionMenuButton(context, showFitLocalBtn),
        _customResolutionMenuButton(context, isVirtualDisplay),
        if (stops.isEmpty) ...[
          _menuDivider(showOriginalBtn, showFitLocalBtn, isVirtualDisplay),
          ...others,
        ] else if (others.isNotEmpty)
          _SubmenuButton(
            ffi: widget.ffi,
            menuChildren: others,
            child: Text(translate('qrd_res_other')),
          ),
      ],
      child: Text(translate("Resolution")),
    );
  }

  List<QrdResolutionStop> _stops(List<QrdSize> modes, bool anySize) {
    final local = _local;
    if (local == null) return [];
    final stops = anySize ? qrdAnySizeStops(local) : qrdModeStops(local, modes);
    // One stop is not a choice.
    return stops.length < 2 ? [] : stops;
  }

  Widget _slider(List<QrdResolutionStop> stops, bool isVirtualDisplay) {
    final display = pi.currentDisplay;
    final isMacVirtual = isVirtualDisplay && pi.platform == kPeerPlatformMacOS;
    return QrdResolutionSlider(
      key: ValueKey('qrd-res-$display'),
      local: _local!,
      stops: stops,
      current: _current ?? stops.last.size,
      title: translate('qrd_res_of_local').replaceAll('{r}', '${_local!}'),
      pictureText: (p) => translate('qrd_res_picture').replaceAll('{r}', '$p'),
      pending: _tracker.isPendingFor(display) ? _tracker.pending?.target : null,
      hidpi: isMacVirtual && pi.scaleOfDisplay(display) > 1,
      onPicked: (size) {
        // Can come after the menu closed: with the session, or because another
        // display is shown now.
        if (ffi.closed) return;
        stateGlobal.setLastResolutionGroupValue(widget.id, display, '$size');
        _changeResolution(size.width, size.height, display: display);
      },
    );
  }

  // 1.9 b107: the menu lists the remote display's modes; say so when the host
  // is sending a smaller picture because the link is short of bandwidth.
  Widget _transmitResolutionItem() {
    final f = widget.ffi.qualityMonitorModel.downscaledFrame(pi.currentDisplay);
    if (f == null) return Offstage();
    // Nothing is wrong with the link, so not in its colour.
    final card =
        widget.ffi.qualityMonitorModel.cardLimitedFrame(pi.currentDisplay);
    if (card != null) {
      return MenuButton(
        onPressed: null,
        ffi: widget.ffi,
        child: Text(translate('qrd_card_limit')
            .replaceAll('{v}', '${card.$1}x${card.$2}')),
      );
    }
    // 1.9 b108: matching the window size we asked for = scaled to the
    // window, not a bandwidth problem.
    final view = widget.ffi.canvasModel.qrdViewSizeSent;
    final byWindow = view > 0 && f.$1 >= (view >> 16) * 0.9;
    return MenuButton(
      onPressed: null,
      ffi: widget.ffi,
      child: Text(
          translate(byWindow ? 'qrd_transmit_res_window' : 'qrd_transmit_res')
              .replaceAll('{r}', '${f.$1}x${f.$2}'),
          style: TextStyle(color: byWindow ? null : Colors.orange)),
    );
  }

  _setGroupValue() {
    if (pi.currentDisplay == kAllDisplayValue) {
      return;
    }
    final lastGroupValue =
        stateGlobal.getLastResolutionGroupValue(widget.id, pi.currentDisplay);
    if (lastGroupValue == _kCustomResolutionValue) {
      _groupValue = _kCustomResolutionValue;
    } else {
      _groupValue = '${_current ?? const QrdSize(0, 0)}';
    }
  }

  _menuDivider(
      bool showOriginalBtn, bool showFitLocalBtn, bool isVirtualDisplay) {
    return Offstage(
      offstage: !(showOriginalBtn || showFitLocalBtn || isVirtualDisplay),
      child: Divider(),
    );
  }

  Future<void> _loadLocalScreen() async {
    QrdSize? size;
    try {
      size = isWeb ? null : await _windowScreenPixels();
    } catch (e) {
      debugPrint('Failed to get the screen of this window, $e');
    }
    size ??= _mainDisplaySize();
    if (!mounted || size == _local) return;
    setState(() => _local = size);
  }

  /// Pixels of the screen this window is on. Frames are in pixels on Windows,
  /// in points elsewhere. Linux reports only whole scale factors, so with
  /// fractional scaling on Wayland the result can be larger than the panel.
  Future<QrdSize?> _windowScreenPixels() async {
    if (isMacOS) {
      final px = await RdPlatformChannel.instance.qrdScreenPixels();
      if (px != null && px.length == 2) return QrdSize(px[0], px[1]);
    }
    final screen = (await window_size.getWindowInfo()).screen;
    if (screen == null) return null;
    final scale = isWindows ? 1.0 : screen.scaleFactor;
    final size = QrdSize((screen.frame.width * scale).round(),
        (screen.frame.height * scale).round());
    return size.width > 0 && size.height > 0 ? size : null;
  }

  /// The first display, where the window's own screen is not known.
  QrdSize? _mainDisplaySize() {
    final String mainDisplay = bind.mainGetMainDisplay();
    if (mainDisplay.isEmpty) return null;
    try {
      final display = json.decode(mainDisplay);
      if (display['w'] == null || display['h'] == null) return null;
      final num scale = isWeb ? display['scaleFactor'] ?? 1 : 1;
      return QrdSize(
          (display['w'] / scale).toInt(), (display['h'] / scale).toInt());
    } catch (e) {
      debugPrint('Failed to decode $mainDisplay, $e');
      return null;
    }
  }

  _onChanged(String? value) async {
    if (pi.currentDisplay == kAllDisplayValue) {
      return;
    }
    stateGlobal.setLastResolutionGroupValue(
        widget.id, pi.currentDisplay, value);
    if (value == null) return;

    int? w;
    int? h;
    if (value == _kCustomResolutionValue) {
      w = int.tryParse(_customWidth.text);
      h = int.tryParse(_customHeight.text);
    } else {
      final list = value.split('x');
      if (list.length == 2) {
        w = int.tryParse(list[0]);
        h = int.tryParse(list[1]);
      }
    }

    if (w != null && h != null && QrdSize(w, h) != _current) {
      await _changeResolution(w, h);
    }
  }

  _changeResolution(int w, int h, {int? display}) async {
    display ??= pi.currentDisplay;
    if (display == kAllDisplayValue) {
      return;
    }
    final target = QrdSize(w, h);
    final request = _tracker.start(display, target);
    if (mounted) setState(() {});
    Future.delayed(_kResolutionTimeout, () => _checkResolution(request));
    await bind.sessionChangeResolution(
      sessionId: ffi.sessionId,
      display: display,
      width: w,
      height: h,
    );
    Future.delayed(Duration(seconds: 3), () async {
      final rect = ffiModel.rect;
      // The menu, and this state with it, may be closed by now; and a newer
      // choice may be on its way.
      if (!mounted || rect == null || display != pi.currentDisplay) {
        return;
      }
      if (w == rect.width.toInt() && h == rect.height.toInt()) {
        if (await widget.screenAdjustor.isWindowCanBeAdjusted() && mounted) {
          widget.screenAdjustor.doAdjustWindow(context);
        }
      }
    });
  }

  /// A host that cannot switch only logs it, so look at the result ourselves.
  void _checkResolution(QrdResolutionRequest request) {
    if (ffi.closed) return;
    final actual = _sizeOf(request.display);
    if (actual != null) _tracker.onSize(request.display, actual);
    if (_tracker.onTimeout(request)) {
      showToast(translate('qrd_res_failed')
          .replaceAll('{r}', '${request.target}')
          .replaceAll('{c}', actual?.toString() ?? '?'));
    }
    if (mounted) setState(() {});
  }

  QrdSize? _originalSize() {
    final display = pi.tryGetDisplayIfNotAllDisplay();
    return display == null || !display.isOriginalResolutionSet
        ? null
        : QrdSize(display.originalWidth, display.originalHeight);
  }

  Widget _OriginalResolutionMenuButton(
      BuildContext context, bool showOriginalBtn) {
    final original = _originalSize();
    if (original == null || !_modes.contains(original)) {
      return Offstage();
    }
    return Offstage(
      offstage: !showOriginalBtn,
      child: MenuButton(
        onPressed: () => _changeResolution(original.width, original.height),
        ffi: widget.ffi,
        child: Text('${translate('resolution_original_tip')} $original'),
      ),
    );
  }

  Widget _FitLocalResolutionMenuButton(
      BuildContext context, bool showFitLocalBtn) {
    return Offstage(
      offstage: !showFitLocalBtn,
      child: MenuButton(
        onPressed: () {
          final size = _getBestFitResolution();
          if (size != null) {
            _changeResolution(size.width, size.height);
          }
        },
        ffi: widget.ffi,
        child: Text(
            '${translate('resolution_fit_local_tip')} ${_local ?? const QrdSize(0, 0)}'),
      ),
    );
  }

  Widget _customResolutionMenuButton(BuildContext context, isVirtualDisplay) {
    return Offstage(
      offstage: !isVirtualDisplay,
      child: RdoMenuButton(
        value: _kCustomResolutionValue,
        groupValue: _groupValue,
        onChanged: (String? value) => _onChanged(value),
        ffi: widget.ffi,
        child: Row(
          children: [
            Text('${translate('resolution_custom_tip')} '),
            SizedBox(
              width: _kCustomResolutionEditingWidth,
              child: _resolutionInput(_customWidth),
            ),
            Text(' x '),
            SizedBox(
              width: _kCustomResolutionEditingWidth,
              child: _resolutionInput(_customHeight),
            ),
          ],
        ),
      ),
    );
  }

  Widget _resolutionInput(TextEditingController controller) {
    return TextField(
      decoration: InputDecoration(
        border: InputBorder.none,
        isDense: true,
        contentPadding: EdgeInsets.fromLTRB(3, 3, 3, 3),
      ),
      keyboardType: TextInputType.number,
      inputFormatters: <TextInputFormatter>[
        FilteringTextInputFormatter.digitsOnly,
        LengthLimitingTextInputFormatter(4),
        FilteringTextInputFormatter.allow(RegExp(r'[0-9]')),
      ],
      controller: controller,
    ).workaroundFreezeLinuxMint();
  }

  List<Widget> _otherSizeButtons(
          List<QrdSize> modes, List<QrdResolutionStop> stops) =>
      qrdOtherSizes(
              modes: modes,
              stops: stops,
              current: _current,
              original: _originalSize())
          .map((e) => RdoMenuButton(
              value: '$e',
              groupValue: _groupValue,
              onChanged: (String? value) => _onChanged(value),
              ffi: widget.ffi,
              child: Text('$e')))
          .toList();

  QrdSize? _getBestFitResolution() {
    final local = _local;
    if (local == null) return null;
    // A virtual display takes any size, up to its largest mode.
    if (ffiModel.isVirtualDisplayResolution) {
      return local.fitsIn(kQrdMaxVirtualResolution) ? local : null;
    }
    return _modes.contains(local) ? local : null;
  }

  bool _isRemoteResolutionFitLocal() {
    final fit = _getBestFitResolution();
    final current = _current;
    return fit == null || (current != null && fit.isAbout(current));
  }
}
