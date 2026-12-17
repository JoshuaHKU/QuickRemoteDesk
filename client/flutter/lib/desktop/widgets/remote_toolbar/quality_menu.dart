part of '../remote_toolbar.dart';

/// 画质: quality preset, custom bitrate / frame rate, codec,
/// downscaling, chroma and the degradation hints.
class _QualityMenu extends StatefulWidget {
  final String id;
  final FFI ffi;
  const _QualityMenu({Key? key, required this.id, required this.ffi})
      : super(key: key);

  @override
  State<_QualityMenu> createState() => _QualityMenuState();
}

class _QualityMenuState extends State<_QualityMenu> {
  FFI get ffi => widget.ffi;
  String get id => widget.id;

  Widget _quality(BuildContext context) => futureBuilder(
      future: toolbarImageQuality(context, id, ffi),
      hasData: (data) {
        final v = data as List<TRadioMenu<String>>;
        return Column(
            children: v
                .map((e) => RdoMenuButton<String>(
                    value: e.value,
                    groupValue: e.groupValue,
                    onChanged: e.onChanged,
                    child: e.child,
                    ffi: ffi))
                .toList());
      });

  Widget _codec(BuildContext context) => futureBuilder(
      future: toolbarCodec(context, id, ffi),
      hasData: (data) {
        final v = data as List<TRadioMenu<String>>;
        if (v.isEmpty) return Offstage();
        return _SubmenuButton(
            ffi: ffi,
            child: Text(translate('Codec')),
            menuChildren: v
                .map((e) => RdoMenuButton(
                    value: e.value,
                    groupValue: e.groupValue,
                    onChanged: e.onChanged,
                    child: e.child,
                    ffi: ffi))
                .toList());
      });

  @override
  Widget build(BuildContext context) {
    return _IconSubmenuButton(
      tooltip: 'qrd_menu_quality',
      icon: const Icon(Icons.tune, color: Colors.white, size: 18),
      ffi: ffi,
      color: _ToolbarTheme.blueColor,
      hoverColor: _ToolbarTheme.hoverBlueColor,
      menuChildrenGetter: (_) => [
        _quality(context),
        Divider(),
        _codec(context),
        futureBuilder(
            future: toolbarDisplayToggle(context, id, ffi),
            hasData: (data) {
              final v = _qrdToggleItems(
                  data as List<TToggleMenu>, ['allow_downscale', 'i444'], ffi);
              return Column(children: [if (v.isNotEmpty) Divider(), ...v]);
            }),
        CkbMenuButton(
          value: bind.mainGetLocalOption(key: kOptQrdDegradeHints) != 'N',
          onChanged: (v) async {
            if (v == null) return;
            await bind.mainSetLocalOption(
                key: kOptQrdDegradeHints, value: v ? '' : 'N');
            setState(() {});
          },
          child: Text(translate('qrd_degrade_hints')),
          ffi: ffi,
        ),
      ],
    );
  }
}

/// "● 23 ms direct ▾", or only the dot while the toolbar is folded: opens and
/// closes the connection panel (qrd_diag_panel.dart).
class _LinkButton extends StatelessWidget {
  final FFI ffi;
  final Widget Function(QualityMonitorModel m) builder;
  const _LinkButton({Key? key, required this.ffi, required this.builder})
      : super(key: key);

  factory _LinkButton.full({Key? key, required FFI ffi, required bool flat}) =>
      _LinkButton(
          key: key,
          ffi: ffi,
          builder: (m) => flat ? _flatButton(m) : _uprightButton(m));

  /// For the handle.
  factory _LinkButton.dot({required FFI ffi}) => _LinkButton(
      ffi: ffi,
      builder: (m) => SizedBox.square(
          dimension: 20, child: Center(child: QrdQualityDot(level: m.level))));

  static const _style = TextStyle(
      color: Colors.white,
      fontSize: 12,
      fontFeatures: [FontFeature.tabularFigures()]);

  static Widget _box(
          {double? width, EdgeInsets? padding, required Widget child}) =>
      Container(
        width: width,
        height: _ToolbarTheme.buttonSize,
        padding: padding,
        decoration: BoxDecoration(
          color: _ToolbarTheme.blueColor,
          borderRadius: BorderRadius.circular(_ToolbarTheme.iconRadius),
        ),
        child: child,
      );

  static Widget _flatButton(QualityMonitorModel m) => _box(
        padding: const EdgeInsets.symmetric(horizontal: 8),
        child: Row(mainAxisSize: MainAxisSize.min, children: [
          QrdQualityDot(level: m.level),
          const SizedBox(width: 6),
          // As wide as the widest usual value, so the buttons after it stay.
          Stack(alignment: Alignment.centerRight, children: [
            const Opacity(
                opacity: 0,
                child: ExcludeSemantics(child: Text('999 ms', style: _style))),
            Text(qrdDelayText(m), style: _style),
          ]),
          if (m.path.isNotEmpty)
            Text('  ${translate('qrd_path_${m.path}')}', style: _style),
          const Icon(Icons.arrow_drop_down, color: Colors.white, size: 16),
        ]),
      );

  static Widget _uprightButton(QualityMonitorModel m) => _box(
        width: _ToolbarTheme.buttonSize,
        padding: const EdgeInsets.all(2),
        child: FittedBox(
          fit: BoxFit.scaleDown,
          child: Column(mainAxisSize: MainAxisSize.min, children: [
            QrdQualityDot(level: m.level),
            const SizedBox(height: 2),
            Text(qrdDelayText(m).replaceAll(' ms', ''), style: _style),
          ]),
        ),
      );

  @override
  Widget build(BuildContext context) {
    final m = ffi.qualityMonitorModel;
    return TapRegion(
      groupId: m,
      child: ListenableBuilder(
        listenable: m,
        builder: (context, _) => Tooltip(
          message: '${translate(m.link.title)} · ${qrdLinkSummary(m)}',
          child: Semantics(
            button: true,
            label: translate('qrd_show_quality_details'),
            child: InkWell(
              canRequestFocus: false,
              borderRadius: BorderRadius.circular(_ToolbarTheme.iconRadius),
              onTap: m.togglePanel,
              child: builder(m),
            ),
          ),
        ),
      ),
    );
  }
}
