part of '../remote_toolbar.dart';

/// 画质: quality preset, custom bitrate / frame rate, codec,
/// downscaling, chroma, the data bar and the degradation hints.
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
              final v = _qrdToggleItems(data as List<TToggleMenu>,
                  ['allow_downscale', 'i444', 'quality_monitor'], ffi);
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

/// "● 23 ms · 60 fps · 直连" (data bar); a click shows / hides the data
/// bar (the `show-quality-monitor` option).
class _QualityBadge extends StatelessWidget {
  final FFI ffi;
  const _QualityBadge({Key? key, required this.ffi}) : super(key: key);

  @override
  Widget build(BuildContext context) {
    return ChangeNotifierProvider.value(
      value: ffi.qualityMonitorModel,
      child: Consumer<QualityMonitorModel>(builder: (context, m, _) {
        final d = m.data;
        final parts = <String>[
          d.delay == null ? '- ms' : '${d.delay} ms',
          '${qrdParseFps(d.fps) ?? '-'} fps',
          if (m.path.isNotEmpty) translate('qrd_path_${m.path}'),
        ];
        return Tooltip(
          message: translate('qrd_show_quality_details'),
          child: InkWell(
            borderRadius: BorderRadius.circular(_ToolbarTheme.iconRadius),
            onTap: () async {
              await bind.sessionToggleOption(
                  sessionId: ffi.sessionId, value: 'show-quality-monitor');
              ffi.qualityMonitorModel.checkShowQualityMonitor(ffi.sessionId);
            },
            child: Container(
              height: _ToolbarTheme.buttonSize,
              padding: const EdgeInsets.symmetric(horizontal: 8),
              margin: EdgeInsets.symmetric(
                  horizontal: _ToolbarTheme.buttonHMargin,
                  vertical: _ToolbarTheme.buttonVMargin),
              decoration: BoxDecoration(
                color: _ToolbarTheme.blueColor,
                borderRadius: BorderRadius.circular(_ToolbarTheme.iconRadius),
              ),
              child: Row(mainAxisSize: MainAxisSize.min, children: [
                QrdQualityDot(level: m.level),
                const SizedBox(width: 6),
                Text(parts.join(' · '),
                    style: const TextStyle(color: Colors.white, fontSize: 12)),
              ]),
            ),
          ),
        );
      }),
    );
  }
}
