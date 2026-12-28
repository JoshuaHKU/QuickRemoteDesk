part of 'settings_page.dart';

/// Doc 72 §7.3: other devices of the account may restart or shut down this
/// computer. Not an option of the configuration: what is shown is what the
/// program that would do it has read back.
///
/// 同账号的其他设备可以重启或关闭本机（文档 72 §7.3）。它不是普通配置项：显示的是真正
/// 执行的程序回读到的值。
class _QrdPowerTile extends StatefulWidget {
  final bool enabled;
  const _QrdPowerTile({required this.enabled});

  @override
  State<_QrdPowerTile> createState() => _QrdPowerTileState();
}

class _QrdPowerTileState extends State<_QrdPowerTile> {
  final _model = QrdPowerSwitchModel(
      (to) => bind.mainGetCommon(key: 'qrd-power-switch$to'));
  Timer? _timer;

  @override
  void initState() {
    super.initState();
    _model.addListener(() => setState(() {}));
    _model.look();
    _timer = Timer.periodic(const Duration(seconds: 3), (_) => _model.look());
  }

  @override
  void dispose() {
    _timer?.cancel();
    _model.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final s = _model.state;
    final enabled = widget.enabled && s != null && s.supported;
    final small = TextStyle(
        fontSize: 12, color: Theme.of(context).textTheme.bodySmall?.color);
    void set(bool on) => _model.set(on);
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      InkWell(
        onTap: enabled ? () => set(!s.on) : null,
        child: Row(children: [
          Checkbox(
              value: s?.on == true,
              onChanged: enabled ? (v) => set(v == true) : null),
          Expanded(
              child: Text(translate('qrd_power_allow'),
                  style:
                      TextStyle(color: disabledTextColor(context, enabled)))),
        ]),
      ),
      Text(translate('qrd_power_allow_tip'), style: small).marginOnly(left: 32),
      if (_model.asked && s == null)
        Text(translate('qrd_power_no_service'), style: small)
            .marginOnly(left: 32),
      if (s != null && !s.supported)
        Text(translate('qrd_power_not_installed'), style: small)
            .marginOnly(left: 32),
      if (s != null && s.error.isNotEmpty)
        Text(translate(s.errorKey), style: small.copyWith(color: Colors.red))
            .marginOnly(left: 32),
    ]).marginOnly(left: _kCheckBoxLeftMargin, right: 15, bottom: 8);
  }
}
