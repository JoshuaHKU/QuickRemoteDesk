part of 'settings_page.dart';

/// Doc 70 §4.3: stay awake when nobody is connected.
class _QrdStayAwakeTile extends StatefulWidget {
  final bool enabled;
  const _QrdStayAwakeTile({required this.enabled});

  @override
  State<_QrdStayAwakeTile> createState() => _QrdStayAwakeTileState();
}

class _QrdStayAwakeTileState extends State<_QrdStayAwakeTile> {
  late final _setting = QrdStayAwakeSetting(_read());
  bool _notInEffect = false;
  bool _asking = false;
  Timer? _timer;

  @override
  void initState() {
    super.initState();
    _timer = Timer.periodic(const Duration(seconds: 5), (_) => _check());
    _check();
  }

  /// The option may have been changed elsewhere.
  @override
  void didUpdateWidget(_QrdStayAwakeTile old) {
    super.didUpdateWidget(old);
    if (_setting.follow(_read())) _notInEffect = false;
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  String _read() =>
      qrdStayAwakeValue(bind.mainGetOptionSync(key: kOptQrdStayAwake));

  Future<void> _check() async {
    if (_asking) return;
    _asking = true;
    try {
      final asked = _setting.value;
      final answer = asked.isEmpty
          ? ''
          : await bind.mainGetCommon(key: 'qrd-stay-awake-state');
      // An answer about the setting as it was says nothing about the new one.
      if (!mounted || asked != _setting.value) return;
      final not = qrdStayAwakeNotInEffect(
          setting: asked, answer: answer, sinceChange: _setting.sinceChange);
      if (not != _notInEffect) setState(() => _notInEffect = not);
    } finally {
      _asking = false;
    }
  }

  Future<void> _set(String value) async {
    await bind.mainSetOption(key: kOptQrdStayAwake, value: value);
    if (!mounted) return;
    setState(() {
      if (_setting.follow(_read())) _notInEffect = false;
    });
  }

  @override
  Widget build(BuildContext context) {
    final enabled = widget.enabled && !isOptionFixed(kOptQrdStayAwake);
    final style = TextStyle(color: disabledTextColor(context, enabled));
    final small = TextStyle(
        fontSize: 12, color: Theme.of(context).textTheme.bodySmall?.color);
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Row(children: [
        Expanded(child: Text(translate('qrd_stay_awake'), style: style)),
        const SizedBox(width: 10),
        SizedBox(
          width: 220,
          child: ComboBox(
            enabled: enabled,
            keys: kQrdStayAwakeValues,
            values: [
              translate('qrd_stay_awake_off'),
              translate('qrd_stay_awake_ac'),
              translate('qrd_stay_awake_always'),
            ],
            initialKey: _setting.value,
            onChanged: _set,
          ),
        ),
      ]),
      const SizedBox(height: 4),
      Text(
          translate(
              isLinux ? 'qrd_stay_awake_tip_linux' : 'qrd_stay_awake_tip'),
          style: small),
      if (!bind.mainIsInstalled())
        Text(translate('qrd_stay_awake_portable'), style: small),
      if (_notInEffect)
        Text(translate('qrd_stay_awake_failed'),
            style: small.copyWith(color: Colors.red)),
    ]).marginOnly(left: _kContentHMargin, top: 8, right: 15, bottom: 8);
  }
}
