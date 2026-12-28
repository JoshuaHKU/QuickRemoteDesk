part of 'settings_page.dart';

// Doc 30 (b50): LAN mode in Settings › Network, the encrypted LAN listener
// in Settings › This device › Security.

class _QrdLanModeCard extends StatelessWidget {
  final VoidCallback onChanged;
  const _QrdLanModeCard({required this.onChanged});

  @override
  Widget build(BuildContext context) {
    return Obx(() => _Card(title: 'qrd_lan_title', children: [
          ListTile(
            leading: const Icon(Icons.lan_outlined, color: _accentColor),
            title: Text(translate('qrd_lan_mode_switch'),
                style: const TextStyle(fontSize: _kContentFontSize)),
            subtitle: Text(translate('qrd_lan_mode_switch_tip'),
                style: const TextStyle(fontSize: 12)),
            trailing: Switch(
              value: qrdLanMode.value,
              onChanged: isOptionFixed(kOptQrdLanMode)
                  ? null
                  : (v) async {
                      await qrdSetLanMode(v);
                      onChanged();
                    },
            ),
          ),
        ]));
  }
}

class _QrdLanListenTile extends StatefulWidget {
  final bool enabled;
  const _QrdLanListenTile({required this.enabled});

  @override
  State<_QrdLanListenTile> createState() => _QrdLanListenTileState();
}

class _QrdLanListenTileState extends State<_QrdLanListenTile> {
  final _port = QrdOptionText(bind.mainGetOptionSync(key: kOptQrdLanPort));
  String _fp = '';

  @override
  void initState() {
    super.initState();
    bind.mainGetFingerprint().then((v) {
      if (mounted) setState(() => _fp = v);
    });
  }

  @override
  void didUpdateWidget(_QrdLanListenTile old) {
    super.didUpdateWidget(old);
    _port.follow(bind.mainGetOptionSync(key: kOptQrdLanPort));
  }

  @override
  void dispose() {
    _port.dispose();
    super.dispose();
  }

  bool _on() {
    final listen = bind.mainGetOptionSync(key: kOptQrdLanListen);
    if (listen == 'Y') return true;
    if (listen == 'N') return false;
    return qrdLanMode.value;
  }

  @override
  Widget build(BuildContext context) {
    final on = _on();
    final enabled = widget.enabled && !isOptionFixed(kOptQrdLanListen);
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Row(children: [
        Checkbox(
            value: on,
            onChanged: enabled
                ? (v) async {
                    await bind.mainSetOption(
                        key: kOptQrdLanListen,
                        value: qrdLanListenValue(
                            on: v == true, lanMode: qrdLanMode.value));
                    setState(() {});
                  }
                : null),
        Expanded(
          child: Tooltip(
            message: translate('qrd_lan_listen_tip'),
            child: Text(translate('qrd_lan_listen'),
                style: TextStyle(color: disabledTextColor(context, enabled))),
          ),
        ),
      ]).marginOnly(left: _kCheckBoxLeftMargin),
      if (on) ...[
        Row(children: [
          Text('${translate('qrd_lan_port')}: '),
          SizedBox(
            width: 95,
            child: TextField(
              controller: _port.controller,
              enabled: enabled,
              onChanged: (_) => _port.edited.value = true,
              inputFormatters: [FilteringTextInputFormatter.digitsOnly],
              decoration: InputDecoration(
                hintText: '$kQrdLanDefaultPort',
                contentPadding:
                    const EdgeInsets.symmetric(vertical: 12, horizontal: 12),
              ),
            ).workaroundFreezeLinuxMint().marginOnly(right: 15),
          ),
          Obx(() => ElevatedButton(
                onPressed: _port.edited.value && enabled
                    ? () => _port.save((v) => bind.mainSetOption(
                        key: kOptQrdLanPort, value: v.trim()))
                    : null,
                child: Text(translate('Apply')),
              )),
        ]).marginOnly(left: _kCheckBoxLeftMargin + 45),
        if (_fp.isNotEmpty)
          SelectableText('${translate('Fingerprint')}: $_fp',
                  style: const TextStyle(fontSize: 11, color: Colors.grey))
              .marginOnly(left: _kCheckBoxLeftMargin + 45, top: 4),
      ],
    ]);
  }
}
