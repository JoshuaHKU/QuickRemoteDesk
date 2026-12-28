import 'package:flutter/material.dart';

import '../../common.dart';

/// In the question about a device whose key has changed (doc 72 §2): the new
/// key's [fingerprint], written as the device shows it in Settings › About, and
/// the box that makes QRDesk remember the key. Not checked by itself: whoever
/// checks it without comparing lets an impostor in for good.
///
/// 用于“设备公钥变了”的询问：新公钥的指纹（写法与对方“设置 › 关于”里的相同），以及“记住”勾选框。默认不勾：
/// 没核对就勾，等于一直信任冒充者。
class QrdKeyCompare extends StatelessWidget {
  final String fingerprint;
  final bool checked;
  final ValueChanged<bool> onChanged;

  const QrdKeyCompare(this.fingerprint, this.checked, this.onChanged,
      {Key? key})
      : super(key: key);

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(translate('qrd_key_fingerprint_tip')),
        const SizedBox(height: 6),
        Text(fingerprint, style: const TextStyle(fontFamily: 'monospace')),
        const SizedBox(height: 6),
        CheckboxListTile(
          value: checked,
          onChanged: (v) => onChanged(v ?? false),
          title: Text(translate('qrd_key_remember')),
          subtitle: Text(translate('qrd_key_remember_tip')),
          controlAffinity: ListTileControlAffinity.leading,
          contentPadding: EdgeInsets.zero,
          dense: true,
        ),
      ],
    );
  }
}
