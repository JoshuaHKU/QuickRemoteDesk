// 被控端提示窗的“正在使用”指示与认证方式文案。
//
// 服务进程每连接每秒最多发一次 qrd_input_activity（位集与 Rust 侧
// src/qrd_cm.rs 的 ACT_* 一致）；这里记下每类活动最后一次出现的时间，
// 2 秒内没有新的活动就熄灭。

/// 与 src/qrd_cm.rs 的 ACT_* 一致。
const int kQrdActMouse = 1;
const int kQrdActKeyboard = 2;
const int kQrdActClipboard = 4;
const int kQrdActFile = 8;
const List<int> kQrdActKinds = [
  kQrdActMouse,
  kQrdActKeyboard,
  kQrdActClipboard,
  kQrdActFile,
];

/// 多久没有活动就熄灭指示。
const Duration kQrdActivityExpiry = Duration(seconds: 2);

/// Last time each kind of activity was seen on one connection.
class QrdCmActivity {
  final Map<int, DateTime> _last = {};

  /// 记下一条 qrd_input_activity。
  void mark(int kinds, DateTime now) {
    for (final k in kQrdActKinds) {
      if (kinds & k != 0) _last[k] = now;
    }
  }

  /// [kind] 类活动是否在 [kQrdActivityExpiry] 之内出现过（指示是否亮着）。
  bool isActive(int kind, DateTime now) {
    final t = _last[kind];
    return t != null && now.difference(t) < kQrdActivityExpiry;
  }

  /// 是否有任何一类活动亮着。
  bool anyActive(DateTime now) => kQrdActKinds.any((k) => isActive(k, now));

  /// 当前亮着的位集。
  int activeKinds(DateTime now) {
    var r = 0;
    for (final k in kQrdActKinds) {
      if (isActive(k, now)) r |= k;
    }
    return r;
  }
}

/// 认证方式（Rust 侧 qrd_cm::auth_kind）对应的词条；空串表示不显示。
String qrdAuthKindKey(String kind) {
  switch (kind) {
    case 'same_account':
      return 'qrd_cm_auth_same_account';
    case 'password':
      return 'qrd_cm_auth_password';
    case 'otp':
      return 'qrd_cm_auth_otp';
    case 'approve':
      return 'qrd_cm_auth_approve';
    case 'switch_sides':
      return 'qrd_cm_auth_switch_sides';
    default:
      return '';
  }
}
