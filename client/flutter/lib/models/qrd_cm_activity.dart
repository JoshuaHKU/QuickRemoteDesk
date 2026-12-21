// The connection window's "in use" indicators and how-it-was-let-in labels.
//
// The server process sends at most one qrd_input_activity per connection per
// second (the bits match ACT_* in src/qrd_cm.rs); the last time each kind was seen
// is kept here, and an indicator goes out after 2 seconds without a new one (the
// AI marker after 4).
//
// 被控端提示窗的“正在使用”指示与认证方式文案。
//
// 服务进程每连接每秒最多发一次 qrd_input_activity（位集与 Rust 侧
// src/qrd_cm.rs 的 ACT_* 一致）；这里记下每类活动最后一次出现的时间，
// 2 秒内没有新的活动就熄灭（AI 标记是 4 秒）。

/// Same values as ACT_* in src/qrd_cm.rs.
///
/// 与 src/qrd_cm.rs 的 ACT_* 一致。
const int kQrdActMouse = 1;
const int kQrdActKeyboard = 2;
const int kQrdActClipboard = 4;
const int kQrdActFile = 8;

/// The controller's AI assistant is operating (doc 38 B.7); sent every second
/// while it is.
///
/// 对方的 AI 助手正在操作（文档 38 B.7）；操作期间每秒来一次。
const int kQrdActAgent = 16;
const List<int> kQrdActKinds = [
  kQrdActMouse,
  kQrdActKeyboard,
  kQrdActClipboard,
  kQrdActFile,
  kQrdActAgent,
];

/// How long without activity before an indicator goes out.
///
/// 多久没有活动就熄灭指示。
const Duration kQrdActivityExpiry = Duration(seconds: 2);

/// Last time each kind of activity was seen on one connection.
class QrdCmActivity {
  final Map<int, DateTime> _last = {};

  /// Records one qrd_input_activity.
  ///
  /// 记下一条 qrd_input_activity。
  void mark(int kinds, DateTime now) {
    for (final k in kQrdActKinds) {
      if (kinds & k != 0) _last[k] = now;
    }
  }

  /// Whether activity of [kind] was seen within [kQrdActivityExpiry] (4 seconds
  /// for [kQrdActAgent]), i.e. whether its indicator is lit.
  ///
  /// [kind] 类活动是否在 [kQrdActivityExpiry]（[kQrdActAgent] 为 4 秒）之内
  /// 出现过，即指示是否亮着。
  bool isActive(int kind, DateTime now) {
    final t = _last[kind];
    // This marker comes once a second; two more seconds keep it from flickering
    // when one is late.
    //
    // 每秒来一次的标记多留两秒，晚到一次不闪。
    final expiry =
        kind == kQrdActAgent ? const Duration(seconds: 4) : kQrdActivityExpiry;
    return t != null && now.difference(t) < expiry;
  }

  /// Whether any indicator is lit.
  ///
  /// 是否有任何一类活动亮着。
  bool anyActive(DateTime now) => kQrdActKinds.any((k) => isActive(k, now));

  /// The bits currently lit.
  ///
  /// 当前亮着的位集。
  int activeKinds(DateTime now) {
    var r = 0;
    for (final k in kQrdActKinds) {
      if (isActive(k, now)) r |= k;
    }
    return r;
  }
}

/// Translation key for how a controller was let in (qrd_cm::auth_kind on the Rust
/// side); empty means show nothing.
///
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
