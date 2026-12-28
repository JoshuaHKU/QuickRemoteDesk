/// Port forward and RDP to one device are two sessions with a tab each, in the
/// same window. The RDP tab's key carries a mark that no device ID contains.
///
/// 同一设备的端口转发和 RDP 是两个会话，在同一窗口里各占一个标签页；
/// RDP 标签页的标识带一个设备 ID 里不会出现的后缀。
const _rdpMark = ' (RDP)';

String qrdPortForwardTabKey(String id, bool isRDP) =>
    isRDP ? '$id$_rdpMark' : id;

/// [peerLabel] turns a device ID into what tabs show for it.
String qrdPortForwardTabLabel(
        String key, String Function(String id) peerLabel) =>
    key.endsWith(_rdpMark)
        ? '${peerLabel(key.substring(0, key.length - _rdpMark.length))}$_rdpMark'
        : peerLabel(key);
