// Files dragged from this computer's file manager onto a session page.
import 'package:desktop_drop/desktop_drop.dart';
import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/desktop/widgets/tabbar_widget.dart';
import 'package:flutter_hbb/models/qrd_drop_model.dart' show QrdDropHover;

/// Whether the page of tab [key] is the one in front. A page without tabs is.
bool qrdIsFrontTab(DesktopTabController? controller, String key) {
  final state = controller?.state.value;
  if (state == null) return true;
  return state.selected >= 0 &&
      state.selected < state.tabs.length &&
      state.tabs[state.selected].key == key;
}

/// Takes files that are dropped on [child], but only while [active]: the plugin
/// tells every page of the window, and a page behind another tab believes that
/// the pointer is above it.
///
/// Asked at every event, not when the page was built, so that a dialog that
/// opens during the drag counts.
///
/// 接住拖到 [child] 上的文件，但只在 [active] 时：插件会把事件告诉窗口里的每个页面，
/// 藏在别的标签页后面的页面会以为指针在自己上方。
///
/// 每次事件都重新询问、而不是页面构建时问一次，这样拖拽期间弹出的对话框也能算数。
class QrdFileDrop extends StatefulWidget {
  final Widget child;
  final bool Function() active;

  /// Gets the paths as they came, see `qrdDropPaths`.
  final void Function(List<String> paths) onDrop;
  final QrdDropHover Function()? hover;

  const QrdFileDrop(
      {super.key,
      required this.child,
      required this.active,
      required this.onDrop,
      this.hover});

  @override
  State<QrdFileDrop> createState() => _QrdFileDropState();
}

class _QrdFileDropState extends State<QrdFileDrop> {
  QrdDropHover? _hover;

  void _over(bool inside) {
    final hover = inside && widget.active() ? widget.hover?.call() : null;
    if (hover != _hover && mounted) setState(() => _hover = hover);
  }

  @override
  Widget build(BuildContext context) {
    final hover = _hover;
    return DropTarget(
        onDragEntered: (_) => _over(true),
        onDragUpdated: (_) => _over(true),
        onDragExited: (_) => _over(false),
        onDragDone: (details) {
          _over(false);
          if (widget.active()) {
            widget.onDrop(details.files.map((f) => f.path).toList());
          }
        },
        child: Stack(fit: StackFit.passthrough, children: [
          widget.child,
          if (hover != null)
            Positioned.fill(child: IgnorePointer(child: _banner(hover))),
        ]));
  }

  Widget _banner(QrdDropHover hover) {
    final color = hover.ok ? MyTheme.accent : Colors.red.shade700;
    return Container(
        decoration: BoxDecoration(
            color: color.withOpacity(0.08),
            border: Border.all(color: color, width: 3)),
        alignment: Alignment.center,
        child: Container(
            padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 12),
            margin: const EdgeInsets.all(16),
            decoration: BoxDecoration(
                color: color, borderRadius: BorderRadius.circular(8)),
            child: Row(mainAxisSize: MainAxisSize.min, children: [
              Icon(hover.ok ? Icons.file_download_outlined : Icons.block,
                  color: Colors.white),
              const SizedBox(width: 10),
              Flexible(
                  child: Text(hover.text,
                      style:
                          const TextStyle(color: Colors.white, fontSize: 15))),
            ])));
  }
}
