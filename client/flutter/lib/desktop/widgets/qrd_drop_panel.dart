// What became of the files that were dropped on the remote picture (doc 89e §2.2).
import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/models/file_model.dart';
import 'package:flutter_hbb/models/qrd_drop_model.dart';
import 'package:path/path.dart' as path;

/// Before a page with [n] unfinished files goes. True: it may.
Future<bool> qrdAskStopSending(int n) async {
  if (n == 0) return true;
  final res = await gFFI.dialogManager.show<bool>((setState, close, context) {
    return CustomAlertDialog(
      title: Text(translate('Transfer file')),
      content: Text(translate('qrd_drop_close').replaceAll('{n}', '$n')),
      actions: [
        dialogButton('Cancel', onPressed: close, isOutline: true),
        dialogButton('OK', onPressed: () => close(true)),
      ],
      onSubmit: () => close(true),
      onCancel: close,
    );
  });
  return res == true;
}

class QrdDropPanel extends StatelessWidget {
  final QrdDropModel model;
  final VoidCallback openWindow;
  const QrdDropPanel(
      {super.key, required this.model, required this.openWindow});

  @override
  Widget build(BuildContext context) => ListenableBuilder(
      listenable: model,
      builder: (context, _) => model.visible
          ? Positioned.fill(
              child: Padding(
                  padding: const EdgeInsets.all(12),
                  child: Align(
                      alignment: Alignment.bottomRight,
                      child: LayoutBuilder(
                          builder: (context, room) =>
                              _panel(context, room.maxHeight)))))
          : const Offstage());

  // The keyboard stays with the remote picture, and clicks do not go through to it.
  // 键盘焦点留在远端画面上，点击也不穿透到远端画面。
  /// Never larger than the [height] that there is, so that it can always be
  /// folded and closed.
  ///
  /// 不超过现有的 [height]，保证任何时候都能折叠与关闭。
  Widget _panel(BuildContext context, double height) => ExcludeFocus(
      child: MouseRegion(
          cursor: SystemMouseCursors.basic,
          child: Material(
              elevation: 6,
              borderRadius: BorderRadius.circular(8),
              color: Theme.of(context).colorScheme.background,
              child: Container(
                  width: model.collapsed ? null : 340,
                  constraints: const BoxConstraints(maxHeight: 320),
                  padding: const EdgeInsets.fromLTRB(12, 4, 4, 8),
                  child: Column(
                      mainAxisSize: MainAxisSize.min,
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        _head(),
                        if (!model.collapsed) ...[
                          Flexible(child: _rows()),
                          if (height > 120) _foot(),
                        ],
                      ])))));

  bool get _busy =>
      model.unfinished > 0 || model.link == QrdDropLink.connecting;

  Widget _head() => Row(
          mainAxisSize: model.collapsed ? MainAxisSize.min : MainAxisSize.max,
          children: [
            if (_busy)
              const SizedBox(
                  width: 14,
                  height: 14,
                  child: CircularProgressIndicator(strokeWidth: 2))
            else
              const Icon(Icons.file_upload_outlined, size: 16),
            const SizedBox(width: 8),
            Flexible(
                fit: model.collapsed ? FlexFit.loose : FlexFit.tight,
                child: Text(
                    [
                      translate('Transfer file'),
                      if (model.unfinished > 0) '(${model.unfinished})',
                    ].join(' '),
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                        fontSize: 13, fontWeight: FontWeight.w600))),
            _icon(model.collapsed ? Icons.expand_less : Icons.expand_more,
                model.collapsed ? 'Transfer file' : 'Minimize', () {
              model.setCollapsed(!model.collapsed);
            }),
            // Closing must not hide what still runs.
            if (!_busy) _icon(Icons.close, 'Close', model.clear),
          ]);

  Widget _note() => Padding(
      padding: const EdgeInsets.only(right: 8, bottom: 6),
      child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Expanded(child: Text(model.note, style: const TextStyle(fontSize: 12))),
        if (model.link == QrdDropLink.lost || model.link == QrdDropLink.refused)
          _text('Retry', model.retryAll),
      ]));

  /// Only those that can be seen are built: there may be thousands.
  Widget _rows() {
    final notes = model.note.isEmpty ? 0 : 1;
    final waiting = model.waiting;
    final jobs = model.jobs;
    return ListView.builder(
        shrinkWrap: true,
        primary: false,
        padding: EdgeInsets.zero,
        itemCount: notes + waiting.length + jobs.length,
        itemBuilder: (context, i) {
          if (i < notes) return _note();
          i -= notes;
          if (i < waiting.length) return _waiting(waiting[i]);
          return _job(jobs[jobs.length - 1 - (i - waiting.length)]);
        });
  }

  Widget _waiting(String p) => _row(path.basename(p),
      model.link == QrdDropLink.connecting ? 'Connecting...' : 'Waiting',
      buttons: [_icon(Icons.close, 'Cancel', () => model.cancelWaiting(p))]);

  Widget _job(JobProgress j) {
    final failed = j.state == JobState.error;
    final running = j.state == JobState.inProgress;
    return _row(model.nameOf(j), model.textOf(j),
        failed: failed,
        progress: running ? j.percent.clamp(0.0, 1.0) : null,
        buttons: [
          if (failed) _text('Retry', () => model.retry(j)),
          if (running)
            _icon(Icons.close, 'Cancel', () => model.cancel(j))
          else
            _icon(Icons.close, 'Close', () => model.remove(j)),
        ]);
  }

  Widget _row(String name, String text,
          {bool failed = false,
          double? progress,
          required List<Widget> buttons}) =>
      Padding(
          padding: const EdgeInsets.symmetric(vertical: 3),
          child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Expanded(
                child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                  Text(name,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(fontSize: 13)),
                  if (progress != null)
                    Padding(
                        padding: const EdgeInsets.symmetric(vertical: 3),
                        child: LinearProgressIndicator(value: progress)),
                  Text(translate(text),
                      style: TextStyle(
                          fontSize: 11,
                          color: failed ? Colors.red.shade700 : Colors.grey)),
                ])),
            ...buttons,
          ]));

  Widget _foot() => _text('Transfer file', openWindow);

  Widget _icon(IconData icon, String tip, VoidCallback onTap) => Tooltip(
      message: translate(tip),
      child: InkWell(
          onTap: onTap,
          child: Padding(
              padding: const EdgeInsets.all(6), child: Icon(icon, size: 16))));

  Widget _text(String key, VoidCallback onTap) => InkWell(
      onTap: onTap,
      child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 4),
          child: Text(translate(key),
              style: const TextStyle(fontSize: 12, color: MyTheme.accent))));
}
