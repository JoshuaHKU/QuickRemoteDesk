import 'dart:convert';

/// Files of a transfer that could not be written, as the core puts it into the
/// error text of the job (`fs::WRITE_FAILED` in hbb_common).
class QrdWriteFailed {
  static const prefix = 'qrd_write_failed:';

  /// `refused`: not started; `stopped`: given up; `partial`: the other files
  /// are there; `folder`: only an empty folder is missing.
  final String end;
  final String reason;

  /// The first file concerned, or the folder.
  final String name;
  final String detail;
  final int failed;
  final int written;
  final int size;

  QrdWriteFailed._(this.end, this.reason, this.name, this.detail, this.failed,
      this.written, this.size);

  static bool matches(String err) => err.startsWith(prefix);

  /// Null for any other error. The text may come from the peer.
  static QrdWriteFailed? parse(String err) {
    if (!matches(err)) return null;
    try {
      final v = json.decode(err.substring(prefix.length));
      String text(String key) {
        final s = '${v[key] ?? ''}';
        return s.length > 300 ? '${s.substring(0, 300)}...' : s;
      }

      int number(String key) {
        final n = v[key];
        return n is int && n > 0 ? n : 0;
      }

      return QrdWriteFailed._(text('end'), text('reason'), text('name'),
          text('detail'), number('failed'), number('written'), number('size'));
    } catch (_) {
      return QrdWriteFailed._('stopped', 'other', '', '', 0, 0, 0);
    }
  }

  /// What happened, in a few words.
  String title(String Function(String) tr) => switch (end) {
        'refused' => tr('qrd_write_refused'),
        'stopped' => tr('qrd_write_stopped'),
        'folder' => tr('qrd_write_folder_missing'),
        _ => tr('qrd_write_files_missing').replaceAll('{n}', '$failed'),
      };

  /// Why, and where.
  String cause(String Function(String) tr) {
    final why = switch (reason) {
      'folder' => tr('qrd_write_why_folder'),
      'file' => tr('qrd_write_why_file'),
      'full' => tr('qrd_write_why_full'),
      'busy' => tr('qrd_write_why_busy'),
      'peer' => tr('qrd_write_why_peer'),
      _ => detail,
    };
    return [why, name].where((s) => s.isNotEmpty).join('\n');
  }
}
