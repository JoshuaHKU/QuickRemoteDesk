import 'package:flutter_hbb/common/qrd_quality.dart';
import 'package:flutter_hbb/common/widgets/qrd_diag_panel.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  String tr(String k) => k;

  Map<String, dynamic> raw() => {
        'host': {
          'old': false,
          'still': false,
          'cap_wait_us': 4000,
          'conv_us': 1000,
          'enc_us': 30000,
          'queue_us': 500,
          'capture': 'Mutter',
          'hw': true,
        },
        'recv_us': 500,
        'decode_us': 3000,
        'echo': {
          'rtt_us': 42000,
          'queue_us': 1000,
          'inject_us': 2000,
          'handed_over': false
        },
        'frame_age_ms': 30,
        'path': {
          'class': 'direct',
          'label': 'UDP',
          'addr': '198.51.100.7:4000',
          'masked': '198.51.x.x',
          'rtt_ms': 11.6,
          'age_ms': 900,
          'bw_bps': 85000000.0
        },
        'spares': [
          {
            'class': 'relay',
            'label': 'Relay-UDP',
            'addr': '203.0.113.9:21117',
            'masked': null,
            'rtt_ms': null,
            'age_ms': null,
            'bw_bps': null
          }
        ],
        'log': [
          {
            'age_ms': 12000,
            'kind': 'switched',
            'from': 'Relay-UDP',
            'to': 'UDP',
            'why': 'qrd_why_shorter_rtt',
            'rtt_ms': 12.0,
            'bw_bps': null
          }
        ],
      };

  test('stages, total and limits', () {
    final d = QrdDiag(raw(), 20);
    expect(d.totalMs, closeTo(4 + 1 + 30 + 0.5 + 10 + 0.5 + 3, 0.001));
    expect(d.stages.where((s) => s.high).map((s) => s.key), ['qrd_diag_enc']);
    expect(d.echoMs, 42);
  });

  test('an older host only tells the sum', () {
    final d = QrdDiag({
      'host': {'old': true, 'avg_us': 6000}
    }, null);
    final m = {for (final s in d.stages) s.key: s.ms};
    expect(m['qrd_diag_enc_old'], 6);
    expect(m.containsKey('qrd_diag_enc'), false);
    expect(m['qrd_diag_cap_wait'], null);
    expect(d.totalMs, 6);
  });

  test('nothing known yet', () {
    final d = QrdDiag({}, null);
    expect(d.totalMs, 0);
    expect(d.path, null);
    expect(d.spares, isEmpty);
    expect(qrdMs(d.echoMs), '—');
  });

  test('a copied text hides the addresses unless asked', () {
    final d = QrdDiag(raw(), 20);
    final cut =
        qrdDiagText(d, [('qrd_diag_capture', 'Mutter')], tr, full: false);
    expect(cut, contains('198.51.x.x'));
    expect(cut, isNot(contains('100.7')));
    expect(cut, isNot(contains('203.0')));
    expect(cut, contains('Relay-UDP → UDP · qrd_why_shorter_rtt · 12 ms'));
    final full = qrdDiagText(d, [], tr, full: true);
    expect(full, contains('198.51.100.7:4000'));
    expect(full, contains('203.0.113.9:21117'));
  });

  test('qrd diag peer text is cut and cleaned', () {
    expect(qrdPeerText('GNOME · Wayland'), 'GNOME · Wayland');
    expect(qrdPeerText('a\nb\x1b[31mc\u202Ed\u0085'), 'ab[31mcd');
    expect(qrdPeerText('x' * 500).length, 80);
    expect(qrdPeerText('\u0000\t '), '');
  });
}
