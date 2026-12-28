// What the connection window says about how somebody was let in, and that all of it can be read.
import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter_hbb/common/widgets/qrd_auth_label.dart';
import 'package:flutter_hbb/models/server_model.dart';
import 'package:flutter_test/flutter_test.dart';

Client _client(
        {int source = 0,
        bool files = false,
        bool authorized = true,
        bool offered = false}) =>
    Client.fromJson({
      'id': 1,
      for (final k in [
        'is_view_camera',
        'is_terminal',
        'keyboard',
        'clipboard',
        'audio',
        'file',
        'restart',
        'recording',
        'block_input',
        'privacy_mode',
        'disconnected',
        'from_switch',
        'in_voice_call',
        'incoming_voice_call',
      ])
        k: false,
      'port_forward': '',
      'avatar': '',
      'authorized': authorized,
      'is_file_transfer': files,
      'name': 'someone',
      'peer_id': 'web:0123',
      'source': source,
      'web_files_offered': offered,
    });

void main() {
  test('a connection for files from a browser is told from the screen', () {
    expect(qrdAuthLabelKeys(_client(source: 1)), ['qrd_cm_from_browser']);
    expect(qrdAuthLabelKeys(_client(source: 1, files: true)),
        ['qrd_cm_browser_files']);
    expect(
        qrdAuthLabelKeys(_client(source: 1, authorized: false, offered: true)),
        ['qrd_cm_from_browser_with_files']);
    // Of other programs nothing is said about browsers.
    expect(qrdAuthLabelKeys(_client(files: true)), isEmpty);
  });

  testWidgets('nothing of it is cut off in the narrow window', (tester) async {
    const label = 'File transfer from the browser · Same account';
    // 300 wide, less the picture, the button and the margins.
    for (final width in [160.0, 190.0, 400.0]) {
      for (final name in ['Al', 'A person with quite a long name']) {
        await tester.pumpWidget(MaterialApp(
          // Letters of the test font are square, about twice as wide as real ones.
          builder: (context, child) => MediaQuery(
              data: const MediaQueryData(textScaler: TextScaler.linear(0.55)),
              child: child!),
          home: Center(
            child: SizedBox(
              width: width,
              child: QrdSideOrBelow(children: [
                Text(name, maxLines: 1, overflow: TextOverflow.ellipsis),
                const QrdAuthLabel(label, onDark: true),
              ]),
            ),
          ),
        ));
        expect(tester.takeException(), isNull);
        final text = tester.renderObject<RenderParagraph>(find.descendant(
            of: find.byType(QrdAuthLabel), matching: find.byType(RichText)));
        expect(text.didExceedMaxLines, isFalse, reason: '$name at $width');
      }
    }
  });
}
