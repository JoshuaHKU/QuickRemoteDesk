import 'package:flutter_hbb/models/server_model.dart';
import 'package:flutter_test/flutter_test.dart';

/// Doc 71 §6.3: what the connection window knows about a browser's files.
void main() {
  Map<String, dynamic> json(Map<String, dynamic> more) => {
        ...Client(1, true, false, false, 'alice', 'web:s', true, true, false)
            .toJson(),
        'source': 1,
        ...more,
      };

  test('taken away is not the same as never offered', () {
    final taken =
        Client.fromJson(json({'web_files': false, 'web_files_offered': true}));
    expect(taken.webFiles, false);
    expect(taken.webFilesOffered, true);
    final never = Client.fromJson(json({}));
    expect(never.webFiles, false);
    expect(never.webFilesOffered, false);
    final again = Client.fromJson(taken.toJson());
    expect(again.webFilesOffered, true);
    expect(again.webFiles, false);
  });
}
