import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/common/qrd/qrd_link_confirm.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('link parts', () {
    expect(qrdSplitLinkId('123456789'), (id: '123456789', server: ''));
    expect(qrdSplitLinkId('123456789@rd.example.com:21116?key=abc@d='),
        (id: '123456789', server: 'rd.example.com:21116'));
    expect(qrdSplitLinkId('123456789/r@rd.example.com'),
        (id: '123456789', server: 'rd.example.com'));
    expect(qrdSplitLinkId('123456789/r'), (id: '123456789', server: ''));
  });

  test('only a plain switch-sides link goes unasked', () {
    const desktop = UriLinkType.remoteDesktop;
    ask(String id, {String? uuid, String? password}) =>
        qrdLinkNeedsConfirm(desktop, id, switchUuid: uuid, password: password);
    expect(ask('123456789'), isTrue);
    expect(ask('123456789', uuid: 'u'), isFalse);
    expect(ask('123456789@x', uuid: 'u'), isTrue);
    expect(ask('123456789?key=k', uuid: 'u'), isTrue);
    expect(ask('123456789', uuid: 'u', password: 'p'), isTrue);
    for (final t in UriLinkType.values.where((t) => t != desktop)) {
      expect(qrdLinkNeedsConfirm(t, '123456789', switchUuid: 'u'), isTrue);
    }
  });
}
