part of 'settings_page.dart';

/// "Updates": version, build and channel, checking for and
/// installing updates. The public build (no release key) has no updater, so it
/// shows only the version and the project homepage.
class _Update extends StatefulWidget {
  const _Update({Key? key}) : super(key: key);

  @override
  State<_Update> createState() => _UpdateState();
}

class _UpdateState extends State<_Update> {
  @override
  Widget build(BuildContext context) {
    final scrollController = ScrollController();
    return ListView(controller: scrollController, children: [
      futureBuilder(
        future: () async {
          final s = await qrdUpdateCommand('state');
          return {
            'version': await bind.mainGetVersion(),
            'build': (s['build'] ?? '').toString(),
            'buildDate': await bind.mainGetBuildDate(),
          };
        }(),
        hasData: (data) {
          final d = data as Map<String, String>;
          final build = d['build']!;
          return _Card(title: 'qrd_settings_update', children: [
            Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                SelectionArea(
                    child: Text(
                        '${translate('Version')}: ${d['version']}${build.isEmpty || build == '0' ? '' : ' (build $build)'}')),
                SelectionArea(
                    child: Text('${translate('Build Date')}: ${d['buildDate']}')
                        .marginOnly(top: 4)),
                InkWell(
                  onTap: () => launchUrlString(kQrdHomepage),
                  child: Text(kQrdHomepageLabel,
                          style: const TextStyle(
                              decoration: TextDecoration.underline))
                      .marginOnly(top: 4),
                ),
              ],
            ).marginOnly(left: _kContentHMargin),
          ]);
        },
      ),
      // legacy 1.7.0: hidden unless built with a release key.
      Row(children: [
        Flexible(
            child: SizedBox(
                width: _kCardFixedWidth + _kCardLeftMargin,
                child: const QrdUpdateSettings())),
      ]),
    ]).marginOnly(bottom: _kListViewBottomMargin);
  }
}
