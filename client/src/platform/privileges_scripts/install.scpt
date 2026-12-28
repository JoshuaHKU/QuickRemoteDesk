on run {daemon_file, agent_file, user, requirement}

  set prefs_dir to "/Users/" & user & "/Library/Preferences/@FULL@/"
  set prefs_toml to quoted form of (prefs_dir & "@APP@.toml")
  set prefs2_toml to quoted form of (prefs_dir & "@APP@2.toml")

  set sh1 to "echo " & quoted form of daemon_file & " > /Library/LaunchDaemons/@FULL@_service.plist && chown root:wheel /Library/LaunchDaemons/@FULL@_service.plist;"

  set sh2 to "echo " & quoted form of agent_file & " > /Library/LaunchAgents/@FULL@_server.plist && chown root:wheel /Library/LaunchAgents/@FULL@_server.plist;"

  set sh3 to "cp -rf " & prefs_toml & " /var/root/Library/Preferences/@FULL@/;"

  set sh4 to "cp -rf " & prefs2_toml & " /var/root/Library/Preferences/@FULL@/;"

  set sh5 to "launchctl bootout system/@FULL@_service 2>/dev/null || launchctl unload -w /Library/LaunchDaemons/@FULL@_service.plist 2>/dev/null || true; launchctl bootstrap system /Library/LaunchDaemons/@FULL@_service.plist 2>/dev/null || launchctl load -w /Library/LaunchDaemons/@FULL@_service.plist;"

  -- The daemon runs code from this bundle as root, so it must not stay the
  -- user's (a copy dragged into /Applications is).
  -- A downloaded copy also carries the quarantine mark, and root's `service` has no window in
  -- which macOS could ask before it loads the core library. The update paths remove the mark;
  -- here only once the bundle can no longer be changed by the user, its signature is intact
  -- and it is signed like the application asking (doc 74 A1).
  -- 下载来的应用包带隔离标记，而 root 的 `service` 加载核心库时没有界面可供系统询问。各更新路径
  -- 都会去掉标记；这里要等应用包已不能被用户改动、签名完好、且签名身份与发起安装的应用相同才去掉。
  set app_bundle to quoted form of "/Applications/@APP@.app"
  set sh0 to "if [ -d " & app_bundle & " ] && [ ! -L " & app_bundle & " ]; then chown -R root:wheel " & app_bundle & " && chmod -R go-w " & app_bundle & " && [ -n " & quoted form of requirement & " ] && codesign --verify --deep --strict -R=" & quoted form of requirement & " " & app_bundle & " && xattr -r -s -d com.apple.quarantine " & app_bundle & "; fi || true;"

  set sh to sh0 & sh1 & sh2 & sh3 & sh4 & sh5

  do shell script sh with prompt "@APP@ wants to install daemon and agent" with administrator privileges
end run
