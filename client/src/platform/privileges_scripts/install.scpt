on run {daemon_file, agent_file, user}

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
  set app_bundle to quoted form of "/Applications/@APP@.app"
  set sh0 to "if [ -d " & app_bundle & " ] && [ ! -L " & app_bundle & " ]; then chown -R root:wheel " & app_bundle & " && chmod -R go-w " & app_bundle & "; fi || true;"

  set sh to sh0 & sh1 & sh2 & sh3 & sh4 & sh5

  do shell script sh with prompt "@APP@ wants to install daemon and agent" with administrator privileges
end run
