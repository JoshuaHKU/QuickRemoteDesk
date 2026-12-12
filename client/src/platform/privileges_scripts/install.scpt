on run {daemon_file, agent_file, user}

  set prefs_dir to "/Users/" & user & "/Library/Preferences/@FULL@/"
  set prefs_toml to quoted form of (prefs_dir & "@APP@.toml")
  set prefs2_toml to quoted form of (prefs_dir & "@APP@2.toml")

  set sh1 to "echo " & quoted form of daemon_file & " > /Library/LaunchDaemons/@FULL@_service.plist && chown root:wheel /Library/LaunchDaemons/@FULL@_service.plist;"

  set sh2 to "echo " & quoted form of agent_file & " > /Library/LaunchAgents/@FULL@_server.plist && chown root:wheel /Library/LaunchAgents/@FULL@_server.plist;"

  set sh3 to "cp -rf " & prefs_toml & " /var/root/Library/Preferences/@FULL@/;"

  set sh4 to "cp -rf " & prefs2_toml & " /var/root/Library/Preferences/@FULL@/;"

  set sh5 to "launchctl bootout system/@FULL@_service 2>/dev/null || launchctl unload -w /Library/LaunchDaemons/@FULL@_service.plist 2>/dev/null || true; launchctl bootstrap system /Library/LaunchDaemons/@FULL@_service.plist 2>/dev/null || launchctl load -w /Library/LaunchDaemons/@FULL@_service.plist;"

  set sh to sh1 & sh2 & sh3 & sh4 & sh5

  do shell script sh with prompt "@APP@ wants to install daemon and agent" with administrator privileges
end run
