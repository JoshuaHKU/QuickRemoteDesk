set sh1 to "launchctl unload -w /Library/LaunchDaemons/@FULL@_service.plist;"
set sh2 to "/bin/rm /Library/LaunchDaemons/@FULL@_service.plist;"
set sh3 to "/bin/rm /Library/LaunchAgents/@FULL@_server.plist;"

set sh to sh1 & sh2 & sh3
do shell script sh with prompt "@APP@ wants to unload daemon" with administrator privileges