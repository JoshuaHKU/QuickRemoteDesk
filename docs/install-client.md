[English](install-client.en.md)

# 客户端安装

QRDesk 支持 Windows 10/11（x64）和 macOS 12.3 及以上（在 Apple Silicon 上测试；Intel Mac 未测试）。同一个程序既能控制别人，也能被控制；要作为被控端长期使用，需要安装服务。

客户端不内置任何服务器。第一次启动时会弹出向导，填写你自己的服务器（部署见 [install-server.md](install-server.md)）。

## 1. Windows

1. 运行 `QRDesk-<版本>-install.exe`，按提示安装（默认 `C:\Program Files\QRDesk`）。安装程序会注册 Windows 服务、开始菜单与卸载项。
2. 也可以不安装，直接运行便携版（`-portable.zip`）里的 `QRDesk.exe`。便携版只能在当前用户登录时被控，无法自动更新。

### 1.1 预置服务器的安装包

把安装包重命名为带服务器信息的文件名，安装时会自动写入配置，并跳过向导第一步：

```
QRDesk-host=rd.example.com,key=<服务器公钥>,.exe
```

- 端口不是默认值时，用 `+` 代替 `:`（Windows 文件名不能含冒号）：`host=rd.example.com+21116`。
- 还可以加 `relay=`、`api=`。最后一个逗号是终止符，防止 Windows 给重名文件追加的 `(1)` 混进 Key。
- 这样的安装包含有你的服务器地址和 Key，只在内部分发，不要公开发布。

### 1.2 静默安装

```bat
QRDesk-host=rd.example.com,key=<公钥>,.exe --silent-install
QRDesk.exe --silent-install path=D:\Apps\QRDesk
```

### 1.3 命令行（需要管理员，且已安装）

```bat
"C:\Program Files\QRDesk\QRDesk.exe" --get-id
"C:\Program Files\QRDesk\QRDesk.exe" --password <固定密码>
"C:\Program Files\QRDesk\QRDesk.exe" --option custom-rendezvous-server rd.example.com
```

## 2. macOS

1. 解压 `QRDesk-<版本>-macos.zip`，把 `QRDesk.app` 拖到“应用程序”。
2. 第一次打开时，按提示安装服务（需要管理员密码）。服务让 QRDesk 在登录窗口和没人登录时也能被控，并负责自动更新、注销和安全重启。
3. 在“系统设置 › 隐私与安全性”里给 QRDesk 授予三项权限：**屏幕录制**、**辅助功能**、**输入监控**。首页横幅会列出缺哪一项，点击即打开对应的设置页，状态每 2 秒刷新。
4. 从公开源码自行编译、未经公证的 app 第一次打开会被 Gatekeeper 拦下：在 Finder 里右键 › 打开，或执行 `xattr -dr com.apple.quarantine /Applications/QRDesk.app`。

### 2.1 命令行

```bash
sudo -H /Applications/QRDesk.app/Contents/MacOS/QRDesk --option custom-rendezvous-server rd.example.com
/Applications/QRDesk.app/Contents/MacOS/QRDesk --vdisplay status   # 虚拟显示屏，不要加 sudo
```

`--option` 必须用 `sudo -H`，否则会写到 root 的配置目录。

### 2.2 FileVault

开了 FileVault 的 Mac 重启后会停在开机解锁界面，这时还没有任何程序能联网。远程重启这类 Mac 时，在会话菜单里选“重启”，QRDesk 会走安全重启（`fdesetup authrestart`，需要服务已安装），重启后直接进登录窗口并上线。

## 3. 首次向导

1. **服务器**：填域名或 IP（如 `rs.example.com` 或 `192.168.1.10`）和 Key（服务器的 `id_ed25519.pub` 内容）。用 IP 时 **Key 必须填**：账号接口的证书是凭 Key 核验的。也可以粘贴配置字符串。“高级”里可单独指定端口、中继和 API 地址。
2. **测试连接**：依次检查信令端口与 Key、中继 TCP、中继 UDP（不通时只是警告，会退回 TCP 中继）、HTTPS 接口的证书和服务器签名。每项失败都会给出原因，例如“证书不覆盖该域名”“服务器证书绑定的是另一个 Key”（Key 填错了，或者连到的不是你的服务器）。证书不是公共 CA（或内部版内置的私有 CA）签发、而是靠服务器 Key 认证时，结果里注明“证书已用 Key 核验”。HTTPS 接口一项通过后，如果服务器维护了中继名单，结果里再逐台列出这些中继：本机测得的延迟、UDP 是否可用，最快的一台标“最快”；只有 IPv6 地址的中继在本机没有 IPv6 时显示“不可达（本机没有 IPv6）”。
3. **登录**（可跳过）：登录后本设备绑定到账号，同账号的设备之间免密连接，并自动出现在“我的设备”里。

之后可以在“设置 › 网络”里修改服务器并重新测试。

## 4. 日常使用要点

| 功能 | 位置 |
|---|---|
| 本机 ID、临时密码、设备名称 | 首页本机卡片（名称可就地修改） |
| 我的设备 / 其他设备 | 导航栏“我的设备”。本账号设备由服务器列出；“其他设备”是地址簿里的非本账号条目。“最近”“收藏”“局域网”里的卡片没有别名时显示本账号名单里的设备名，查不到才显示 ID |
| 连接、观看、传文件、唤醒、重启、升级 | 设备卡片的按钮和“⋯”菜单。离线设备能唤醒时显示“远程唤醒”（同网段时由本机发魔术包，否则由服务器挑选同网段的同账号在线设备代发）；两条路都没有时显示“不可唤醒” |
| 会话中的画质、显示、输入、会话操作 | 远程窗口顶部工具栏；Ctrl+Shift+M（macOS ⌘⇧M）收起工具栏 |
| 被控端的权限与断开 | 被控端提示窗；有连接时不能关闭，可以收起成贴边小条或最小化。授权后几秒提示窗会自动让开：macOS 上最小化到 Dock，Windows 上收成小条；有新连接、来电或全部断开时自动还原。支持隐私屏的设备上可以点“立即开启隐私屏”，对方马上看不到本机屏幕 |
| 固定密码、权限默认值、隐私屏、虚拟显示屏 | 设置 › 本机被控 |
| 连接方式（自动 / 优先直连（私网）/ 总是中继）、启用 IPv6 P2P 连接、启用 UDP 打洞、禁用 UDP | 设置 › 网络 › 高级（见下文 4.1） |
| 仅在本账号的远程设备之间共享剪贴板 | 设置 › 远程控制 › 会话窗口。默认开：同时连着几台本账号的设备时，在其中一台复制的文本或图片可以粘贴到另一台（需要本机已登录，单项不超过 8 MB）；关掉后只在本机与各台设备之间同步 |
| 更新 | 有新版本时导航栏出现“新版本 bN”；设置 › 更新 里可开启自动更新（只在凌晨 2–5 点、无会话时安装），并显示本机所在的更新渠道和版本的发布日期。本机第一次检查更新时记住服务器指定的渠道（正式 / 测试），之后正式渠道的设备只接受正式版 |
| 进入密码 | 设置 › 账号与安全（见下文 4.2） |
| 诊断信息 | 设置 › 关于 › 复制诊断信息（不含密钥和密码） |

### 4.1 网络选项

- **启用 IPv6 P2P 连接**：两端都有公网 IPv6 时经 IPv6 直连，即使 IPv4 只能走中继。没有手动设置时跟随服务器：服务器支持转发 IPv6 地址（QRDeskServer 默认支持）就开。连接方式为“总是中继”时不使用。走 IPv6 时，“最近”和会话数据条里的路径显示“IPv6 直连”。
- **中继的选择**：服务器有多台中继时，客户端在后台测量本机到每台中继的延迟（启动后 30 秒、之后每 10 分钟、本机网络变化后），连接时服务器按两端延迟之和挑选中继，连不上再换备选，不需要设置。“高级”里填了中继服务器时，本机作为被控端总是用这一台。
- **启用 UDP 打洞**：IPv4 的 UDP 打洞，对自建服务器默认关；在 IPv4 经常只能走中继的网络里可以试着打开。
- **禁用 UDP**：本机改用 TCP 向服务器注册和保持在线，适合屏蔽或限制 UDP 的网络。
- **会话中自动换到更好的路径**：会话先用最快连上的路径开始（通常不到一秒就出画面），之后在后台测量对方的其他地址（例如同一局域网或 VPN 里的私网地址），发现明显更好的就在会话中途无缝切换，不断线、不重新登录；切过去反而变差会在 15 s 内切回。下次连接同一台设备时，客户端会参考上次在当前网络下的结论。需要两端都是支持此功能的版本；可在命令行用 `--option qrd-path-migrate N` 关闭（macOS 用 `sudo -H`）。
- 会话中本机网络变化（换 Wi-Fi、VPN 连上或断开）后，会话有备用路径时直接续接；没有时，如果画面停住超过 2.5 s（启用了路径切换的会话为 6 s），会话会自动重连并重新选路，不用手动重连。

### 4.2 进入密码

设置 › 账号与安全 › 勾选“进入密码”并设置密码（至少 4 个字符）。之后每次打开 QRDesk 都要先输入这个密码才能看到主窗口、发起连接；未解锁时点开的 `qrdesk://` 连接链接会等到解锁后自动打开。

- 只保护本机的 QRDesk 界面：别人照样可以按原有规则连进本机，被控端提示窗照常弹出。
- 解锁后一直有效，直到完全退出 QRDesk（关闭主窗口、收到托盘不算退出）。离开电脑时请锁屏或退出 QRDesk。
- 连续输错 5 次锁定 10 分钟，重启应用也不会解除。修改或关闭进入密码要先输入当前密码。
- 密码只以哈希形式存在本机配置目录的 `QRDesk_applock.json`，不发送到服务器，也无法找回。**忘记密码**：退出 QRDesk，删除这个文件（其他设置保留），重新打开即可。
- 它不是加密：设备列表、登录状态等其他配置照旧存放，能修改本用户配置目录的人可以去掉它。移动端没有这个设置。

## 5. 文件位置

| 项 | macOS | Windows |
|---|---|---|
| 程序 | `/Applications/QRDesk.app` | `C:\Program Files\QRDesk` |
| 用户配置 | `~/Library/Preferences/com.quickremotedesk.QRDesk/` | `%APPDATA%\QRDesk\config\` |
| 进入密码、路径记忆 | 用户配置目录下的 `QRDesk_applock.json`、`qrd_pathmem.json` | 同左 |
| 日志：主窗口与发起的会话（控制端） | `~/Library/Logs/QRDesk/` | `%APPDATA%\QRDesk\log\` |
| 日志：被控进程（被控端） | `~/Library/Logs/QRDesk/server/` | `C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\QRDesk\log\server\`（以 SYSTEM 运行，要用管理员身份的命令提示符才能读） |
| 日志：服务 | `/var/root/Library/Logs/QRDesk/service/` | `C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\QRDesk\log\service\` |
| 服务 | LaunchDaemon `com.quickremotedesk.QRDesk_service`、LaunchAgent `com.quickremotedesk.QRDesk_server` | Windows 服务 `QRDesk` |

日志按进程分子目录（`server`、`service`、`cm`、`tray`；主窗口直接在日志目录下），每天一个文件，保留 31 份。排查连接问题时要同时看两端：控制端看主窗口的日志，被控端看 `server` 子目录。查找示例见 [operations.md](operations.md) 第 10 节。

## 6. 卸载

- Windows：“设置 › 应用”里卸载 QRDesk。
- macOS：在 QRDesk 的设置里卸载服务，再把 `QRDesk.app` 移到废纸篓；需要时删除上表的配置与日志目录。
