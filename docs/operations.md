[English](operations.en.md)

# 运维手册

本文的命令都在服务器上执行。`QRDesk-utils` 要在数据目录下、以服务账号运行。数据目录是 750、属 `qrdesk`，普通管理员账号 `cd` 不进去，所以 `cd` 要放进 `sudo -u qrdesk bash -c` 里面。下面统一简写为 `U`：

```bash
U() { sudo -u qrdesk bash -c 'cd /home/QRDServer/data && exec /home/QRDServer/bin/QRDesk-utils "$@"' QRDesk-utils "$@"; }
```

`U` 在数据目录里运行，所以传给它的文件（清单、安装包）要写**绝对路径**，并且 `qrdesk` 账号要能读（例如放在 `/tmp/qrd-b38/`，目录 755、文件 644）。

`U` 不带参数会打印全部子命令。改了账号、令牌、绑定、版本、中继、DDNS 或管理台白名单之后，`U` 会给 QRDeskServer 发 SIGUSR1，服务立即刷新内存里的缓存，不必重启。

## 1. 服务

| 操作 | 命令 |
|---|---|
| 状态 | `systemctl status QRDeskServer QRDeskRelay` |
| 日志 | `/home/QRDServer/logs/QRDeskServer.log`、`QRDeskRelay.log`（logrotate 每天轮转，单个文件超过 200 MB 时提前轮转（每小时检查），保留 14 份） |
| 重新加载证书 | `systemctl reload QRDeskServer` |
| 重启 | `systemctl restart QRDeskServer`（正在进行的会话不受影响：会话走点对点或中继；重启中继 `QRDeskRelay` 会断开所有中继会话。例外是浏览器会话，它们经过 QRDeskServer，重启时断开，见第 8.7 节） |
| 自检 | `U doctor --host rd.example.com`（`--host` 可填域名或 IP；旧写法 `--domain` 仍可用）；从外部检查端口：`U doctor rd.example.com` |

重启中继前，先确认没有正在进行的中继会话（看 `QRDeskRelay.log` 最近的配对记录，或在网页管理台首页看今日连接）。

## 2. 账号

| 操作 | 命令 |
|---|---|
| 列出 | `U user list` |
| 新建 | `U user add alice`（交互输入密码，至少 10 位；不要把密码写在命令行上） |
| 重置密码 | `U user passwd alice` |
| 停用 / 启用 | `U user disable alice` / `U user enable alice`（停用立即让该账号的所有登录失效） |
| 删除 | `U user delete alice` |
| 管理员 | `U user admin alice on` / `off`（至少保留一个启用的管理员） |
| 账号的设备 | `U user devices alice` |
| 手工绑定 / 解绑设备 | `U user bind alice <设备ID>` / `U user unbind <设备ID>` |
| 两步验证 | `U user totp bind alice`（签发绑定码） / `status` / `reset`，见第 8.7、8.8 节 |

设备一般在客户端登录时自动绑定；`user bind` 用于不方便在那台设备上登录的情况。

## 3. 登录令牌

```bash
U token list [alice]                 # 8 位 ID、用户、设备、类型、时间
U token revoke <ID 前缀>              # 注销一次登录
U token revoke --user alice          # 注销该账号的全部登录
U token revoke --device <设备ID>      # 注销某台设备上的登录
```

网页管理台的会话（类型 `web`）和浏览器控制的登录（类型 `webctl`）同样在这里列出和吊销。

## 4. 访问记录与告警

```bash
U audit list --limit 50
U audit list --device <设备ID> --kind conn|file|alarm
U audit purge --days 90
```

- 记录默认保留 180 天（`AUDIT_RETENTION_DAYS`），每小时清理一次。
- 用户在客户端“设置 › 账号与安全 › 提醒设置”里配置推送渠道（企业微信、Bark、通用 Webhook）；告警发给设备所属账号。服务器自身的告警（证书将到期、管理台登录、管理台上的修改）发给全部管理员。
- 通用 Webhook 的请求带签名，格式遵循 [Standard Webhooks](https://www.standardwebhooks.com/)：请求头 `webhook-id`（同一条通知重试时不变，可用来去重）、`webhook-timestamp`、`webhook-signature`。密钥（`whsec_` 开头）在客户端的提醒设置里显示、复制或更换，交给接收方验证。以前添加的渠道在下次保存时得到密钥，在那之前发出的通知不带签名。
- 与集群和中继有关的服务器告警：2012 主备镜像的对端不可达或已恢复（推送）、2014 集群请求被拒绝（只记录）、2015 同一设备 ID 在两台服务器上是不同的安装（推送）、2016 同一台中继 30 秒内被控制端报告连接失败 2 次（推送，同一台中继 10 分钟最多一次），见第 8.3、8.4 节。
- 备份停止的告警（2027，推送）：开启了加密备份，但最新的备份超过 50 小时，或者备份目录读不到。期限用 `QRD_BACKUP_MAX_AGE_HOURS` 改，`0` 为关闭。
- 磁盘将满的告警：2026（推送）。
- 网页入口的告警：2007 浏览器登录时密码正确但没有登录成功，可能有人知道了密码（推送给该账号和全部管理员）；2008 账号下新增了一台设备，不论怎样绑定的（推送给该账号和全部管理员；同一设备退出后又登录同一账号时只推给该账号）。2006 浏览器登录成功、2009 开启了两步验证只记录。
- 网页入口的记录（都不推送）：2024 管理员给账号发了两步验证绑定码（账号本人会另外收到通知）；2025 一次浏览器会话的开始、结束或被拒绝，服务器停止时还在进行的会话会补上结束记录（正常停止记“服务端停止”，被强行中断的在重新启动后记“服务端中断”）。
- 推送目的地址不能解析到私网、回环或本服务器。确需推到内网接收端时，在 `NOTIFY_ALLOW_HOSTS` 里列出主机名。

## 5. 版本分发

### 5.1 发布一个版本

版本由离线的发布私钥签名，服务器只存储与分发。每个版本需要三个文件：安装包、`manifest.json`、`manifest.sig`。

```bash
U release add /tmp/qrd-b38/manifest.json /tmp/qrd-b38/manifest.sig /tmp/qrd-b38/QRDesk-1.0.0-b38-macos.zip --pubkey <发布公钥>
U release list
```

- 发布公钥也可以放在数据目录的 `release.pub` 或环境变量 `QRD_RELEASE_PUBKEY`。
- `release add` 先验证签名与 sha256，失败则拒绝入库。
- 签名用 `release-tools/qrd-sign.py`（需要 `pip install cryptography`），在你自己的电脑上运行，私钥文件不要放到服务器上：

  ```bash
  python3 release-tools/qrd-sign.py keygen ~/qrdesk-release.key      # 一次；输出的公钥用于编译客户端（QRD_RELEASE_PUBKEY）
  python3 release-tools/qrd-sign.py sign ~/qrdesk-release.key QRDesk-1.0.0-b38-macos.zip \
          --platform macos-arm64 --version 1.0.0 --build 38 --channel test \
          --notes-zh "修正……" --notes-en "Fixes ..."      # 生成 manifest.json 与 manifest.sig
  python3 release-tools/qrd-sign.py pubkey ~/qrdesk-release.key      # 再次查看公钥
  python3 release-tools/qrd-sign.py verify <发布公钥> manifest.json manifest.sig QRDesk-1.0.0-b38-macos.zip
  ```

  `--min-from N` 让低于 build N 的设备不自动升级到这个版本（填一个比本次 build 小的数，例如第一个带 `QRD_RELEASE_PUBKEY` 编译的 build；写成本次的 build 号，现有设备就都收不到）；`--out` 指定输出目录。Windows 包是该 build 的 QRDesk 安装程序（.exe），Linux 包是该 build 的 `.deb`（`--platform linux-x64`）。私钥文件要离线保存并备份：丢了就只能重新编译、逐台重装客户端。

  **签名时刻 `issued_at`**：工具把签名时的 Unix 秒写进清单。build 35 及以后的清单必须带它，否则服务器（`release add` / `reissue`）和客户端都拒收；客户端还拒收超过 180 天、或比本机时间超前一天以上的清单。所以最新版发布满约 5 个月仍没有新版时，要用同一个安装包重新签名，再 `U release reissue` 续期（见 5.2），否则清单满 180 天后所有设备都不再接受它。清单字段和签名算法见 [architecture.md](architecture.md) 6.1 节。

  **macOS 自动更新需要固定的代码签名身份**：macOS 包是只含一个 `QRDesk.app` 的 zip，其 `CFBundleVersion` 必须等于 build 号，而且每个 build 都要用**同一个**代码签名身份签名（Developer ID，或你自己建的代码签名证书）。未签名的 app 无法发布为自动更新（工具会拒绝）；ad-hoc 签名（`codesign -s -`）的指定要求随每个 build 变化，客户端会拒收，升级后屏幕录制、辅助功能授权也会失效。签名方法见 [build.md](build.md) 2.2 节。工具必须在 Mac 上运行，才能核对 app 并把它的指定要求（`macos_requirement`）写进清单；在别的系统上签 macOS 包会直接报错，除非加 `--no-macos-requirement`（这样客户端就不核对签名身份，安全性较低，不建议）。
- build 号必须严格递增，撤回过的号也不要复用。

### 5.2 渠道与灰度

```bash
U release target <设备ID> test      # 这台设备收测试版
U release target <设备ID> stable    # 回到正式渠道（默认）
U release reissue /tmp/qrd-b38-stable/manifest.json /tmp/qrd-b38-stable/manifest.sig --pubkey <发布公钥>   # 换成重新签名的清单（转正式、续期）
U release withdraw macos-arm64 26   # 撤回，不再分发
U release status                    # 每台设备的 build 与最近一次升级结果
```

服务器对“有没有新版本”的回答缓存 60 秒；设备在心跳时得知新版本，通常两三分钟内显示提示。

- **测试版转正式**：渠道写在签名清单里，客户端会核对，所以不能只改服务器上的记录。用**同一个安装包**、`--channel stable` 重新签名，再 `U release reissue <新 manifest.json> <新 manifest.sig> --pubkey <发布公钥>`。`reissue` 验证签名，并要求新清单的文件名、大小、sha256、版本与原来的完全相同（更新说明、`--min-from` 可以改），然后替换清单与签名，渠道跟随新清单。对带 `issued_at` 的测试版，`U release promote` 和管理台的“转正式”会拒绝（`needs_resign`）；不带 `issued_at` 的旧清单仍可用 `U release promote <平台> <build>`。所有 `release` 子命令出错时退出码为 1，错误写到 stderr。
- **续期**：同样用同一安装包重新签名（渠道不变）后 `release reissue`，清单的 `issued_at` 就更新为新的签名时刻。
- **设备记住渠道**：设备第一次检查更新时记住服务器告诉它的渠道（本机选项 `qrd-update-channel`），之后正式渠道的设备只接受正式版清单。把已经检查过更新的设备从正式改到测试时，除了 `release target <设备ID> test`，还要在那台设备上设 `--option qrd-update-channel test`（macOS 用 `sudo -H`，Windows 用管理员命令行）；从测试改回正式只改服务器即可。新设备最好在第一次检查更新前就 `release target`。

### 5.3 设备什么时候升级

- 开了自动更新的设备：本地时间 2–5 点、没有会话时自动安装。
- 其他时间：用户点导航栏的“新版本 bN”；或同账号的控制端在设备卡片菜单“升级”、会话菜单“升级此设备”推送。
- 安装后 5 分钟内新版本没能确认健康就自动回滚，`release status` 里显示 `rolled_back`。

## 6. 备份与恢复

### 6.1 开启加密备份

备份由 `age` 加密，服务器上只有**公钥**，解密用的私钥离线保存，所以备份文件被拿走也无法读取。

```bash
sudo apt install age
# 在你自己的电脑上生成密钥对，私钥离线保存（例如密码管理器），不要放到服务器上
age-keygen -o backup-identity.txt          # 输出里的 "public key: age1..." 是公钥
# 服务器上：
echo 'age1...' | sudo -u qrdesk tee /home/QRDServer/data/backup-recipients.txt
sudo cp server/systemd/qrdesk-backup.service server/systemd/qrdesk-backup.timer /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now qrdesk-backup.timer
sudo systemctl start qrdesk-backup.service && ls -l /home/QRDServer/backup/
```

每天 03:30 备份一次，保留最近 14 份。备份包括：数据库（`VACUUM INTO` 的一致副本）、服务器密钥对、`release.pub`、`.env`、`secret.key`（解开数据库里的 DDNS Secret 和两步验证密钥，第 8.2、8.7 节）、TLS 文件、每个版本的清单与签名（不含安装包本身，安装包请另行归档）。Key 绑定证书 `qrd-tls-pinned.crt` / `.key` 不在备份里，也不需要：服务启动时会重新生成（指纹会变，见 [install-server.md](install-server.md) 第 4 节）。备份还包括中继的 `blacklist.txt`、`blocklist.txt`（有的话）。

用 `install.sh` 安装或升级时，如果 `data/backup-recipients.txt` 已经存在、并且装了 `age`，脚本会自动启用 `qrdesk-backup.timer`；否则在结尾明确提示“not enabled”及原因（已启用的定时器不会被关掉）。

备份文件默认权限 0640（属 `qrdesk`），写入中的 `.part` 文件为 0600，新建的备份目录为 0750，备份单元设了 `UMask=0027`。要改文件权限，在 `qrdesk-backup.service` 的 drop-in 里设 `Environment=QRD_BACKUP_FILE_MODE=0600|0640|0644`（其他值按 0640）。

### 6.2 只读拉取备份（可选）

`server/systemd/qrdesk-backup-serve` 是一个 SSH 强制命令：给一个只读账号 `qrdesk-backup` 的 `authorized_keys` 写上

```
restrict,command="/usr/local/bin/qrdesk-backup-serve" ssh-ed25519 AAAA... backup-pull
```

这把密钥就只能 `list` 备份和 `get <文件名>`，不能执行其他命令。

这个账号要能读备份文件：加入 `qrdesk` 组会顺带能读 `data/`，不建议。备份目录是 0750、文件 0640，可以用 ACL 只放行它：`setfacl -m u:qrdesk-backup:rx /home/QRDServer/backup`，再加默认 ACL 让以后的文件也能读：`setfacl -d -m u:qrdesk-backup:r /home/QRDServer/backup`。只靠“其他人”位读文件时，改设 `QRD_BACKUP_FILE_MODE=0644`。

### 6.3 恢复

1. 按 [install-server.md](install-server.md) 装好同版本或更新版本的服务端，**先不要启动**。
2. 在保存私钥的电脑上解密：`age -d -i backup-identity.txt qrdesk-backup-<时间>.tar.gz.age | tar xzf - -C <临时目录>`，查看其中的 `BACKUP-INFO.txt`，把目录拷到服务器上只有 root 能进的位置，例如 `/root/qrd-restore`（不要放在 `/tmp` 这类人人可写的目录：别人可以预先放好同名目录，换掉要恢复的数据库和私钥）。
3. 在服务器上（root）：

```bash
systemctl stop QRDeskServer
D=/home/QRDServer/data; R=/root/qrd-restore
install -o qrdesk -g qrdesk -m 0644 $R/db_v2.sqlite3 $D/db_v2.sqlite3
rm -f $D/db_v2.sqlite3-wal $D/db_v2.sqlite3-shm
install -o qrdesk -g qrdesk -m 0600 $R/id_ed25519 $D/
install -o qrdesk -g qrdesk -m 0644 $R/id_ed25519.pub $D/
[ -f $R/release.pub ] && install -o qrdesk -g qrdesk -m 0644 $R/release.pub $D/
[ -f $R/.env ] && install -o qrdesk -g qrdesk -m 0600 $R/.env $D/
[ -f $R/secret.key ] && install -o qrdesk -g qrdesk -m 0600 $R/secret.key $D/
[ -d $R/releases ] && cp -r $R/releases $D/ && chown -R qrdesk:qrdesk $D/releases
install -o root -g qrdesk -m 0640 $R/tls/key.pem /home/QRDServer/tls/
install -o root -g qrdesk -m 0644 $R/tls/fullchain.pem /home/QRDServer/tls/
(cd $D && sudo -u qrdesk /home/QRDServer/bin/QRDesk-utils peer proof-reset --migrate)   # 让每台设备都能重新登记一次：备份之后可能有设备换过密钥
systemctl start QRDeskServer
shred -u $R/id_ed25519 $R/tls/key.pem; rm -rf $R
```

4. 备份只含清单和签名，不含安装包。把归档里的每个安装包放进 `/home/QRDServer/data/releases/<平台>/<build>/`（文件名与该目录 `manifest.json` 里的 `file` 相同），并 `chown qrdesk:qrdesk`。不能用 `release add` 重新发布：数据库里已有这些 build，会被拒绝。找不到安装包的版本用 `U release withdraw <平台> <build>` 撤回。

**`id_ed25519` 必须恢复成原来那份**：它对应所有客户端里填的 Key，换了就得逐台修改客户端配置。`secret.key` 要和数据库一起恢复，否则数据库里的 DDNS Secret 解不开，要在管理台重新填；开了两步验证的账号也要 `U user totp reset` 后重新绑定。备份之后用掉的恢复码在恢复后会重新有效，有顾虑时同样重置。

建议每季度做一次恢复演练：在一台临时机器上按上面步骤恢复，确认能登录、设备名册和访问记录完整。

## 7. 升级服务端

**推荐用 `upgrade.sh`**（只用于升级，首次安装用 `install.sh`）。在新版本的目录里（源码目录 `server/`，编译之后；或解开的发布包）执行：

```bash
sudo ./upgrade.sh --dry-run      # 只做升级前的检查，不动正在运行的服务和数据
sudo ./upgrade.sh                # 升级 QRDeskServer，不影响中继会话
sudo ./upgrade.sh --restart-relay # 中继也要换成新版本时；有人连着中继就不会开始
```

它依次做这些事：

1. 升级前检查：服务在运行、各端口有正常应答、磁盘空间够，完整检查一遍正在用的数据库，并在副本上试一次结构升级。任何一项不通过就停下，不动正在运行的服务和数据。需要的空间约为数据库的 5 倍加 300 MB。
2. 停服务，把旧程序和数据库存到 `/home/QRDServer/upgrade/<时间>/`，换程序，启动。停机通常只有几秒。
3. 检查新版本：服务没有反复重启、升级前有应答的端口都照样应答、注册端口的 UDP 也有应答、接口的签名正确、数据库结构和完整性正常，连续 45 秒没有问题才算通过。新版本必须在 `--wait` 秒内开始应答，默认 90 秒，并按副本试升级花的时间自动放宽。
4. 不通过就自动换回旧程序并启动；数据库结构已经改变时连数据库一起恢复，新版本用过的数据库留在同一目录。配了主备服务器时只换回程序、不动数据库（数据库损坏时除外），并写明要连数据库一起退回该怎么做。用了 `--restart-relay` 而只有新中继不正常时，只退回中继。

全部如愿时，屏幕最后一行以 `SUCCESS:` 开头，用中英文说明服务端和中继的结果；没有这一行就是没有全部成功。升级或退回已完成、但有端口没有正常应答、或检查工具没跑成而没能检查时，最后一行以 `DONE, BUT CHECK THIS:` 开头并写明是哪些端口、哪种情况，退出码仍是 0。退出码：0 成功；1 没有开始，没有动正在运行的服务和数据；2 服务端在运行，但没有全部如愿（停过服务但什么都没换又启动了、新版本不正常已退回、只有中继退回，或退回没做完）；3 服务端或中继不正常（包括启动后通过了检查、之后又停了），或没能检查中继。2 和 3 按屏幕提示和 `upgrade.log` 处理。检查期间 SSH 断开不影响它做完。

升级中途断电或被强行终止时，再次运行会先提示“没有做完”，并给出两条可以直接执行的命令：`--continue` 接着检查新版本，`--rollback <时间>` 直接退回。断电以后服务可能又运行了一段时间，所以 `--continue` 不会丢掉这期间写入的数据：数据库还是旧结构的，先重新保存一份再换程序；新版本已经改过结构的，检查不通过时只换回旧程序、不动数据库，并写明要连数据库一起退回该执行什么命令。

以后要退回：`sudo ./upgrade.sh --list` 看有哪些版本（只留最近 3 次，另加最近一次失败的），`sudo ./upgrade.sh --rollback <时间>` 退回；请一律用最新安装包里的 `upgrade.sh`；安装包都已删掉时，才用保存在 `/home/QRDServer/upgrade/<时间>/upgrade.sh` 的那份（取时间最新的；b82 及以前的没有下面的动态验证码提示，也没有最后的结论行）。数据库结构在那次升级时变过的，或者现有数据库丢失、损坏时，会连数据库一起恢复，**升级以后写入的数据都会丢失**，脚本会先说明并要你输入 `yes`；现有数据库是版本 13 及以上时，保存之后对动态验证码做的更改（换验证器、关闭、旧手机丢失）也会撤销，旧手机重新有效，退回后请立即检查这些账号；被换下的数据库留在同一目录。其他情况只换回程序、不动数据库；一定要连数据库一起退回时加 `--with-database`（配了主备服务器时，先停另一台的 QRDeskServer，见屏幕提示）。退回以后只要求服务正常运行并应答；与当年保存时应答不同的端口会列出来，是你后来改过端口或关了接口就不用管。退回没做完时，排除原因后再执行一次同样的命令。

**升级到 build 85–87 时：**

- 数据库结构不变，仍是 v14；从 build 84 升级可以只换程序，退回 build 84 也不用恢复数据库。
- 中继建议一起换（`--restart-relay`；其他主机上的中继逐台换）：经中继的 UDP 会话完全空闲、对方又已掉线时，新中继按“中断”结束，而不是像正常结束那样安静地关掉。
- 管理台：停用自己、而自己是最后一位开启了两步验证的启用管理员时，要填动态码。升级时开着的旧管理台页面会收到拒绝，刷新即可。
- 客户端不依赖新服务端，先后都可以。

**升级到 build 84 时：**

- 中继也要换（`--restart-relay`；其他主机上的中继逐台换）。只换 QRDeskServer 时，经中继的端口转发仍按旧中继的规则：接收的程序停读约 30 秒就断开，空闲的 WebSocket 连接在一部分版本组合下约半分钟断开。中继是 build 84 时，停读两分钟以内不断开，与客户端版本无关；空闲的 WebSocket 连接在两端都是 build 77 或更新时不断开。一端断网时，空闲的转发约 30 秒、正在传输的约 45 秒后结束，从断网算起最多约 60 秒；25 秒以内的断网一般不影响。笔记本睡眠超过约 45–60 秒，经中继的空闲转发会断开，醒来后重连即可。
- 中继用 `-k _` 时，运行它的账号要能读 `data/id_ed25519`。以前读不到也能启动，只是不核对 Key；build 84 起会直接退出。升级前检查（`install.sh` 装的账号是 `qrdesk`）：`sudo -u qrdesk test -r /home/QRDServer/data/id_ed25519 && echo ok`。不通过时改正属主和权限，或者改用 `-k <服务器公钥>`。
- 数据库升到结构 v14，只增加表。升级时已经是管理员的账号照旧登录，以后新设的要先开启两步验证（第 8.8 节）。
- 退回 build 83 时如果没有恢复数据库（主备服务器，或用过 `--continue`），build 83 不检查两步验证的要求；那期间取消又设回的管理员，再升级后仍算升级前的管理员，请给他们开启两步验证。

服务自己在升级数据库结构之前，还会在 `data/` 里留一份 `db_v2.sqlite3.pre-v<版本>-<时间>.bak`。它只保留最新 3 份，更早的在下次结构升级时自动删除；确认新版本没有问题后，也可以手工删掉。

它不改服务文件、drop-in、证书和密钥；接口有意关闭时加 `--no-api-check`；`DB_URL` 指到别处的安装不能用它。下面是手工做法。

1. 编译新版本（[build.md](build.md)），先在测试机上跑 `cargo test`。
2. 把新二进制装到 `/home/QRDServer/bin/`（先备份旧的，例如 `cp -p QRDeskServer QRDeskServer.prev`）：用 `sudo install -o root -g root -m 0755 <新程序> /home/QRDServer/bin/`，或先 `rm` 再拷贝。程序在运行时直接 `cp` 覆盖会失败（`Text file busy`）。从 v1.0.3 或更早版本手工升级时，还要改日志目录并换上新的 logrotate 文件：`chown root:qrdesk /home/QRDServer/logs && chmod 750 /home/QRDServer/logs`，再 `cp server/systemd/qrdeskserver.logrotate /etc/logrotate.d/qrdeskserver`。从 v1.0.4 或更早版本手工升级时，还要 `chmod 600 /home/QRDServer/data/id_ed25519`（旧版按 umask 写成 0644），并按 [install-server.md](install-server.md) 第 5 节装上 logrotate 每小时检查的 drop-in（`install.sh` 会自动做这两件事）。
3. `systemctl restart QRDeskServer`；中继有改动时，确认没有中继会话后再 `systemctl restart QRDeskRelay`。
4. `U doctor --host rd.example.com`，并看日志里有没有 `ERROR`。

用 `install.sh` 安装的，在 `server/` 下重新运行同样的 `install.sh` 命令即可完成第 2、3 步（旧程序留一份 `.prev`；中继要重启时加 `--restart-relay`）。

数据库结构有变化时服务启动时自动迁移；`QRDesk-utils` 遇到旧结构会拒绝操作并提示先启动服务。

配了主备 ID 服务器（第 8.4 节）时，先升级备用、再升级主服务器，两台要升级到同一版本：集群请求的签名格式随版本变化，版本不同的两台会互相拒绝（告警 2014）。

### 7.1 版本兼容

- 服务端与客户端尽量用同一版本的源码编译。客户端按服务器签名的 caps 隐藏服务器不支持的功能，所以先升级服务端、后升级客户端最稳妥；反过来，新客户端连旧服务端也只是缺少新功能（例如 IPv6 直连、本机唤醒判断）。详见 [architecture.md](architecture.md) 第 10 节。
- 兼容开关的默认值是最严格的：`QRD_LOGIN_PLAIN=N`（登录必须加密）、`QRD_RDV_ONLY=Y`（信令只认登录时签发的 rdv 凭据）、`QRD_RDV_RAW=N`（只认一次性证明）、`QRD_LISTPEERS_TOKEN=Y`（取设备名册必须登录）。所有 QRDesk 客户端都满足这些要求。如果 drop-in 或 `.env` 里还留着放宽这些开关的旧设置，删掉后重启服务。
- 另两个开关默认也是严格的：`QRD_RDV_P1=N`（同账号免密只认绑定请求方设备的新式证明）、`QRD_SIG_NONCE=Y`（设备签名请求必须带 nonce）。所有 QRDesk 客户端都满足。不支持新式证明和 nonce 签名的旧客户端无法检查更新（只能手动安装新版），连同账号设备也要输密码；为它们设 `QRD_RDV_P1=Y`、`QRD_SIG_NONCE=N` 会降低安全性，不建议。
- `QRD_RELAY_REQUIRE_KEY` 默认 `N`。设为 `Y` 后，不带 Key 的中继请求一律拒绝（“Key mismatch”），与打洞请求一致；当前的客户端都在这条请求里带 Key，更早的测试版控制端设 `Y` 后不能再经服务器走中继（打洞和直连不受影响）。全部设备都更新后再打开；服务器没有用 `-k` 启动时无效。
- 信令与中继有连接数上限（回环不受限，IPv6 按 /64 计一个来源）：`QRD_SIGNAL_MAX_CONN` / `QRD_SIGNAL_CONN_PER_MIN` 默认 8192 / 240（总数 / 每个来源每分钟新建），`QRD_RELAY_MAX_CONN` / `QRD_RELAY_CONN_PER_MIN` 默认 4096 / 120。每个来源同时最多持有 256 条（`QRD_SIGNAL_MAX_PER_SOURCE`、`QRD_RELAY_MAX_PER_SOURCE`）。设备非常多或很多设备在同一出口地址后面时再调大。
- 回环上的文本运行时控制台默认关闭（`QRD_RUNTIME_CONSOLE=N`），运维请用管理台和 `U`。
- 上游 RustDesk 客户端不在支持范围，在默认设置下无法登录或取设备名册。

## 8. 网页管理台

在 drop-in 里加 `QRD_ADMIN_WEB=Y`（默认只允许本机访问；内网访问加 `QRD_ADMIN_WEB_ALLOW=192.168.1.0/24,...`），重启服务后访问 `https://rd.example.com:21120/admin/`，用管理员账号登录。页面：首页、设备、活动（访问记录、告警）、账号（账号、登录会话）、版本发布（版本、更新状态）、网络（中继、ID 服务器、临时限制、DDNS）、系统（健康检查、证书、备份、服务配置、管理台访问、操作日志）。访问记录可导出 CSV；中继见第 8.3 节，DDNS 见第 8.2 节，管理台访问见第 8.1 节。

用 IP 打开（如 `https://192.168.1.10:21120/admin/`）时，服务器给出的是 Key 绑定证书，浏览器会提示连接不安全。在浏览器的证书详情里核对 SHA-256 指纹，与 `U doctor` 的“Key-bound TLS certificate”一节或服务启动日志（`key-bound TLS certificate SHA-256 …`）一致后再继续。想彻底消除提示，就给服务器配域名和 CA 证书，用域名打开。

可在页面上做的修改（其余仍用 `U`）：

| 页面 | 操作 |
|---|---|
| 账号 | 新建账号、重置密码、启用 / 停用（不能停用最后一个启用的管理员）、删除、授予 / 取消管理员、管理两步验证和临时登录码、规定哪些账号必须开启（第 8.8 节） |
| 设备 | 绑定到账号、解绑、在正式 / 测试渠道之间切换、登记网卡 MAC（远程唤醒用）、推送升级 |
| 版本 | 上传已签名的版本（安装包 + 清单 + 签名，检查同 `release add`；需要服务器配置了发布公钥）、把测试版转为正式版（需要重新签名的版本会提示 `needs_resign`，改用 `release reissue`）、撤回 |
| 活动 › 告警 | 标记已处理；首页显示未处理告警数；从告警直接限制来源地址或设备 |
| 网络 › 临时限制 | 新建、修改、提前解除（第 8.5 节） |
| 中继 | 添加、修改、启用 / 停用、删除中继，测试（从服务器测 TCP 和 UDP），生成、换新、撤销报到令牌 |
| 网络 › ID 服务器 | 添加、修改、启用 / 停用、删除备用 ID 服务器（第 8.4 节） |
| 系统 › 证书、备份、服务配置 | 生成证书请求、上传和发布证书、回滚，ACME 自动续签；立即备份；改部分服务设置并重启服务 |
| DDNS | 新建、改名、删除配置，保存 Secret，测试（只读），立即更新，启用 / 停用 |
| 系统 › 管理台访问 | 管理台白名单：添加、移除局域网地址或网段 |

修改分三级：日常操作输入一次密码后 10 分钟内不用再输，一般修改 5 分钟内不用再输；不易撤销的操作（删除账号或设备、授予或取消管理员、改白名单、撤回版本、发布或回滚证书、重启服务等）每次都要密码，并再次输入操作对象。密码输错计入登录限流与锁定，请求还要带会话的 CSRF 令牌。修改立即生效（等同 `kill -USR1`），并记为告警 2004“网页管理台操作”推送给管理员；标记告警已处理只记录、不推送。重置自己的密码会结束当前网页会话，需重新登录。

备用服务器（`QRD_ROLE=backup`，第 8.4 节）的管理台页头标“备用服务器”，只能在主服务器上做的修改回 `backup_readonly`。管理台和登录页的页脚有源代码链接（AGPL-3.0 第 13 条）；客户端安装包和 zip 里也带 `LICENSE.txt`、`THIRD_PARTY_LICENSES.txt`、`SOURCE.txt`。

### 8.1 访问控制（管理台白名单）

管理台只回应允许的来源，其余一律 404。允许的来源是下面三项的合并：

- 服务器本机（回环），永远允许，所以白名单改错了也不会把自己锁在外面；
- drop-in 里的 `QRD_ADMIN_WEB_ALLOW`（逗号或空格分隔的地址或网段），可以写任何地址，包括公网地址；
- 管理台“系统 › 管理台访问”里的白名单：只能加局域网范围内的地址或网段（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`fc00::/7`、`fe80::/10`），最多 64 条，可带备注。页面同时只读显示 `QRD_ADMIN_WEB_ALLOW` 的值和你当前的地址。

所以第一次可以从服务器本机打开管理台（例如经 SSH 隧道），把办公网段加进白名单，之后从内网直接访问。改白名单每次都要重输密码，并记告警 2004。命令行：

```bash
U admin-allow list
U admin-allow add 192.168.1.0/24 office
U admin-allow rm 192.168.1.0/24
```

来源地址按 `TRUSTED_PROXIES` 处理后的真实地址判断；被拒绝的来源在服务日志里记为 `admin console: <IP> is outside QRD_ADMIN_WEB_ALLOW and the whitelist`。

### 8.2 DDNS

服务器的公网地址会变（例如家庭宽带的 IPv6 前缀）时，QRDeskServer 可以自己把 DNS 记录更新成当前地址，字段与写法参照 ddns-go。在管理台“DDNS”页配置；可以建多套配置（最多 20 套），每套是一个 DNS 服务商账号，加 IPv4、IPv6 两部分。

| 项 | 说明 |
|---|---|
| DNS 服务商 | 阿里云、DNSPod（腾讯云）、Cloudflare、华为云。后三家标“实验”（没有对真实服务验证过）：要先点“测试”并通过，之后 30 分钟内才能启用；新建时先保存为停用 |
| AccessKey ID / Secret | Secret 只写：保存后只显示后 4 位，在数据库里用数据目录的 `secret.key` 加密。Cloudflare 用 API Token，填在 Secret，ID 不用填。建议在服务商处用只有 DNS 权限的子账号 |
| TTL | 自动（服务商默认）、1 分钟、2 分钟、10 分钟、1 小时 |
| IPv4 / IPv6 | 各自启用。获取方式：“网卡”（取本机网卡上的地址）或“接口”（依次访问查询网址，只接受 https，取返回内容里第一个合法地址）。IPv4 的结果必须是公网地址：私网、CGNAT（`100.64.0.0/10`）、回环等一律不更新 |
| 地址选择（IPv6） | 留空为自动：只在全局单播地址里挑，临时地址和已废弃地址不算候选，SLAAC 稳定地址优先，其次 DHCPv6 地址；`@N` 取第 N 个候选；其他内容按正则匹配。页面上实时显示会选中哪个地址 |
| 域名 | 每行一个：`rd.example.com`（自动判断主域）、`rd:example.com`（冒号前是主机名，后面是主域）、`example.com`（主域本身）。留空则这一族不更新；同一域名、同一记录类型不能出现在两套配置里 |
| 检查间隔、与 DNS 比对 | 默认每 60 秒（可设 30–600 秒）取一次本机地址；地址没变时，每 30 次检查读一次服务商的记录核对 |

工作方式：

- 地址变了（或到了比对的次数、或点了“立即更新”）时，对每个域名查现有记录：已经是新地址就不动，不同就修改，没有就新建。
- 用“网卡”方式取 IPv6 时，服务器用选中的地址作源地址访问查询网址，确认外面看到的就是这个地址；上游做了前缀转换时，发布外面看到的那个地址并记警告。
- 失败后按 1、2、4…分钟退避，最长 30 分钟；连续 3 次失败记告警 2010，写入了记录时记告警 2011，两者都推送给管理员。
- 页面的“状态”卡片显示每个域名当前的解析值、本机地址、出站验证结果、上次检查和更新的时间与结果、连续失败次数；“日志”区保留最近 50 条。服务日志里的对应行以 `ddns <配置名> v4:` / `v6:` 开头。

新建与修改以网页为主；命令行用于查看、测试和应急：

```bash
U ddns list                 # 各套配置与上次结果
U ddns show <名称>           # 一套配置与状态（不显示 Secret）
U ddns ifaces               # 网卡、IPv6 地址标签，以及“自动”会选哪个
U ddns secret <名称>         # 交互输入 Secret
U ddns test <名称>           # 登录服务商并读记录，不做修改
U ddns update-now <名称>     # 立即与 DNS 比对
U ddns enable|disable|rm <名称>
```

### 8.3 中继名单与增加中继

QRDeskServer 维护一份中继名单：服务文件 `-r` 给出的中继（管理台上只读，来源显示“服务文件 -r”），加上在管理台“中继”页或用 `U relay add` 添加的中继（最多 32 台）。

- 服务器每 10 秒测一次各中继的 TCP、每分钟测一次 UDP（KCP 握手）；连不上的中继暂时不分配，全部连不上时照常分配。
- 启用并在线的中继经签名的 caps 发给客户端；客户端最多缓存 1 小时，所以名单改动最迟 1 小时后到达所有客户端。
- 客户端自己测到各中继的延迟（第 10 节的 `relay probe:`），打洞时服务器在两端都测到的中继里选延迟之和最小的一台，并附上最多 2 台备选；控制端连不上选中的中继时依次换备选。任一端没有测量数据（较旧的客户端、刚启动）时按轮询分配。被控端本机设置了中继服务器时仍用它自己的设置。
- 控制端请求中继时，服务器只接受名单里启用的中继（`auto` 中继按它最近报到的地址）；名单为空时不做限制。
- 切换与告警：控制端连上选中的中继后，如果还有备选，最多等 30 秒等被控端配对；等不到（或连不上这台中继）就换下一台，并在新的请求里报告刚放弃的那台。同一台中继 30 秒内被报告 2 次，服务器记告警 2016“中继 30 秒内连续连接失败”并推送给管理员（同一台中继 10 分钟最多一次）。较旧的客户端不报告，只是不会触发告警。
- 客户端的“设置 › 网络 › ID/中继服务器”对话框里，中继输入框下面只读列出服务器给的中继：名称、地址、本机测得的延迟、UDP 是否可用、最快的一台；中继输入框留空就使用这些中继。

命令行：`U relay list`、`U relay add <名称> <主机:端口>`、`U relay addr <名称> <主机:端口>`、`U relay enable|disable|rm <名称>`、`U relay test <名称|主机:端口>`。`relay list` 只列在管理台或用 `U` 添加的中继（服务文件 `-r` 的中继只在管理台显示）；`auto` 地址和报到令牌只能在管理台上操作。

**增加一台中继**：

1. 在中继主机上按 [install-server.md](install-server.md) 第 3、5 节建账号和目录，只需要 `QRDeskRelay` 程序和 `QRDeskRelay.service`。把单元文件里的 `-k _` 改成 `-k <服务器公钥>`（主服务器 `id_ed25519.pub` 的内容）：`-k _` 会在这台主机上生成一把新密钥，客户端的配对请求就对不上了。中继不需要服务器私钥。
2. 防火墙放行这台主机的 TCP 和 UDP 21117（[install-server.md](install-server.md) 第 8 节）。
3. 地址固定的中继：在“中继”页点“添加中继”，填名称和 `主机:端口`（IPv6 写成 `[2001:db8::20]:21117`），或执行 `U relay add relay2 rd2.example.com:21117`。用页面上的“测试”或 `U relay test relay2` 从服务器测一次 TCP 和 UDP。
4. 地址会变的中继（例如只有动态 IPv6）：地址填 `auto`（只能在管理台填），再点这一行的“报到令牌”。对话框只显示一次令牌，并给出要写进中继主机 `/etc/systemd/system/QRDeskRelay.service.d/qrd.conf` 的几行：

   ```ini
   [Service]
   Environment=QRD_RELAY_REGISTER=https://rd.example.com:21120
   Environment=QRD_RELAY_TOKEN=<令牌>
   Environment=QRD_RELAY_SERVER_KEY=<服务器公钥>
   Environment=QRD_RELAY_CA=/home/QRDServer/tls/fullchain.pem
   ```

   然后在中继主机上执行 `systemctl daemon-reload && systemctl restart QRDeskRelay`。

   - `QRD_RELAY_REGISTER` 必须是 `https://主机:端口`，不带路径。
   - `QRD_RELAY_CA` 是在系统根证书之外额外信任的 CA 证书（PEM，可以是整条链）。主服务器用公共 CA 证书时删掉这一行；用私有 CA 时，改成中继主机上含该 CA 证书的文件。
   - 用 IP 打开管理台时，对话框给出的地址是 IP（如 `https://192.168.1.10:21120`），并且没有 `QRD_RELAY_CA` 这一行：中继凭 `QRD_RELAY_SERVER_KEY`（服务器公钥，即客户端的 Key）认主服务器的 Key 绑定证书。`QRD_RELAY_SERVER_KEY` 只在 Linux 上支持。
   - 中继每 30 秒报到一次：版本、端口、UDP 是否开启、会话数、当前流量、本机的稳定全局 IPv6 和公网 IPv4。`auto` 中继按报到里第一个可路由的地址分配（没有就用报到连接的来源地址），90 秒没报到就移出名单。
   - 配了备用 ID 服务器（第 8.4 节）时，`auto` 中继要同时向两台报到：`QRD_RELAY_REGISTER` 写成逗号分隔的列表，例如 `https://rd.example.com:21120,https://backup.example.com:21120`，每台一个心跳循环，令牌、`QRD_RELAY_CA`、`QRD_RELAY_SERVER_KEY` 通用；列表里任何一项格式不对时整个报到不启用。
   - 成功时中继日志有 `relay registration: ok, handed out as …`，页面的“报到”列显示“已报到”。“换新令牌”后旧令牌立即失效；“撤销令牌”后这台中继的报到会被拒绝，同时删掉中继主机上的这几行。地址固定的中继也可以配令牌，用来在页面上显示版本、会话数和流量。
5. 客户端不需要任何设置。

### 8.4 主备 ID 服务器

可以再装一台 QRDeskServer 作为**备用 ID 服务器**（热备）：两台共用同一把服务器密钥，账号数据经集群镜像实时同步；主服务器连不上时，客户端自动改用备用服务器注册、建立连接和调用账号接口，用户不需要改任何设置。

**两台的分工**：

| 功能 | 主服务器 | 备用服务器 |
|---|---|---|
| 设备注册、在线状态、打洞、中继分配、签名应答 | ✓ | ✓（设备同时向两台注册） |
| 登录、退出、我的设备、同账号免密、设备绑定 / 解绑 / 改名、地址簿、提醒渠道、黑名单、访问记录与告警处理 | ✓ | ✓（本地写入，经镜像回到主服务器） |
| 新建 / 停用 / 删除账号、改密码、授予管理员；版本发布与分发；中继名单；ID 服务器名单 | ✓ | 拒绝：客户端改密码提示到主服务器上改，管理台回 `backup_readonly`（“这是备用服务器，此项只能在主服务器上修改”），`U` 直接拒绝 |
| 自动更新 | ✓ | 不分发，检查更新回答“没有新版” |
| 临时限制（第 8.5 节） | 在这里设置，同步到备用服务器 | 只生效，不能改 |
| DDNS、管理台白名单、连接方式统计、`secret.key` | 各管各的，不镜像 | 各管各的，不镜像 |

**镜像范围**：账号、登录令牌（网页管理台会话除外）、设备表、访问记录与告警（从加入时刻起）双向同步；中继名单和 ID 服务器名单只从主到备；版本文件不镜像。冲突时以更新时间新的为准，同一毫秒主服务器优先；同一设备 ID 在两台上是不同的安装时保留先注册的一方并记告警 2015。备用服务器第一次连上时会用主服务器的全量快照**整体替换**自己的账号与设备数据。

**步骤**（两台都要是同一版本的服务端，同时升级；端口按默认基准 21116 写）：

1. **先备份两台**：主服务器跑一次 `sudo systemctl start qrdesk-backup.service`；备用服务器把整个 `/home/QRDServer/data/` 拷一份到只有 root 能读的目录（它原有的账号与设备数据会被替换）。
2. **共用服务器密钥**：停备用服务器的 `QRDeskServer`；把主服务器的 `/home/QRDServer/data/id_ed25519` 与 `id_ed25519.pub` 经安全通道（`scp`）拷到备用服务器的同一路径，中转副本用完立刻删除；然后
   ```bash
   sudo chown qrdesk:qrdesk /home/QRDServer/data/id_ed25519*
   sudo chmod 600 /home/QRDServer/data/id_ed25519
   sudo chmod 644 /home/QRDServer/data/id_ed25519.pub
   sudo rm -f /home/QRDServer/data/qrd-tls-pinned.*     # 与旧密钥绑定，启动时自动重新生成
   sha256sum /home/QRDServer/data/id_ed25519.pub          # 两台结果必须相同（只比公钥）
   ```
   备用服务器上的中继，`-k` 和 `QRD_RELAY_SERVER_KEY` 都要改成这把公钥。**这是第二处保存服务器私钥的地方**，备用服务器还会有全部账号的密码哈希，按主服务器同样的级别保护。
3. **证书**：集群通道走 HTTPS（21120），默认接受私有 CA 证书和 Key 绑定证书（两台同 Key，所以对端可以直接写 IP）。私有 CA 的证书不在 `fullchain.pem` 末尾时，把它放到两台的 `/home/QRDServer/tls/ca.pem` 并用 `QRD_CLUSTER_CA` 指向它；对端用公共 CA 证书时设 `QRD_CLUSTER_PUBLIC_CA=Y`。
4. **drop-in**（`/etc/systemd/system/QRDeskServer.service.d/qrd.conf`）：
   ```ini
   # 主服务器
   [Service]
   Environment=QRD_CLUSTER_PEER=https://backup.example.com:21120
   Environment=QRD_CLUSTER_CA=/home/QRDServer/tls/ca.pem
   # 备用服务器的出站地址会变（例如动态 IPv6）时：同一 /64 自动放行，其他网段加在这里
   # Environment=QRD_CLUSTER_ALLOW=2001:db8::/32

   # 备用服务器
   [Service]
   Environment=QRD_ROLE=backup
   Environment=QRD_CLUSTER_PEER=https://rd.example.com:21120
   Environment=QRD_CLUSTER_CA=/home/QRDServer/tls/ca.pem
   ```
   只有 IPv6 的备用服务器还要设 `API_BIND=::`。两台各 `systemctl daemon-reload`，**先启动备用服务器，再重启主服务器**的 `QRDeskServer`（不影响已建立的会话）。
5. **防火墙**：备用服务器对外放行 21116 TCP/UDP、21117 TCP/UDP（若在本机跑中继）、21120 TCP（客户端在主服务器不可用时要调用它的账号接口）。集群请求只认 `QRD_CLUSTER_PEER` 解析出的地址（IPv6 同一 /64 也算）加 `QRD_CLUSTER_ALLOW`，并且要用服务器密钥签名，不必另外限制 21120。两台之间的 21120 要互通。
6. **检查同步**：两台各运行 `U cluster status`：`role` 分别是 primary / backup，`state` 为 `ok`；备用服务器日志里有一次 `cluster: replaced the account data with the primary's snapshot (…)`。管理台“自检”页的“主备镜像”一节显示同样的状态。在主服务器管理台改一个设备名，几秒内在备用服务器上能看到。
7. **登记 ID 服务器名单**（只能在主服务器上）：
   ```bash
   U idsrv add backup1 backup.example.com:21116                 # API 默认是同一主机的 21120
   # 或者：信令用 IPv6 地址，API 另行指定
   # U idsrv add backup1 [2001:db8::20]:21116 https://backup.example.com:21120
   U idsrv list
   U idsrv edit|enable|disable|rm …
   ```
   或在管理台“网络 › ID 服务器”页添加。名单随签名的 caps 下发，客户端最迟 1 小时后拿到，在“设置 › 网络 › ID/中继服务器”里显示为“来自服务器”的一行。
8. **地址为 `auto` 的中继**：中继的在线状态和当前地址不镜像，只有它报到的那台服务器知道。让它同时向两台报到：`QRD_RELAY_REGISTER=https://rd.example.com:21120,https://backup.example.com:21120`（逗号分隔，每台一个心跳循环；令牌、`QRD_RELAY_CA`、`QRD_RELAY_SERVER_KEY` 两台通用）。地址固定的中继不用改，两台各自检查。
9. **验收**：停主服务器的 `QRDeskServer` 后，主控端约 3 秒后经备用服务器连上被控端；“我的设备”照常显示，改密码提示到主服务器上改。启动主服务器后，客户端账号接口 60 秒内切回，停机期间在备用服务器上做的绑定、改名出现在主服务器上。

**客户端的行为**：被控端向主、备每台都注册，一台断开只重连那一台；主控端先给主服务器 3 秒，再依次试备用服务器（各 3 秒），都不通时再给主服务器完整的超时。账号接口连不上主服务器（或回 5xx）时换到第一台能应答的备用服务器，之后每 60 秒试一次主服务器，恢复后切回；登录令牌两边都认，不用重新登录。用户也可以在“设置 › 网络 › ID/中继服务器”里用“+”手动加备用服务器，只有用同一把 Key 签名应答的才能保存。不支持备用服务器的旧客户端只连主服务器，主服务器停机时连不上。

**告警**：2012 集群对端不可达（连续 3 次拉取失败）或已恢复，推送给管理员；2014 集群请求被拒绝（签名或来源不对，同一来源 10 分钟记一次，只记录）；2015 同一设备 ID 在两台上是不同的安装，推送给管理员。

**命令**：`U cluster status`；`U cluster resync`（在备用服务器上：下次拉取时重新取全量快照；在主服务器上：跳过备用服务器较早的改动，从它当前的位置接着读）。

**回退**：两台 drop-in 删掉上面几行，`daemon-reload` 后重启，主服务器上 `U idsrv rm backup1`。备用服务器要回到独立服务器时，从第 1 步的备份恢复它原来的 `id_ed25519*` 和数据库。

**密钥泄露预案**：怀疑服务器私钥外泄时，两台要一起换钥：停掉主服务器的 `QRDeskServer` 和 `QRDeskRelay`，把 `id_ed25519` 和 `id_ed25519.pub` **一起**移出数据目录（只移走私钥，服务会拒绝启动），先启动 `QRDeskServer`，它会生成新的一对，再启动 `QRDeskRelay`；然后把两个文件拷到另一台：先停掉那边的两个服务，按上面第 2 步拷贝并设好属主和权限，删掉那边的 `qrd-tls-pinned.*`，再启动。其他主机上的中继，把 `-k` 和 `QRD_RELAY_SERVER_KEY` 都改成新公钥。所有客户端改填新 Key。数据目录里如果有断电残留的 `id_ed25519.new-*`，用 `rm` 删除，不要用 `shred` 或其他方式覆盖：它可能就是正在使用的私钥的另一个名字。备用服务器退役时删除它上面的 `id_ed25519`，并在主服务器上 `U idsrv rm`。

### 8.5 临时限制

“网络 › 临时限制”让某个来源地址（或网段）或者某台设备在一段时间内不能通过本服务器发起连接，例如有人在反复猜密码时。告警页和设备页也有“临时限制”按钮，会带上相应的地址或设备 ID。每条都要写原因和期限（1 小时到 90 天），到期自动失效，也可以提前解除；最多同时 500 条。

被限制以后：

- 来源地址：不能登录账号、不能改密码，不能请求打洞和中继，不能登录网页入口或从网页入口发起会话；
- 设备：不能连出，也不能被连入。可以同时断开正在控制它的会话。

有意不受影响的：设备注册与在线状态、心跳、更新、网页管理台（管理员不会把自己锁在外面）、已经在进行的会话。对方只看到服务器不允许这次连接，看不到原因和期限。

管不到的情况：

- 同一局域网里直接用 IP 地址连接的会话不经过服务器；
- 换一个公网 IP 就绕过了来源限制。IPv6 按 /64 限制，单个地址会自动扩成 /64；
- 设备限制只认服务器能确认的身份：它被别人连接时，以及它登录了账号去连接别人时。没有登录账号的控制端不会说明自己是哪台设备，受限的设备不登录账号时仍可能连出去；要拦这种电脑，请限制来源；
- 更改设备 ID 以后，原来的限制对这台设备不再有效。

限制内网地址，或者有 3 台以上设备在用的地址时，会先告诉你最近一天内有多少台设备从那里注册过（现在离线的也算；服务端刚启动不久时数字可能偏小），再确认一次才生效。内网地址可能是路由器，它后面的所有人都会受影响。

本机、你自己当前的地址、可信代理、中继和主备的另一台不能被限制。配了主备时在主服务器上设置；两台都升级到支持这项功能的版本**之前**设的限制不会补传给备用服务器，要重新设一次，或在备用服务器上执行 `U cluster resync`。

### 8.6 负载与连接方式

首页的负载卡片显示本机的 CPU、负载和内存，服务程序的 CPU、内存（和上限）、打开的文件数，各端口的连接数，在线设备、浏览器会话，以及各中继的会话数和流量，页面打开时每 10 秒更新一次。数据来自 Linux 的 `/proc` 和 cgroup；读不到的显示“—”。内存超过上限的 85% 或打开的文件超过上限的 80% 达到 1 分钟时，卡片标黄。只看当前情况，不保存历史。

设 `QRD_PATH_STATS=Y`（默认关闭）并重启后，首页多一张图：最近 30 天每天的会话有多少直连、多少走中继、多少来自网页入口，以及没有直连的原因。控制端（b77 起）在会话结束时上报一次。服务器只存每天各类会话的次数：**不存设备 ID、对端、IP 地址和具体时刻**，也不写进日志；保留 400 天，两台服务器各记各的。局域网里直接按地址连接、连接时也没有用到服务器的会话不一定计入，不足 5 秒的不计。

### 8.7 浏览器控制（网页入口）

用户不装客户端，用浏览器打开 `https://control.example.com:41121/web/`，登录后控制自己账号里的设备。默认关闭；开启步骤见 [install-server.md](install-server.md) 第 7.1 节，原理和安全边界见 [architecture.md](architecture.md) 第 7.2 节。

**绑定动态码**（每个账号一次）：

1. 管理员在管理台“账号”页打开这个账号，点“开启…”：用户在旁边时让他当场扫码，否则发一条绑定链接（24 小时内有效，只能用一次）。管理员自己要先开启（第 8.8 节）。也可以在服务器上用 `U user totp bind alice` 签发绑定码，只显示一次。
2. 用绑定码时，用户在网页点“首次使用或重新绑定验证器”，输入账号、密码和绑定码，用验证器应用扫码，填入 6 位验证码。
3. 页面给出 10 个恢复码，只显示一次，每个只能用一次；手机丢了时用它登录。

然后在每台要控制的设备上打开“设置 › 本机被控 › 允许从浏览器控制本机”（默认关，不能远程代开）；需要时再打开“仍然需要本机密码”。

**日常**：

- 登录最长 8 小时、闲置 30 分钟失效；停用账号、改密码、`U token revoke` 立即结束登录和会话。
- 24 小时内输错 10 次验证码后只收恢复码。用户登录后可以在页面上方的“两步验证”里自己换手机、换恢复码。手机不在身边、手机丢了的做法见第 8.8 节；`U user totp status alice` 看状态。
- 两步验证管网页入口，对管理员还管管理台（第 8.8 节）；QRDesk 客户端仍只用密码登录。
- 会话总走中继并经过 QRDeskServer，占用服务器带宽；默认同时 16 个，每个账号和每个来源地址各 4 个。用量看管理台首页的负载卡片。
- 证书由管理台自动续签，剩 14、7、3、1、0 天时提醒；也可以在“系统 › 证书”里手工续签。

**关闭**：把 drop-in 里的 `QRD_WEB` 删掉或设为 `N`，`daemon-reload` 并重启 QRDeskServer；再收回 TCP 41121 的防火墙规则和路由器转发，删掉不用的 DNS 记录。进行中的浏览器会话会断开，其他功能不受影响。公开证书日志里的主机名无法撤回。只停一台设备：在那台设备上关掉开关；只停一个账号：`U user totp reset alice`。

### 8.8 管理员的两步验证与要求

管理员开启两步验证后，登录管理台要密码加动态码。建议至少两位管理员开启。

**开启**：第一位在服务器上运行 `U user totp bind <名称>`，在管理台登录页点“首次绑定验证器”。其他人由已开启的管理员在“账号”页开启。升级到 build 84 时已经是管理员、之后一直是管理员的，没有开启时仍只要密码；其他管理员在已有启用的管理员开启之后，要先开启才能登录。取消后又设回的按新设的算。

**手机**：

| 情形 | 做法 |
|---|---|
| 换手机，旧手机还能用 | 管理员在“我的安全”里换；普通账号在网页入口的“两步验证”里换。不要为此用 `user totp reset`，它会关闭两步验证 |
| 手机不在身边 | 用恢复码；没有恢复码时，由另一位已开启的管理员在该账号上点“签发临时登录码…”。它 1 小时内有效，只能登录一次，还要本人的密码；不能用来换手机，也不能给自己签发 |
| 手机丢了 | 另一位管理员在该账号上点“更换…”，选“旧手机丢了或不安全” |
| 没有别的管理员能帮忙 | `U user totp reset <名称>`，再 `U user totp bind <名称>` |

**要求开启**：“账号”页的“两步验证要求”，可选不强制、所有管理员、所有账号或指定的账号，宽限期为立即、7 天或 30 天。每次更改都要密码和手机上的动态码，保存前会列出受影响的账号。到期后，没有开启的账号不能登录管理台和网页入口；QRDesk 客户端不受影响。没有任何启用的管理员开启两步验证时，这些要求暂停生效，免得谁都进不去。服务器上的 `U user totp bind` 任何时候都能用来恢复。

**备用服务器**：密钥、临时登录码和要求都不镜像，管理员要在备用服务器上用 `U user totp bind` 另外绑定。备用服务器的数据库由 build 84 或更新版本新建时，主服务器上只要有一位管理员开启了，没有开启的管理员就不能登录备用服务器的管理台；请至少让一位管理员提前绑定好。改用备用服务器当主服务器后，要重新设置要求。

## 9. 常见问题

| 现象 | 检查 |
|---|---|
| 客户端向导报“Key 不正确” | Key 是否就是 `id_ed25519.pub` 的内容；服务是否用 `-k _` 启动 |
| 向导报证书问题 | 填的是域名时：证书是否覆盖该域名、是否过期；公开编译的客户端只认公共 CA。填的是 IP 时：是否填了 Key（用 IP 必须填）；服务端是否关了 Key 绑定证书（`QRD_TLS_PINNED=N`），用 `U doctor` 看“Key-bound TLS certificate”一节 |
| 向导报“服务器证书绑定的是另一个 Key” | 客户端填的 Key 与这台服务器的 `id_ed25519.pub` 不一致，或者连到的不是你的服务器 |
| 日志里有“cannot be opened, trying again” | 这个端口正被别的程序占用（`ss -lntup` 查是谁）。其他端口照常工作；占用解除后 5 秒左右自动打开，日志里有“is open now”，不用重启。适用于管理台和账号接口的端口、各 UDP 端口；主 UDP 端口没打开时，`/api/health` 返回 503，管理台健康检查的“自检：信令应答”不正常，超过 3 分钟会告警。这时客户端不会因此切到备用服务器（账号接口请求失败才会），已在备用上的也不会切回来 |
| UDP 中继不通（警告） | 防火墙 / 路由器是否放行中继端口的 UDP；不通时自动退回 TCP 中继 |
| 管理台打不开（404） | 是否设了 `QRD_ADMIN_WEB=Y`；用的是否 HTTPS 端口（明文端口不提供管理台）；来源地址是否在 `QRD_ADMIN_WEB_ALLOW` 或白名单里（第 8.1 节），服务日志里有 `admin console: <IP> is outside QRD_ADMIN_WEB_ALLOW and the whitelist`；经反向代理访问时，代理的地址要在 `TRUSTED_PROXIES` 里 |
| 浏览器控制的入口没有开放 | 管理台“系统 › 健康检查”的“浏览器控制入口”一行写明原因（没有这一行说明 `QRD_WEB=Y` 没有生效），服务日志里也有：还没有可用的证书、主机名与账号接口 / 中继 / 备用 ID 服务器相同、证书名称盖不住 `QRD_WEB_HOST`、端口被占用、账号接口关了 Key 绑定证书（`QRD_TLS_PINNED=N`） |
| 浏览器打不开控制页，或提示“地址不符” | DNS、防火墙和路由器转发（TCP 41121）；必须用 `QRD_WEB_HOST` 的名字打开，用 IP 或别的名字会被拒绝；对外端口不是 `QRD_WEB_PORT` 时，`QRD_WEB_HOST` 要写成 `主机名:端口` |
| 浏览器控制的验证码总是不对 | 手机与服务器的时间是否准确；24 小时内错满 10 次后只能用恢复码 |
| 从浏览器连不上设备 | 设备列表里有原因：没打开“允许从浏览器控制本机”、版本太旧、不在线。提示没有可用的中继时，名单里要有启用的中继（设了 `QRD_RUNTIME_CONSOLE=Y` 时不用本机回环上的中继）；“对方没有接受这次浏览器登录”时核对设备的时间（与服务器相差不能超过 5 分钟）；设了 ID 白名单的设备不能从浏览器连接 |
| DDNS 没有更新记录 | “DDNS”页的状态与日志，或 `U ddns show <名称>`；这一族的域名框是否填了；“实验”服务商是否测试通过后启用了；`U ddns test <名称>` 能否登录服务商并读到记录；“网卡”方式下 `U ddns ifaces` 有没有候选地址；IPv4 取到的是否公网地址。连续失败 3 次会有告警 2010 |
| 中继报到不成功 | 看中继主机 `QRDeskRelay.log` 里的 `relay registration:` 行：`HTTP 401` 是令牌不对、已换新或已撤销（主服务器记告警 2013）；`HTTP 403 relay disabled` 是这台中继在名单里被停用；`certificate is bound to a different server key` 是 `QRD_RELAY_SERVER_KEY` 不是主服务器的公钥，或者连到的不是你的服务器；其他证书错误时，用域名报到要检查 `QRD_RELAY_CA`，用 IP 报到要设 `QRD_RELAY_SERVER_KEY`；`relay registration disabled: …` 是配置有误（例如 `QRD_RELAY_REGISTER must be https://host:port`，或在非 Linux 主机上用了 `QRD_RELAY_SERVER_KEY`） |
| 新加的中继从来没被选中 | “中继”页这一行是否启用、“分配中”；`auto` 中继是否“已报到”。择优要求两端客户端都测到这台中继（第 10 节 `relay probe:`）：只有 IPv6 地址的中继，没有公网 IPv6 的设备测不到；两端都要是支持测量的版本，否则按轮询分配。服务日志里的 `relay pick for <ID>: …` 行给出选中的中继、两端延迟和备选。被控端本机设了中继服务器时只用它自己的 |
| 设备显示离线 | 设备日志里是否在注册；服务器 21116/udp 是否可达 |
| 主备镜像不同步 | `U cluster status` 的 `state`：`retrying` / `unreachable` 时检查两台之间 21120 是否互通、`QRD_CLUSTER_PEER` 是否 `https://主机:端口`；对端日志有 `cluster: refused … from <IP>`（告警 2014）时，看来源地址是否是 `QRD_CLUSTER_PEER` 解析出的地址（否则加 `QRD_CLUSTER_ALLOW`）、两台的 `id_ed25519.pub` 是否相同、版本是否一致、时钟是否相差超过 60 秒；两台都没设或都设了 `QRD_ROLE=backup` 时不同步 |
| 客户端看不到备用 ID 服务器 | 是否在**主服务器**上 `U idsrv add` 并启用；客户端最迟 1 小时随 caps 拿到；客户端版本是否支持备用服务器（较旧的只连主服务器） |
| 告警 2016（中继连续连接失败） | 用 `U relay test <名称>` 和“中继”页检查这台中继；看中继主机的防火墙和 `QRDeskRelay.log`；必要时先在“中继”页停用它 |
| 同账号仍要密码 | 两台设备是否都登录并绑定了同一账号（`U user devices`）；账号是否启用；服务器设了 `QRD_RDV_P1=N` 时，发起连接的一端必须是支持新式证明的版本；设备换过公钥会被解除绑定（告警 2005），在那台设备上重新登录即可 |
| 设备不提示新版本 | `U release list` 有无该平台更高的 build；设备的渠道（`release target`，以及设备本机记住的 `qrd-update-channel`）；设备 build 是否低于清单的 `min_from_build`；客户端是否编译时带了发布公钥（没有就不检查更新）。设备发现新版本时 `server` 日志里有一行 `qrd_update: build N available`；清单被拒时日志写原因，例如 `older than 180 days`（要续期）、`issued in the future`（设备时钟不对）、`release is for the "test" channel; this device follows "stable"`。服务器设了 `QRD_SIG_NONCE=Y` 时，较旧的客户端检查更新会被拒，只能手动安装 |
| 升级后又回到旧版本 | `U release status` 显示 `rolled_back`：新版本没能在 5 分钟内确认健康，看设备日志 |
| 两端都有 IPv6 却走中继 | 两端客户端日志里搜 `IPv6`（第 10 节）：`not offered (option off)` 是选项关了；`always relay` 是连接方式设成了总是中继；`no global IPv6 address` 是本机没有公网 IPv6；`peer answered without an IPv6 address` 是对方没有或没开；服务器设了 `QRD_IPV6_PUNCH=N` 时客户端默认不开。双方都给了地址仍不通，多半是一端的防火墙或路由器挡了入站 UDP |
| 设备卡片显示“不可唤醒” | 服务器没有这台设备的网卡 MAC（设备要在线时上报过一次；虚拟网卡和 VPN 不算），或同账号里没有与它同网段的在线设备，本机也不在它的网段。在同一网段放一台常开、登录同账号的设备即可代发。目标机器还要在 BIOS / 网卡设置里开启网络唤醒，并插着网线 |
| 唤醒对话框显示“3 分钟内没有上线” | 魔术包已发出：检查目标的网络唤醒设置、网线和电源；有些机器在完全断电后不响应唤醒 |
| 换了 Wi-Fi 或 VPN 后会话卡住 | 会话有备用路径时直接续接（日志 `path: resumed on …`）；否则画面停住超过 2.5 s（启用路径切换的会话 6 s）会自动重连，日志里有 `local network changed during the session` 和 `network changed and nothing from the peer … reconnecting`。没有自动恢复时手动重连 |
| 同一局域网却一直走中继 | 会话开始几秒后会在后台测量对方的私网地址，明显更好就切过去；看控制端日志的 `path:` 行（第 10 节）：没有 `path: migration on` 说明一端版本较旧或关了 `qrd-path-migrate`；`no usable candidates offered` / `none of … answered` 说明对方没有可用的私网地址或连不上（防火墙）；`… switching back` 说明切过去后变差，24 小时内不再选这个地址 |
| Windows 上装了 VPN 或虚拟网卡后连接明显变慢 | 网关不回 ARP 的网卡会让 Windows 枚举网卡每次耗时数秒。客户端已改为后台刷新的网卡快照，只有进程启动后第一次会等；日志里的 `listing network interfaces took … (gateway ARP); served from a cache` 说明遇到了这种网卡。如果仍然慢，确认两端都是最新版本，或停用不用的虚拟网卡 |
| 在一台远程设备上复制的内容粘贴不到另一台 | 设置 › 远程控制 › 会话窗口 ›“仅在本账号的远程设备之间共享剪贴板”是否开着；本机是否已登录，两台设备是否都属于本账号（服务器较旧时不转发）；内容是否超过 8 MB；目标会话是否设了“禁用剪贴板”或“仅查看”；被控端是否允许剪贴板。文件的复制粘贴不在此列。不转发的原因写在控制端日志里 |
| 开了 FileVault 的 Mac 重启后一直离线 | 它停在开机解锁界面，QRDesk 还没运行。计划内的重启请用会话菜单的“重启远程电脑”（安全重启）。意外重启后，从同一局域网里、90 天内连过它的控制端连接即可弹出“解锁 FileVault”（[install-client.md](install-client.md) 第 2.2 节）；不弹时检查：这台 Mac 是否开了“远程登录”、控制端能否连到它的内网地址的 22 端口、控制端是否关了“连接时自动识别并解锁……”（`qrd-fv-auto`）。提示“身份不一致”时不要继续，密码没有发出 |
| 忘记进入密码 | 退出 QRDesk，删除用户配置目录（[install-client.md](install-client.md) 第 6 节）下的 `QRDesk_applock.json`，重新打开。服务器上没有任何记录，管理员也无法重置 |
| 被控端连接窗口不见了 | 授权后会自动让开：托盘图标看得见时自动关闭（连接不受影响），点图标菜单里的“显示连接窗口”可以叫出来；看不见时，macOS 上最小化到 Dock，Windows 和 Linux 上收成贴边小条。有新连接、来电或新消息时自动还原 |

## 10. 客户端日志

排查连接问题时两端的日志都要看。目录见 [install-client.md](install-client.md) 第 6 节：控制端是主窗口的日志目录，被控端是 `server` 子目录。当前文件名形如 `QRDesk_rCURRENT.log`，每天轮转。

macOS：

```bash
grep -h "IPv6" ~/Library/Logs/QRDesk/*.log            # 控制端
grep -h "IPv6" ~/Library/Logs/QRDesk/server/*.log     # 被控端
grep -h "path:" ~/Library/Logs/QRDesk/*.log          # 会话中择优与切换（控制端）
grep -h "wake " ~/Library/Logs/QRDesk/*.log           # 本机发出的唤醒包
grep -h "qrd_update:" ~/Library/Logs/QRDesk/server/*.log   # 检查更新与安装
```

Windows：控制端的日志在 `%APPDATA%\QRDesk\log\`；被控端的被控进程以 SYSTEM 身份运行，日志在 `C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\QRDesk\log\server\`，要在“以管理员身份运行”的命令提示符里读：

```bat
findstr /c:"IPv6" "%APPDATA%\QRDesk\log\*.log"
findstr /c:"IPv6" "C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\QRDesk\log\server\*.log"
findstr /c:"used to establish" /c:"network changed" /c:"path:" "%APPDATA%\QRDesk\log\*.log"
```

几类常用的日志行：

| 关键字 | 含义 |
|---|---|
| `IPv6:` | IPv6 直连的每一步（是否提供地址、对方的回答、KCP 连接） |
| `used to establish … connection` | 最终用了哪条路径（`IPv6`、`UDP`、`TCP`、`LAN`、中继等）及耗时 |
| `trying … private candidate(s)`、`relay offered with … private candidate(s)` | 私网候选 |
| `local network changed`、`reconnecting` | 网络变化后的自动重连 |
| `path:` | 会话中择优与切换：`migration on`、`looking for a better path`、`now on …`、`switching back`、`resumed on …` 等（控制端主窗口日志） |
| `wake <ID>: N packet(s) sent from this machine` | 本机发出的唤醒包（主窗口日志） |
| `qrd_update:` | 检查更新、下载、安装（被控进程的 `server` 日志） |
| `qrd_fv_unlock:` | FileVault 远程解锁：探测结果（`… is offline but its SSH at … answers`）、输入密码后的回应类型和用时（控制端主窗口日志，不含密码） |
| `relay probe:` | 本机测到的各中继延迟，例如 `1=23ms+udp 2=no_ipv6`（主窗口和 `server` 日志各测各的） |
| `relay … failed (…), trying the next one` | 选中的中继连不上，换服务器给的备选中继（控制端） |
| `port map:`、`UDP NAT:` | 路由器端口映射；本机 NAT 对不同目标是否换端口 |
| `path summary:` | 每次会话结束时的路径小结，不含地址和对端 ID（控制端） |

提问时可以附上“设置 › 关于 › 复制诊断信息”的内容（不含密钥和密码）和上面这些日志行。
