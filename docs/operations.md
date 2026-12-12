[English](operations.en.md)

# 运维手册

本文的命令都在服务器上执行。`QRDesk-utils` 要在数据目录下、以服务账号运行。数据目录是 750、属 `qrdesk`，普通管理员账号 `cd` 不进去，所以 `cd` 要放进 `sudo -u qrdesk bash -c` 里面。下面统一简写为 `U`：

```bash
U() { sudo -u qrdesk bash -c 'cd /home/QRDServer/data && exec /home/QRDServer/bin/QRDesk-utils "$@"' QRDesk-utils "$@"; }
```

`U` 在数据目录里运行，所以传给它的文件（清单、安装包）要写**绝对路径**，并且 `qrdesk` 账号要能读（例如放在 `/tmp/qrd-b38/`，目录 755、文件 644）。

`U` 不带参数会打印全部子命令。改了账号、令牌、绑定或版本之后，`U` 会给 QRDeskServer 发 SIGUSR1，服务立即刷新内存里的缓存，不必重启。

## 1. 服务

| 操作 | 命令 |
|---|---|
| 状态 | `systemctl status QRDeskServer QRDeskRelay` |
| 日志 | `/home/QRDServer/logs/QRDeskServer.log`、`QRDeskRelay.log`（logrotate 每天轮转，保留 14 天） |
| 重新加载证书 | `systemctl reload QRDeskServer` |
| 重启 | `systemctl restart QRDeskServer`（正在进行的会话不受影响：会话走点对点或中继；重启中继 `QRDeskRelay` 会断开所有中继会话） |
| 自检 | `U doctor --host rd.example.com`（`--host` 可填域名或 IP；旧写法 `--domain` 仍可用）；从外部检查端口：`U doctor rd.example.com` |

重启中继前，先确认没有正在进行的中继会话（看 `QRDeskRelay.log` 最近的配对记录，或在网页管理台“概览”看今日连接）。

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

设备一般在客户端登录时自动绑定；`user bind` 用于不方便在那台设备上登录的情况。

## 3. 登录令牌

```bash
U token list [alice]                 # 8 位 ID、用户、设备、类型、时间
U token revoke <ID 前缀>              # 注销一次登录
U token revoke --user alice          # 注销该账号的全部登录
U token revoke --device <设备ID>      # 注销某台设备上的登录
```

网页管理台的会话（类型 `web`）同样在这里列出和吊销。

## 4. 访问记录与告警

```bash
U audit list --limit 50
U audit list --device <设备ID> --kind conn|file|alarm
U audit purge --days 90
```

- 记录默认保留 180 天（`AUDIT_RETENTION_DAYS`），每小时清理一次。
- 用户在客户端“设置 › 账号与安全 › 提醒”里配置推送渠道（企业微信、Bark、通用 Webhook）；告警发给设备所属账号。服务器自身的告警（证书将到期、管理台登录、管理台上的修改）发给全部管理员。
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

  `--min-from N` 让低于 build N 的设备不自动升级到这个版本（填一个比本次 build 小的数，例如第一个带 `QRD_RELEASE_PUBKEY` 编译的 build；写成本次的 build 号，现有设备就都收不到）；`--out` 指定输出目录。Windows 包是该 build 的 QRDesk 安装程序（.exe）。私钥文件要离线保存并备份：丢了就只能重新编译、逐台重装客户端。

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

每天 03:30 备份一次，保留最近 14 份。备份包括：数据库（`VACUUM INTO` 的一致副本）、服务器密钥对、`release.pub`、`.env`、TLS 文件、每个版本的清单与签名（不含安装包本身，安装包请另行归档）。

### 6.2 只读拉取备份（可选）

`server/systemd/qrdesk-backup-serve` 是一个 SSH 强制命令：给一个只读账号 `qrdesk-backup` 的 `authorized_keys` 写上

```
restrict,command="/usr/local/bin/qrdesk-backup-serve" ssh-ed25519 AAAA... backup-pull
```

这把密钥就只能 `list` 备份和 `get <文件名>`，不能执行其他命令。

### 6.3 恢复

1. 按 [install-server.md](install-server.md) 装好同版本或更新版本的服务端，**先不要启动**。
2. 在保存私钥的电脑上解密：`age -d -i backup-identity.txt qrdesk-backup-<时间>.tar.gz.age | tar xzf - -C <临时目录>`，查看其中的 `BACKUP-INFO.txt`，把目录拷到服务器。
3. 在服务器上（root）：

```bash
systemctl stop QRDeskServer
D=/home/QRDServer/data; R=/tmp/restore
install -o qrdesk -g qrdesk -m 0644 $R/db_v2.sqlite3 $D/db_v2.sqlite3
rm -f $D/db_v2.sqlite3-wal $D/db_v2.sqlite3-shm
install -o qrdesk -g qrdesk -m 0600 $R/id_ed25519 $D/
install -o qrdesk -g qrdesk -m 0644 $R/id_ed25519.pub $D/
[ -f $R/release.pub ] && install -o qrdesk -g qrdesk -m 0644 $R/release.pub $D/
[ -f $R/.env ] && install -o qrdesk -g qrdesk -m 0600 $R/.env $D/
install -o root -g qrdesk -m 0640 $R/tls/key.pem /home/QRDServer/tls/
install -o root -g qrdesk -m 0644 $R/tls/fullchain.pem /home/QRDServer/tls/
systemctl start QRDeskServer
shred -u $R/id_ed25519 $R/tls/key.pem; rm -rf $R
```

4. 安装包从你的归档里取出，用 `release add` 重新发布（清单和签名在 `$R/releases/<平台>/<build>/`）。

**`id_ed25519` 必须恢复成原来那份**：它对应所有客户端里填的 Key，换了就得逐台修改客户端配置。

建议每季度做一次恢复演练：在一台临时机器上按上面步骤恢复，确认能登录、设备名册和访问记录完整。

## 7. 升级服务端

1. 编译新版本（[build.md](build.md)），先在测试机上跑 `cargo test`。
2. 拷贝新二进制到 `/home/QRDServer/bin/`（先备份旧的）。
3. `systemctl restart QRDeskServer`；中继有改动时，确认没有中继会话后再 `systemctl restart QRDeskRelay`。
4. `U doctor --host rd.example.com`，并看日志里有没有 `ERROR`。

用 `install.sh` 安装的，在 `server/` 下重新运行同样的 `install.sh` 命令即可完成第 2、3 步（旧程序留一份 `.prev`；中继要重启时加 `--restart-relay`）。

数据库结构有变化时服务启动时自动迁移；`QRDesk-utils` 遇到旧结构会拒绝操作并提示先启动服务。

### 7.1 版本兼容

- 服务端与客户端尽量用同一版本的源码编译。客户端按服务器签名的 caps 隐藏服务器不支持的功能，所以先升级服务端、后升级客户端最稳妥；反过来，新客户端连旧服务端也只是缺少新功能（例如 IPv6 直连、本机唤醒判断）。详见 [architecture.md](architecture.md) 第 10 节。
- 兼容开关的默认值是最严格的：`QRD_LOGIN_PLAIN=N`（登录必须加密）、`QRD_RDV_ONLY=Y`（信令只认登录时签发的 rdv 凭据）、`QRD_RDV_RAW=N`（只认一次性证明）、`QRD_LISTPEERS_TOKEN=Y`（取设备名册必须登录）。所有 QRDesk 客户端都满足这些要求。如果 drop-in 或 `.env` 里还留着放宽这些开关的旧设置，删掉后重启服务。
- 另两个开关默认也是严格的：`QRD_RDV_P1=N`（同账号免密只认绑定请求方设备的新式证明）、`QRD_SIG_NONCE=Y`（设备签名请求必须带 nonce）。所有 QRDesk 客户端都满足。不支持新式证明和 nonce 签名的旧客户端无法检查更新（只能手动安装新版），连同账号设备也要输密码；为它们设 `QRD_RDV_P1=Y`、`QRD_SIG_NONCE=N` 会降低安全性，不建议。
- 上游 RustDesk 客户端不在支持范围，在默认设置下无法登录或取设备名册。

## 8. 网页管理台

在 drop-in 里加 `QRD_ADMIN_WEB=Y`（默认只允许本机访问；内网访问加 `QRD_ADMIN_WEB_ALLOW=192.168.1.0/24,...`），重启服务后访问 `https://rd.example.com:21120/admin/`，用管理员账号登录。页面：概览、设备、访问记录（可导出 CSV）、账号、版本、自检。

用 IP 打开（如 `https://192.168.1.10:21120/admin/`）时，服务器给出的是 Key 绑定证书，浏览器会提示连接不安全。在浏览器的证书详情里核对 SHA-256 指纹，与 `U doctor` 的“Key-bound TLS certificate”一节或服务启动日志（`key-bound TLS certificate SHA-256 …`）一致后再继续。想彻底消除提示，就给服务器配域名和 CA 证书，用域名打开。

可在页面上做的修改（其余仍用 `U`）：

| 页面 | 操作 |
|---|---|
| 账号 | 新建账号、重置密码、启用 / 停用（不能停用最后一个启用的管理员） |
| 设备 | 绑定到账号、解绑、在正式 / 测试渠道之间切换、登记网卡 MAC（远程唤醒用）、推送升级 |
| 版本 | 上传已签名的版本（安装包 + 清单 + 签名，检查同 `release add`；需要服务器配置了发布公钥）、把测试版转为正式版（需要重新签名的版本会提示 `needs_resign`，改用 `release reissue`）、撤回 |
| 访问记录（告警） | 标记已处理；概览显示未处理告警数 |

每次修改都要在弹窗里再次输入当前管理员的密码（失败计入登录限流与锁定），请求还要带会话的 CSRF 令牌。修改立即生效（等同 `kill -USR1`），并记为告警 2004“网页管理台操作”推送给管理员；标记告警已处理只记录、不推送。重置自己的密码会结束当前网页会话，需重新登录。

## 9. 常见问题

| 现象 | 检查 |
|---|---|
| 客户端向导报“Key 不正确” | Key 是否就是 `id_ed25519.pub` 的内容；服务是否用 `-k _` 启动 |
| 向导报证书问题 | 填的是域名时：证书是否覆盖该域名、是否过期；公开编译的客户端只认公共 CA。填的是 IP 时：是否填了 Key（用 IP 必须填）；服务端是否关了 Key 绑定证书（`QRD_TLS_PINNED=N`），用 `U doctor` 看“Key-bound TLS certificate”一节 |
| 向导报“服务器证书绑定的是另一个 Key” | 客户端填的 Key 与这台服务器的 `id_ed25519.pub` 不一致，或者连到的不是你的服务器 |
| UDP 中继不通（警告） | 防火墙 / 路由器是否放行中继端口的 UDP；不通时自动退回 TCP 中继 |
| 设备显示离线 | 设备日志里是否在注册；服务器 21116/udp 是否可达 |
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
| 忘记进入密码 | 退出 QRDesk，删除用户配置目录（[install-client.md](install-client.md) 第 5 节）下的 `QRDesk_applock.json`，重新打开。服务器上没有任何记录，管理员也无法重置 |
| 被控端提示窗不见了 | 授权后会自动让开：macOS 上最小化到 Dock，Windows 上收成贴边小条；有新连接、来电或全部断开时自动还原 |

## 10. 客户端日志

排查连接问题时两端的日志都要看。目录见 [install-client.md](install-client.md) 第 5 节：控制端是主窗口的日志目录，被控端是 `server` 子目录。当前文件名形如 `QRDesk_rCURRENT.log`，每天轮转。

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

提问时可以附上“设置 › 关于 › 复制诊断信息”的内容（不含密钥和密码）和上面这些日志行。
