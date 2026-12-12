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

每天 03:30 备份一次，保留最近 14 份。备份包括：数据库（`VACUUM INTO` 的一致副本）、服务器密钥对、`release.pub`、`.env`、`secret.key`（解开数据库里的 DDNS Secret，第 8.2 节）、TLS 文件、每个版本的清单与签名（不含安装包本身，安装包请另行归档）。Key 绑定证书 `qrd-tls-pinned.crt` / `.key` 不在备份里，也不需要：服务启动时会重新生成（指纹会变，见 [install-server.md](install-server.md) 第 4 节）。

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
[ -f $R/secret.key ] && install -o qrdesk -g qrdesk -m 0600 $R/secret.key $D/
install -o root -g qrdesk -m 0640 $R/tls/key.pem /home/QRDServer/tls/
install -o root -g qrdesk -m 0644 $R/tls/fullchain.pem /home/QRDServer/tls/
systemctl start QRDeskServer
shred -u $R/id_ed25519 $R/tls/key.pem; rm -rf $R
```

4. 安装包从你的归档里取出，用 `release add` 重新发布（清单和签名在 `$R/releases/<平台>/<build>/`）。

**`id_ed25519` 必须恢复成原来那份**：它对应所有客户端里填的 Key，换了就得逐台修改客户端配置。`secret.key` 要和数据库一起恢复，否则数据库里的 DDNS Secret 解不开，要在管理台重新填。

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

在 drop-in 里加 `QRD_ADMIN_WEB=Y`（默认只允许本机访问；内网访问加 `QRD_ADMIN_WEB_ALLOW=192.168.1.0/24,...`），重启服务后访问 `https://rd.example.com:21120/admin/`，用管理员账号登录。页面：概览、设备、访问记录（可导出 CSV）、账号、版本、中继（第 8.3 节）、DDNS（第 8.2 节）、设置（访问控制，第 8.1 节）、自检。

用 IP 打开（如 `https://192.168.1.10:21120/admin/`）时，服务器给出的是 Key 绑定证书，浏览器会提示连接不安全。在浏览器的证书详情里核对 SHA-256 指纹，与 `U doctor` 的“Key-bound TLS certificate”一节或服务启动日志（`key-bound TLS certificate SHA-256 …`）一致后再继续。想彻底消除提示，就给服务器配域名和 CA 证书，用域名打开。

可在页面上做的修改（其余仍用 `U`）：

| 页面 | 操作 |
|---|---|
| 账号 | 新建账号、重置密码、启用 / 停用（不能停用最后一个启用的管理员） |
| 设备 | 绑定到账号、解绑、在正式 / 测试渠道之间切换、登记网卡 MAC（远程唤醒用）、推送升级 |
| 版本 | 上传已签名的版本（安装包 + 清单 + 签名，检查同 `release add`；需要服务器配置了发布公钥）、把测试版转为正式版（需要重新签名的版本会提示 `needs_resign`，改用 `release reissue`）、撤回 |
| 访问记录（告警） | 标记已处理；概览显示未处理告警数 |
| 中继 | 添加、修改、启用 / 停用、删除中继，测试（从服务器测 TCP 和 UDP），生成、换新、撤销报到令牌 |
| DDNS | 新建、改名、删除配置，保存 Secret，测试（只读），立即更新，启用 / 停用 |
| 设置 | 管理台白名单：添加、移除局域网地址或网段 |

每次修改都要在弹窗里再次输入当前管理员的密码（失败计入登录限流与锁定），请求还要带会话的 CSRF 令牌。修改立即生效（等同 `kill -USR1`），并记为告警 2004“网页管理台操作”推送给管理员；标记告警已处理只记录、不推送。重置自己的密码会结束当前网页会话，需重新登录。

### 8.1 访问控制（管理台白名单）

管理台只回应允许的来源，其余一律 404。允许的来源是下面三项的合并：

- 服务器本机（回环），永远允许，所以白名单改错了也不会把自己锁在外面；
- drop-in 里的 `QRD_ADMIN_WEB_ALLOW`（逗号或空格分隔的地址或网段），可以写任何地址，包括公网地址；
- 管理台“设置 › 访问控制”里的白名单：只能加局域网范围内的地址或网段（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`fc00::/7`、`fe80::/10`），最多 64 条，可带备注。页面同时只读显示 `QRD_ADMIN_WEB_ALLOW` 的值和你当前的地址。

所以第一次可以从服务器本机打开管理台（例如经 SSH 隧道），把办公网段加进白名单，之后从内网直接访问。改白名单与其他修改一样要重输密码，并记告警 2004。命令行：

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
   - 成功时中继日志有 `relay registration: ok, handed out as …`，页面的“报到”列显示“已报到”。“换新令牌”后旧令牌立即失效；“撤销令牌”后这台中继的报到会被拒绝，同时删掉中继主机上的这几行。地址固定的中继也可以配令牌，用来在页面上显示版本、会话数和流量。
5. 客户端不需要任何设置。

## 9. 常见问题

| 现象 | 检查 |
|---|---|
| 客户端向导报“Key 不正确” | Key 是否就是 `id_ed25519.pub` 的内容；服务是否用 `-k _` 启动 |
| 向导报证书问题 | 填的是域名时：证书是否覆盖该域名、是否过期；公开编译的客户端只认公共 CA。填的是 IP 时：是否填了 Key（用 IP 必须填）；服务端是否关了 Key 绑定证书（`QRD_TLS_PINNED=N`），用 `U doctor` 看“Key-bound TLS certificate”一节 |
| 向导报“服务器证书绑定的是另一个 Key” | 客户端填的 Key 与这台服务器的 `id_ed25519.pub` 不一致，或者连到的不是你的服务器 |
| UDP 中继不通（警告） | 防火墙 / 路由器是否放行中继端口的 UDP；不通时自动退回 TCP 中继 |
| 管理台打不开（404） | 是否设了 `QRD_ADMIN_WEB=Y`；用的是否 HTTPS 端口（明文端口不提供管理台）；来源地址是否在 `QRD_ADMIN_WEB_ALLOW` 或白名单里（第 8.1 节），服务日志里有 `admin console: <IP> is outside QRD_ADMIN_WEB_ALLOW and the whitelist`；经反向代理访问时，代理的地址要在 `TRUSTED_PROXIES` 里 |
| DDNS 没有更新记录 | “DDNS”页的状态与日志，或 `U ddns show <名称>`；这一族的域名框是否填了；“实验”服务商是否测试通过后启用了；`U ddns test <名称>` 能否登录服务商并读到记录；“网卡”方式下 `U ddns ifaces` 有没有候选地址；IPv4 取到的是否公网地址。连续失败 3 次会有告警 2010 |
| 中继报到不成功 | 看中继主机 `QRDeskRelay.log` 里的 `relay registration:` 行：`HTTP 401` 是令牌不对、已换新或已撤销（主服务器记告警 2013）；`HTTP 403 relay disabled` 是这台中继在名单里被停用；`certificate is bound to a different server key` 是 `QRD_RELAY_SERVER_KEY` 不是主服务器的公钥，或者连到的不是你的服务器；其他证书错误时，用域名报到要检查 `QRD_RELAY_CA`，用 IP 报到要设 `QRD_RELAY_SERVER_KEY`；`relay registration disabled: …` 是配置有误（例如 `QRD_RELAY_REGISTER must be https://host:port`，或在非 Linux 主机上用了 `QRD_RELAY_SERVER_KEY`） |
| 新加的中继从来没被选中 | “中继”页这一行是否启用、“分配中”；`auto` 中继是否“已报到”。择优要求两端客户端都测到这台中继（第 10 节 `relay probe:`）：只有 IPv6 地址的中继，没有公网 IPv6 的设备测不到；两端都要是支持测量的版本，否则按轮询分配。服务日志里的 `relay pick for <ID>: …` 行给出选中的中继、两端延迟和备选。被控端本机设了中继服务器时只用它自己的 |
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
| `relay probe:` | 本机测到的各中继延迟，例如 `1=23ms+udp 2=no_ipv6`（主窗口和 `server` 日志各测各的） |
| `relay … failed (…), trying the next one` | 选中的中继连不上，换服务器给的备选中继（控制端） |

提问时可以附上“设置 › 关于 › 复制诊断信息”的内容（不含密钥和密码）和上面这些日志行。
