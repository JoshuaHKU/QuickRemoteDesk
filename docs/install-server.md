[English](install-server.en.md)

# 服务端安装

以 Ubuntu 22.04 / 24.04（x86_64、systemd）为例。下文的 `rd.example.com` 换成你的域名或服务器 IP（如 `192.168.1.10`），端口按默认基准端口 21116 计算；要换端口，用 `install.sh --port`（第 2.1 节）；手工安装时改两个 systemd 单元：`QRDeskServer.service` 的 `-p`（基准端口 P）和 `-r`（中继地址，端口 P+1），`QRDeskRelay.service` 的 `-p`（P+1）。其余端口由基准端口派生，见 [architecture.md](architecture.md) 第 2 节。基准端口不是 21116 时，客户端填服务器地址要带端口（`rd.example.com:P`、`192.168.1.10:P`）。

## 1. 准备

| 项 | 要求 |
|---|---|
| 服务器地址 | 域名或 IP 地址都可以。只用 IP 时，账号接口（HTTPS）使用服务器自动生成的“Key 绑定证书”，客户端凭 Key 校验，**必须填 Key**（第 4 节） |
| TLS 证书 | 可选。用域名并希望浏览器打开管理台不报警告时，准备覆盖该域名的证书。公开源码编译的客户端只信任系统根证书，所以用 Let's Encrypt 等公共 CA 签发的证书；自建私有 CA 时，客户端要用 `QRD_API_CA` 编译（见 [build.md](build.md)）。没有 CA 证书时只用 Key 绑定证书 |
| 端口 | TCP 21115–21117 与 21120、UDP 21115–21117 放行（明文 API 开启时再加 TCP 21114，浏览器控制开启时再加 TCP 41121）；在家庭路由器后面时做端口转发。WebSocket 端口 21118/21119 **不要**对外开放（见第 8 节） |
| 软件 | `age`（加密备份用，可选）、`logrotate` |

## 2. 编译

```bash
sudo apt install build-essential clang libclang-dev pkg-config
curl https://sh.rustup.rs -sSf | sh
cd server
cargo build --release
ls target/release/QRDeskServer target/release/QRDeskRelay target/release/QRDesk-utils
```

sqlx 在编译期按仓库里的 `server/db_v2.sqlite3`（只含表结构）校验 SQL，不需要连真实数据库。详细说明见 [build.md](build.md)。

## 2.1 一键安装（可选）

编译后可以直接用 `server/install.sh` 完成第 3、5 节的全部步骤（账号、目录与权限、程序、systemd 单元、logrotate 及其每小时检查的 drop-in、备份单元），并按你的地址和基准端口改写单元文件：

```bash
cd server
sudo ./install.sh --host rd.example.com --port 21116 \
     --cert /path/fullchain.pem --key /path/key.pem
# 只用 IP、没有 CA 证书：
sudo ./install.sh --host 192.168.1.10 --port 21116
```

- `--port` 是基准端口（默认 21116），其余端口按 [architecture.md](architecture.md) 第 2 节派生；`--bin` 指定程序所在目录（默认 `target/release`）；`--host` 接受域名、IPv4 或 IPv6（IPv6 在中继地址 `-r` 里会写成 `[2001:db8::10]:21117`），旧参数名 `--domain` 仍可用。`--cert` / `--key` 可选，要一起给；不给且 `tls/` 里没有证书时，脚本提示账号接口将使用 Key 绑定证书，以后要换成 CA 证书时自己放进 `tls/`（第 4 节）。
- `--dry-run` 只打印将执行的命令；`--no-start` 装好不启动。
- 备份单元总会装好；`data/backup-recipients.txt` 已存在并且装了 `age` 时，脚本同时启用定时器，否则结尾提示“not enabled”及原因。先按 [operations.md](operations.md) 第 6 节放好 `backup-recipients.txt`，再运行一次 `install.sh`（或手工 `systemctl enable --now qrdesk-backup.timer`）。
- 升级用 `upgrade.sh`（见 [operations.md](operations.md) 第 7 节）：它先检查，新版本不正常时自动退回。再次运行 `install.sh` 也能升级，但没有这些检查：数据目录、证书和 drop-in 不会被覆盖，旧程序留一份 `.prev`；已有的服务器私钥 `id_ed25519` 会被改回 0600（旧版按 umask 写成 0644）；正在运行的中继默认不重启（会断开中继会话），需要时加 `--restart-relay`。
- 装完后照第 6 节取 Key、改管理员密码、自检。

下面是手工安装的步骤。

## 3. 账号与目录

```bash
sudo useradd --system --home /home/QRDServer --shell /usr/sbin/nologin qrdesk
sudo mkdir -p /home/QRDServer/{bin,data,tls,logs,backup}
sudo cp target/release/{QRDeskServer,QRDeskRelay,QRDesk-utils} /home/QRDServer/bin/
sudo chown -R qrdesk:qrdesk /home/QRDServer/data /home/QRDServer/backup
sudo chown root:qrdesk /home/QRDServer/logs && sudo chmod 750 /home/QRDServer/logs
sudo chmod 750 /home/QRDServer/data /home/QRDServer/backup
sudo chown root:qrdesk /home/QRDServer/tls && sudo chmod 750 /home/QRDServer/tls
```

| 目录 | 内容 |
|---|---|
| `bin/` | 三个程序（root 所有，服务账号只读） |
| `data/` | 工作目录：数据库、服务器密钥 `id_ed25519`、Key 绑定证书 `qrd-tls-pinned.crt` / `qrd-tls-pinned.key`（自动生成）、DDNS 密钥和两步验证密钥的加密钥匙 `secret.key`（第一次用到时生成）、浏览器入口的证书 `tls-web/`（由管理台申请时）、版本文件 `releases/`、`.env` |
| `tls/` | CA 证书 `fullchain.pem`、`key.pem`（可选；私钥 0640，属组 qrdesk） |
| `logs/` | 服务日志 |
| `backup/` | 加密备份 |

## 4. TLS 证书

账号接口（基准端口 + 4，默认 21120）有两种证书，服务端按客户端在 TLS 握手里报出的主机名（SNI）挑选：

- **Key 绑定证书**（默认开启，`QRD_TLS_PINNED=N` 关闭）：服务端启动时在数据目录里自动生成 `qrd-tls-pinned.crt` / `qrd-tls-pinned.key`（私钥 600），自签 ECDSA P-256，有效期 365 天，剩不到 30 天或与服务器密钥不再对应时自动换新。证书里带一段由服务器私钥 `id_ed25519` 做的签名，所以填了正确 Key 的 QRDesk 客户端不管用 IP、内网名还是域名连接都认它。用 IP 连接（不发 SNI）或报出的名字不在 CA 证书里时，拿到的是这张。
- **CA 证书**（可选）：放在 `tls/` 下，客户端报出的域名被它覆盖时用它；浏览器和按域名连接的客户端行为与以前相同。

没有 CA 证书时，HTTPS 接口直接以 Key 绑定证书启动。浏览器用 IP 打开管理台会提示证书不受信任，处理办法见第 7 节。

Key 绑定证书的两个文件不需要备份（加密备份里也没有它们）：丢了或删了，服务下次启动时生成一张新的，SHA-256 指纹随之改变。客户端（以及设了 `QRD_RELAY_SERVER_KEY` 的中继）凭 Key 校验，不受影响；只有浏览器要按新指纹重新核对。数据目录不可写时，证书只保存在内存里，每次启动换一张，日志里有警告。

要用 CA 证书时，把证书链（叶证书在前）放到 `/home/QRDServer/tls/fullchain.pem`，私钥放到 `key.pem`。私钥支持 PKCS#8、RSA（PKCS#1）和 SEC1 EC。

用 acme.sh 续期时，把 reloadcmd 设成 `systemctl reload QRDeskServer`：服务收到 SIGHUP 重新加载证书，不断开现有连接。不设也行，服务每 10 分钟检查证书文件是否变化。证书快到期时（剩 30、14、7、3、1、0 天）服务器会给管理员推送告警。

## 5. systemd

仓库的 `server/systemd/` 里有现成的单元文件，写的是默认基准端口 21116、中继 21117（`install.sh` 安装时会按 `--port` 改写端口，手工安装则要自己改）。先把 `QRDeskServer.service` 里 `-r rd.example.com:21117` 的域名改成你的；基准端口不是 21116 时，再改两个单元里的端口（`QRDeskServer.service` 的 `-p P`、`-r 你的域名:P+1` 和中继的 `-p P+1`），然后安装：

```bash
sudo cp server/systemd/QRDeskServer.service server/systemd/QRDeskRelay.service /etc/systemd/system/
sudo cp server/systemd/qrdeskserver.logrotate /etc/logrotate.d/qrdeskserver
# 让 logrotate 每小时检查一次，日志超过 200 MB 不必等到第二天才轮转（影响本机所有 logrotate 规则，但只有按大小的规则会多转）
sudo mkdir -p /etc/systemd/system/logrotate.timer.d
sudo cp server/systemd/logrotate-hourly.conf /etc/systemd/system/logrotate.timer.d/qrdesk-hourly.conf
sudo systemctl daemon-reload
sudo systemctl restart logrotate.timer
sudo systemctl enable --now QRDeskServer QRDeskRelay
```

- `-k _`：用工作目录下的 `id_ed25519`（首次启动自动生成），并要求客户端持有匹配的公钥。密钥由 QRDeskServer 生成，中继首次启动时最多等 10 秒；运行中继的账号要能读这个文件，读不到就退出。
- 只用 IP 时，`-r` 写 `192.168.1.10:21117`；IPv6 要加方括号，如 `[2001:db8::10]:21117`。
- 其他配置写在 systemd drop-in（`/etc/systemd/system/QRDeskServer.service.d/*.conf` 的 `Environment=`）或 `/home/QRDServer/data/.env`；一部分也可以在管理台“系统 › 服务配置”里改。同一项以 drop-in 为先，其次管理台，最后 `.env`。全部选项见 [environment-variables.md](../server/docs/environment-variables.md)。较新加入、运维常用的几项：
  - `QRD_ROLE`（`primary` / `backup`，默认 primary）、`QRD_CLUSTER_PEER`（另一台的 `https://主机:端口`，即它的基准端口 +4；`backup` 时必填）、`QRD_CLUSTER_CA`（对端证书的 CA，PEM 文件；不设时用本机 `QRD_TLS_CERT` 证书链末尾的 CA）、`QRD_CLUSTER_ALLOW`（另外允许的集群来源网段；对端地址的同一 IPv6 /64 自动允许）、`QRD_CLUSTER_PUBLIC_CA`（默认 N；Y 时对端证书也可以是公共 CA 签发）：主备 ID 服务器，见 [operations.md](operations.md) 第 8.4 节。
  - `QRD_RELAY_REQUIRE_KEY`（默认 N）：Y 时不带 Key 的中继请求一律拒绝，见 [operations.md](operations.md) 第 7.1 节。
  - `QRD_SIGNAL_MAX_CONN` / `QRD_SIGNAL_CONN_PER_MIN`（8192 / 240）、`QRD_RELAY_MAX_CONN` / `QRD_RELAY_CONN_PER_MIN`（4096 / 120）：信令与中继的连接总数和每个来源每分钟新建连接的上限（IPv6 按 /64，回环不受限）。`QRD_SIGNAL_MAX_PER_SOURCE`、`QRD_RELAY_MAX_PER_SOURCE`（各 256）：每个来源同时持有的连接；`QRD_RELAY_WS`（默认 `N`）：WebSocket 中继（21119）默认不监听，QRDesk 客户端不用它，设为 `Y` 才开；开启后 `QRD_RELAY_WS_MAX_CONN` / `QRD_RELAY_WS_MAX_PER_SOURCE`（8 / 2）：WebSocket 中继连接总数（包括经本机反向代理来的）和每个来源同时持有的连接。`QRD_NEW_ID_PER_MIN`（600）：全服务器每分钟最多登记多少个从未见过的设备 ID；设备 ID 的规则与客户端自定义 ID 相同：6–64 字节（UTF-8），第一个字符是 ASCII 字母或数字，其余是 `\w` 或 `-`（含非英文字母和 `_`，不含空格、控制字符和其他格式字符）；服务器启动时数据库里已有的、不合规则的 ID（旧版服务端只查长度时存下的）仍可注册、保留原 ID，启动日志记有多少个。`QRD_MAX_PEERS`（100000）：设备表的上限，满了从未见过的设备不能注册（告警 2023），已注册的不受影响；超过 10 万台设备的部署要调高。服务器每 10 分钟删除 24 小时前建的、从未用过的设备记录，伪造的注册停止约 1 天后自动恢复；配置了主备服务器时不删，满了要手工清理或调高这一项。
  - `QRD_RUNTIME_CONSOLE`（默认 N）：回环上的文本运行时控制台。
  - `QRD_BACKUP_FILE_MODE`（默认 0640，可选 0600 / 0640 / 0644）：写在 `qrdesk-backup.service` 的 drop-in 里。
  - 中继的 `QRD_RELAY_REGISTER` 可以是逗号分隔的多个主服务器地址（主备 ID 服务器时同时向两台报到）。

## 6. 首次启动之后

```bash
# 服务器公钥：客户端要填的 Key
sudo cat /home/QRDServer/data/id_ed25519.pub; echo
# 初始管理员密码（改密后此文件自动删除）
sudo cat /home/QRDServer/data/initial-admin-password; echo
# 改管理员密码（交互输入，至少 10 位）
sudo -u qrdesk bash -c 'cd /home/QRDServer/data && /home/QRDServer/bin/QRDesk-utils user passwd admin'
# 自检：文件权限、默认密码、证书与地址（--host 可填域名或 IP）
sudo -u qrdesk bash -c 'cd /home/QRDServer/data && /home/QRDServer/bin/QRDesk-utils doctor --host rd.example.com'
```

`doctor` 的“Key-bound TLS certificate”一节显示 Key 绑定证书是否与本服务器的密钥对应、还剩多少天，以及它的 SHA-256 指纹。服务启动时日志里也会打印这个指纹（`key-bound TLS certificate SHA-256 …`）。

`QRDesk-utils` 必须在数据目录下、以 `qrdesk` 身份运行。数据目录是 750、属 `qrdesk`，普通管理员账号 `cd` 不进去，所以 `cd` 要放在 `sudo -u qrdesk bash -c '…'` 里面；写成 `cd /home/QRDServer/data && sudo -u qrdesk …` 会在 `cd` 这一步失败，后面的命令根本不执行。

## 7. 建议的加固

在 drop-in 里设置：

```ini
[Service]
# 明文 API 端口默认关闭（QRD_PLAIN_API=off），所有客户端都走 HTTPS；只有确需兼容时才设 updates / full
```

登录必须加密、设备名册必须登录才能取、信令只认一次性证明，这几项已经是默认值（`QRD_LOGIN_PLAIN=N`、`QRD_LISTPEERS_TOKEN=Y`、`QRD_RDV_ONLY=Y`、`QRD_RDV_RAW=N`），不用再设。只在确有旧客户端要接入时才放宽，见 [architecture.md](architecture.md) 第 10 节。

同账号免密只认绑定请求方设备的新式证明（`QRD_RDV_P1=N`）、设备签名请求必须带 nonce（`QRD_SIG_NONCE=Y`），这两项也已是默认值，所有 QRDesk 客户端都满足，不用再设；不要为旧客户端把它们改成 `Y` / `N`。

可选：

- 网页管理台：`QRD_ADMIN_WEB=Y`，默认只允许从服务器本机访问，要在内网访问须用 `QRD_ADMIN_WEB_ALLOW` 指定来源网段（如 `192.168.1.0/24`），或者先从本机（例如经 SSH 隧道）打开管理台，在“系统 › 管理台访问”里加入局域网地址或网段（见 [operations.md](operations.md) 第 8.1 节）；然后访问 `https://rd.example.com:21120/admin/`。只用 IP 时访问 `https://192.168.1.10:21120/admin/`：浏览器不认 Key 绑定证书，会提示连接不安全；先在浏览器的证书详情里核对 SHA-256 指纹与 `doctor`（第 6 节）或服务日志里的一致，再继续访问。
- 加密备份：见 [operations.md](operations.md) 第 6 节。
- DDNS：服务器的公网 IPv6 / IPv4 会变时，由服务端自己更新 DNS 记录，在管理台的“DDNS”页配置，见 [operations.md](operations.md) 第 8.2 节。
- 更多中继：在管理台的“中继”页维护中继名单，另一台主机上的中继可以向本服务器报到，见 [operations.md](operations.md) 第 8.3 节。
- 备用 ID 服务器：再装一台 QRDeskServer 与本机共用服务器密钥、镜像账号数据，本机连不上时客户端自动改用它，见 [operations.md](operations.md) 第 8.4 节。
- 全部设备都更新到当前客户端后，设 `QRD_RELAY_REQUIRE_KEY=Y`，不带 Key 的中继请求一律拒绝（见 [operations.md](operations.md) 第 7.1 节）。
- 连接方式统计：`QRD_PATH_STATS=Y` 时，管理台首页显示每天有多少会话直连、多少走中继，见 [operations.md](operations.md) 第 8.6 节。
- 浏览器控制：让用户不装客户端、用浏览器控制自己的设备，见第 7.1 节。
- 点对点辅助：`UDP_PUNCH`（UDP 打洞）和 `QRD_IPV6_PUNCH`（转发双方的公网 IPv6 地址，让两端经 IPv6 直连）默认都开，一般不用改；服务器本身不需要 IPv6。设成 `N` 时客户端只走 IPv4 打洞或中继。

### 7.1 浏览器控制（可选）

默认关闭。开启前先了解：

- **主机名会永久公开。** 浏览器只认公共 CA 的证书，公共证书一经签发，上面的名字就永久留在公开的证书日志里，无法撤回。所以要用一个单独的主机名（下文用 `control.example.com`），不能是账号接口、中继或备用 ID 服务器在用的；名字里不要带不想公开的信息。
- 会话总走中继并经过 QRDeskServer；画面和输入端到端加密，但网页本身由服务器提供，使用者要信任这台服务器（[architecture.md](architecture.md) 第 7.2 节）。

前提：管理台已开启；名单里至少有一台中继（服务文件的 `-r` 即可）；没有设 `QRD_TLS_PINNED=N`；由管理台申请证书时，域名的 DNS 在阿里云、DNSPod、Cloudflare 或华为云。

1. **DNS**：给 `control.example.com` 加 A 记录（有公网 IPv6 时再加 AAAA），指向服务器公网地址；地址会变时，在管理台“DDNS”页把它加进同一套配置。
2. **打开入口**：在 `QRDeskServer.service` 的 drop-in 里加下面两行，然后 `sudo systemctl daemon-reload && sudo systemctl restart QRDeskServer`。

   ```ini
   [Service]
   Environment=QRD_WEB=Y
   Environment=QRD_WEB_HOST=control.example.com
   ```

3. **端口**：放行 TCP 41121（`sudo ufw allow 41121/tcp`，端口用 `QRD_WEB_PORT` 改）；在路由器后面时，把外部 TCP 41121 转发到服务器的同号端口。外部端口不同时，`QRD_WEB_HOST` 写成 `control.example.com:8443` 这样。经 IPv6 访问要设 `API_BIND=::`。
4. **证书**：管理台“系统 › 证书”的“浏览器控制证书自动续签（ACME，公共 CA）”里点“ACME 设置…”，选 DDNS 页保存过的 DNS 账号，勾选“启用自动续签”，再点“立即续签…”。成功后入口自动开放，以后自动续签。先用测试环境（staging）试流程时，走通后要改回正式环境再申请一次。证书由别的工具维护时，改设 `QRD_WEB_TLS_CERT` 和 `QRD_WEB_TLS_KEY`（`qrdesk` 账号要能读）。
5. **检查**：管理台“系统 › 健康检查”的“浏览器控制入口”正常；从外网打开 `https://control.example.com:41121/web/` 能看到登录页，没有证书警告。
6. **账号与设备**：给要用的账号签发绑定码、绑定手机验证器，并在每台要控制的设备上打开“设置 › 本机被控 › 允许从浏览器控制本机”，见 [operations.md](operations.md) 第 8.7 节；关闭方法和排障也在那里（第 8.7、9 节）。

## 8. 防火墙示例（ufw）

```bash
sudo ufw allow 21115:21117/tcp
sudo ufw allow 21120/tcp
sudo ufw allow 21115:21117/udp
# 只有开启了明文 API（QRD_PLAIN_API=updates|full）时才需要：
# sudo ufw allow 21114/tcp
# 只有开启了浏览器控制（QRD_WEB=Y）时才需要：
# sudo ufw allow 41121/tcp
```

UDP 21115 只用于检测 UDP NAT 类型；不放行时其他功能不受影响。

**不要**对外开放 WebSocket 端口 21118/21119（QRDesk 客户端不用 WebSocket；21119 的 WebSocket 中继默认根本不监听，要设 `QRD_RELAY_WS=Y` 才开）：它们只给本机或内网的反向代理（WSS）用，而且代理的地址必须写进 `TRUSTED_PROXIES`，`X-Real-IP` / `X-Forwarded-For` 才会被采信。这与 `install.sh` 结束时打印的端口清单一致。

只在内网使用管理台时，不需要额外放行：它和 HTTPS 接口同端口，靠 `QRD_ADMIN_WEB_ALLOW` 和管理台白名单限制来源。

只跑中继的另一台主机只需放行中继端口：TCP 和 UDP 的 21117（`sudo ufw allow 21117/tcp`、`sudo ufw allow 21117/udp`）；它向主服务器报到时是出站连接主服务器的 21120，不需要入站规则。开了 DDNS 的服务器要能出站访问 HTTPS（DNS 服务商的接口和查询公网地址的网址）。

备用 ID 服务器（[operations.md](operations.md) 第 8.4 节）与主服务器放行同样的端口（至少 21116 TCP/UDP、21120 TCP，本机跑中继时再加 21117 TCP/UDP）；两台服务器之间的 21120 要互通。

客户端设备上的端口与这里无关：客户端开启“允许 IP 直接访问”时在本机监听 21118（明文），开启局域网加密连接时监听 21121，见 [install-client.md](install-client.md) 第 5.3 节。服务器的 WebSocket 端口恰好也是 21118，两者不是一回事。
