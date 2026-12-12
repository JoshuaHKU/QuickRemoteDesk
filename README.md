[English](README.en.md)

# QuickRemoteDesk

自建服务器的 Windows / macOS 远程桌面。客户端 **QRDesk**，服务端 **QRDeskServer**（信令）与 **QRDeskRelay**（中继），外加命令行工具 **QRDesk-utils**。

QuickRemoteDesk 基于 [RustDesk](https://github.com/rustdesk/rustdesk) 开源版及其服务端 [rustdesk-server](https://github.com/rustdesk/rustdesk-server) 修改而来，按 **AGPL-3.0** 发布。它不包含任何内置的公共服务器：使用前必须部署自己的服务端。

## 和上游相比的主要区别

| 方面 | QuickRemoteDesk |
|---|---|
| 服务器 | 不内置任何公共服务器；首次启动有向导，填域名和 Key，并逐项测试连通性 |
| 账号 | 服务端自带账号与设备 API（HTTPS）；同一账号的设备之间免密连接（凭绑定设备的一次性证明和设备签名），账号设备自动出现在“我的设备”，“最近 / 收藏 / 局域网”里也显示设备名；可选本地“进入密码”，打开应用先验证 |
| 界面 | 左侧导航（首页 / 我的设备 / 最近 / 收藏 / 局域网）；设备卡片与列表；设置页按用途分为常规、本机被控、远程控制、网络、账号与安全、更新、关于 |
| 会话 | 工具栏四个菜单（显示 / 画质 / 输入 / 会话）；质量徽标与数据条（延迟、帧率、码率、编解码、传输分辨率、路径、编解码耗时）；带宽不足时提示降级原因（由被控端上报）；会话先用最快连上的路径开始，之后在后台寻找更好的路径（例如同一局域网或 VPN 的直连）并在会话中途无缝切换，变差则切回；本机网络变化（换 Wi-Fi、VPN 断开）后续接或自动重连；同时连多台本账号设备时，可在这些设备之间共享剪贴板 |
| 被控端提示窗 | 不可关闭（同账号连接也显示），可收起成贴边小条或最小化，授权后自动让开（macOS 最小化到 Dock）；显示对方账号、设备名、认证方式和“正在使用”的输入类型；可从被控端立即开启隐私屏；多连接列表 |
| 网络 | 打洞、IPv6 直连（双方都有公网 IPv6 时，即使 IPv4 只能走中继）、私网（VPN）候选、中继 TCP 与 UDP（KCP，可选 FEC），按对端记住选路结果；不使用第三方 STUN 服务器 |
| macOS | 虚拟显示屏（作为副屏）、ScreenCaptureKit 采集、VideoToolbox 零拷贝编码、FileVault 安全重启、远程注销 |
| 运维 | 访问记录与告警推送、远程唤醒（同网段时本机直接发送，否则由服务器挑选同网段的在线设备代发）、签名的版本分发与灰度渠道（渠道与签名时刻写在签名清单里，转正式需重新签名）、加密备份、网页管理台（查看，以及账号、设备、版本、告警的常用操作）、一键安装脚本 |

## 支持的平台

| 平台 | 状态 |
|---|---|
| Windows 10/11 x64 | 支持、经过测试 |
| macOS 12.3+（Apple Silicon） | 支持、经过测试；Intel Mac 未测试 |
| Linux、Android、iOS | **不支持**。上游代码还在仓库里，能否编译、能否工作都没有验证；本项目新增的功能（我的设备、提示窗、虚拟显示屏、版本分发等）没有为这些平台实现。欢迎自行尝试，但请不要据此提交问题 |
| 服务端 | Linux x86_64 + systemd（在 Ubuntu 22.04/24.04 上测试） |

## 目录

| 路径 | 内容 |
|---|---|
| `client/` | 客户端（Rust + Flutter） |
| `server/` | 服务端（Rust）：QRDeskServer、QRDeskRelay、QRDesk-utils，以及 systemd 单元和安装脚本 `install.sh` |
| `release-tools/` | 发布签名工具 `qrd-sign.py`（自动更新用） |
| `docs/` | 文档，见下表 |

## 文档

| 文档 | 内容 |
|---|---|
| [docs/architecture.md](docs/architecture.md) | 详细设计：组件、端口、协议扩展、账号与设备 API、版本分发、管理台、安全模型 |
| [docs/install-server.md](docs/install-server.md) | 服务端安装：编译、目录与账号、TLS 证书、systemd、防火墙 |
| [docs/install-client.md](docs/install-client.md) | 客户端安装：Windows、macOS、首次向导、预置服务器的安装包 |
| [docs/operations.md](docs/operations.md) | 运维：账号、设备、访问记录、告警、版本分发、备份与恢复、升级、版本兼容、日志与排障 |
| [docs/build.md](docs/build.md) | 从源码编译客户端与服务端 |
| [server/docs/environment-variables.md](server/docs/environment-variables.md) | 服务端全部配置项与环境变量 |

## 许可

本项目按 [GNU AGPL-3.0](client/LICENCE) 发布。RustDesk 的版权归其作者所有；本仓库中的修改同样以 AGPL-3.0 提供。若你修改后对外提供服务，需要按 AGPL 向用户提供对应的源代码。

“RustDesk”是其所有者的名称。QuickRemoteDesk 与 RustDesk 官方无关联。
