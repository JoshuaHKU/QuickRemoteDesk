[English](build.en.md)

# 从源码编译

## 1. 服务端（Linux）

| 依赖 | 版本 |
|---|---|
| Rust | stable（1.75 及以上） |
| clang / libclang | 用于 bindgen（KCP） |

```bash
sudo apt install build-essential clang libclang-dev pkg-config
cd server
cargo test            # 单元与接口测试，包括管理台、TLS、版本分发
cargo build --release
```

产物：`target/release/QRDeskServer`、`QRDeskRelay`、`QRDesk-utils`。

- sqlx 的 SQL 在编译期按 `server/db_v2.sqlite3` 校验。这个文件只含表结构，修改表结构时要同步更新它。
- bindgen 找不到 libclang 时设 `LIBCLANG_PATH`（例如 `/usr/lib/llvm-18/lib`）；找不到 `stddef.h` 时设 `KCP_SYS_EXTRA_HEADER_PATH` 为 gcc 的 include 目录。
- 离线编译：先在联网机器上 `cargo vendor`，把 `vendor/` 与生成的 `.cargo/config.toml` 一起拷过去。

## 2. 客户端

### 2.1 共同依赖

| 依赖 | 版本 |
|---|---|
| Rust | stable（1.75 及以上，开发时用 1.97） |
| Flutter | 3.24.5 |
| vcpkg | `client/vcpkg.json` 里 `builtin-baseline` 指定的版本；提供 libvpx、libyuv、opus、aom 等 |
| Python | 3.9 及以上（`build.py`） |

```bash
git clone https://github.com/microsoft/vcpkg && ./vcpkg/bootstrap-vcpkg.sh
export VCPKG_ROOT=$PWD/vcpkg
cd client && $VCPKG_ROOT/vcpkg install --x-install-root="$VCPKG_ROOT/installed"
```

flutter_rust_bridge 生成的绑定代码已经在仓库里，改了 `src/flutter_ffi.rs` 的接口才需要重新生成。

### 2.2 macOS（Apple Silicon）

需要 Xcode（命令行工具不够，ScreenCaptureKit 与 Swift 部分要完整 Xcode）。

```bash
cd client
python3 build.py --flutter --hwcodec
# 产物：flutter/build/macos/Build/Products/Release/QRDesk.app
```

自行编译的 app 没有签名和公证；不签名时用户第一次打开要右键 › 打开。

**要用自动更新，必须用固定的代码签名身份签名。** 客户端核对新版本的指定要求（designated requirement）与清单一致，macOS 也按它保留屏幕录制、辅助功能等授权。所以准备一个长期使用的身份（Apple 的 Developer ID Application 证书，或在“钥匙串访问”里自建的代码签名证书），每个 build 都用它签：

```bash
codesign --deep --force --options runtime -s "<签名身份>" flutter/build/macos/Build/Products/Release/QRDesk.app
codesign --verify --deep --strict flutter/build/macos/Build/Products/Release/QRDesk.app
codesign -dr - flutter/build/macos/Build/Products/Release/QRDesk.app   # "designated =>" 这一行每个 build 都应相同
ditto -c -k --keepParent flutter/build/macos/Build/Products/Release/QRDesk.app QRDesk-1.0.0-b<build>-macos.zip
```

未签名的 app 不能用 `qrd-sign.py` 发布；ad-hoc 签名（`-s -`）的指定要求是每个 build 都不同的 cdhash，客户端会拒收。签名和发布见 [operations.md](operations.md) 5.1 节。

### 2.3 Windows（x64）

需要 Visual Studio 2022（“使用 C++ 的桌面开发”）、LLVM（bindgen 用）。

```bat
cd client
python build.py --portable --flutter --hwcodec --vram
```

产物是自安装程序 `QRDesk-<版本>-install.exe`（安装与便携两用）。

### 2.4 Linux（Ubuntu 24.04 / 26.04，x86_64）

在 Ubuntu 24.04 上编译，产物在 24.04 和 26.04 上都能装；在 26.04 上编译的包依赖更新的 glibc，24.04 装不上。只有 26.04 时可以用 24.04 的容器。

```bash
sudo apt install build-essential clang cmake ninja-build nasm yasm pkg-config git curl zip unzip \
  python3 dpkg-dev meson autoconf automake libtool autoconf-archive m4 bison flex gperf \
  libgtk-3-dev libxcb-randr0-dev libxdo-dev libxfixes-dev libxcb-shape0-dev libxcb-xfixes0-dev \
  libasound2-dev libpulse-dev libpam0g-dev libssl-dev libgstreamer1.0-dev \
  libgstreamer-plugins-base1.0-dev libva-dev libdrm-dev libegl-dev libgles2-mesa-dev libgbm-dev \
  libpipewire-0.3-dev libspa-0.2-dev libdbus-1-dev libudev-dev libcap-dev libseccomp-dev \
  libclang-dev llvm-dev libunwind-dev libayatana-appindicator3-dev
cd client
python3 build.py --flutter --hwcodec
# 产物：qrdesk_<版本>+<build>_amd64.deb
```

编译脚本会检查产物需要的 glibc 版本。`--drm`（以 root 直接读显卡画面）是上游的实验功能，会绕过桌面的屏幕共享授权，公开版不带。

### 2.5 可选的编译期变量

| 变量 | 作用 |
|---|---|
| `QRD_RELEASE_PUBKEY` | 发布公钥（base64，`release-tools/qrd-sign.py keygen` 生成）。设了才启用自动更新，客户端只安装用对应私钥签名的版本（[architecture.md](architecture.md) 第 6 节） |
| `QRD_API_CA` | 私有 CA 证书（PEM 内容）。服务器用私有 CA 签发的证书时需要。设了之后账号接口**只信任这一个 CA**（不再信任系统根证书），并且只能走 HTTPS；不设则只信任系统根证书 |

两者都不设，就是一个不检查更新、只信任公共证书的通用客户端。

### 2.6 测试

```bash
cd client
(cd libs/hbb_common && cargo test --lib -- sealed qrd_ key_bound_tests bytes_codec fs::)
(cd libs/enigo && cargo test --lib qrd_)
(cd libs/scrap && cargo test --lib qrd_)
cargo test --lib --features flutter -- qrd_ vdisplay video_qos http_client common::tests fork_translation_tests clipboard_forward
(cd flutter && flutter test)
(cd ../server && cargo test)
```

Rust 测试里有一部分会读写本地配置；在一台装着 QRDesk 的机器上运行时，建议设一个临时的 `HOME`（macOS、Linux）或 `APPDATA`（Windows），以免改动真实配置。

### 2.7 发布检查

- 版本号在 `client/flutter/pubspec.yaml`（`1.0.0+<build>`），build 号每次发布严格递增；`Cargo.toml` 的版本要与主版本一致。
- 签名前确认产物就是这次编译的：macOS 看 `Info.plist` 的 `CFBundleVersion`，Windows 看 `QRDesk.exe` 的文件版本，Linux 看 `dpkg-deb -f <包> Version`。

## 3. 浏览器控制的网页

`web/` 是浏览器控制的网页：协议、加密和按键对照用 Rust 写，编译成 WebAssembly，外面是普通的 JavaScript。生成的文件已经提交在 `server/src/web/page/`，编译服务端时直接编进程序，**只编译服务端或客户端时不需要这一步**。

改了 `web/` 下的文件或 `client/libs/hbb_common/protos/message.proto` 之后才要重新生成，并把两边一起提交；文件和清单对不上时，服务端会编译失败。

```bash
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130 --locked
cd web
./build.sh            # 生成并替换 server/src/web/page/
./build.sh --quick    # 只核对现有文件是否由当前源码生成
./test.sh             # 测试，需要 Node.js
./test.sh --browser   # 另外在 Chrome 里测试页面，还需要 ffmpeg 和 openssl
```

更多说明见 [web/README.md](../web/README.md)。
