# LocalSend 信创离线版 (`localsend-xc`)

> 非官方社区第三方纯 Rust 零依赖桌面重构版，基于 [LocalSend](https://github.com/localsend/localsend)（Apache-2.0），兼容官方手机/桌面端 LocalSend v1.18 / v1.19（Protocol v2.2）。

专为解决官方 Linux `.deb` 硬依赖 `libc6 >= 2.34` 导致 **银河麒麟 V10（glibc 2.31）** 与 **统信 UOS 20（glibc 2.28）** 无法安装运行的问题而打造。

---

## 核心特性

- **纯 Rust 零依赖单文件**：
  - 无 Flutter / Electron / Tauri / WebView / Qt / GTK / Python / C++ 运行库（零 `libstdc++`）；
  - 零 OpenSSL（零 `libssl.so` / `libcrypto.so`），使用 `rustls` + `ring` + `rcgen` 实现自签名 RSA-2048 HTTPS/mTLS；
  - Linux 产物通过严格 ELF 审计：**最高 GLIBC 符号 ≤ `2.17`**，零 `GLIBC_PRIVATE` / `GLIBCXX`，仅依赖 `libc.so.6`、`libm.so.6`、`libpthread.so.0`、`libdl.so.2`。
- **纯 CPU 软件渲染（老旧国产显卡友好）**：
  - 基于 `iced 0.14`（`tiny-skia` 纯 CPU 软渲染），零 OpenGL / Vulkan 驱动依赖，彻底避免国产显卡黑屏闪退；
  - 运行时自动探测系统已有简体中文字体（微软雅黑 / Noto Sans CJK SC / Source Han Sans / 文泉驿），不打包未授权商用字体。
- **与官方 LocalSend v1.18/v1.19 协议互通**：
  - 支持 UDP 组播（`224.0.0.167:53317`）自动发现、一键 `/24` 网段并发扫描（解决禁组播路由器）、手动输入 IP 直连、手动绑定物理网卡（解决虚拟网卡发错网段）；
  - 全链路流式读写磁盘（512 KiB 缓冲）、支持多层嵌套文件夹保留、纯文本 `preview`（HTTP 204）直传、0 字节空文件、同名 `(1)` 防覆盖、`.part` 原子重命名与中途取消自动清理、严格路径穿越与符号链接逃逸防御。
- **离线增强与跨平台桌面体验**：
  - 1:1 复刻经典青绿（Teal）浅色/暗黑双主题与「接收 / 发送 / 设置」三页签；
  - 纯离线内嵌单页网页扫码收发（零外部 CDN、纯 SVG 矢量二维码、RFC 5987 防中文下载乱码）；
  - 自动保存三段策略（关 / 收藏夹 / 开）、接收 PIN 码防爆破限流、接收历史（最近 200 条）、防火墙一键放行诊断命令、Windows / Linux SNI 系统托盘（无 SNI 自动降级任务栏最小化）。

---

## 快速安装

前往 [Releases](https://github.com/sh4716/localsend-xc/releases) 下载对应平台安装包：

- **银河麒麟 V10 / 统信 UOS 20（飞腾/鲲鹏 ARM64）**：
  ```bash
  sudo dpkg -i localsend-xc_1.0.0_arm64.deb
  ```
- **银河麒麟 / UOS / 常规 Linux（x86_64）**：
  ```bash
  sudo dpkg -i localsend-xc_1.0.0_amd64.deb
  ```
- **Windows 10 / 11（64 位绿色单文件）**：
  解压 `localsend-xc-1.0.0-windows-x86_64.zip` 后直接双击 `localsend-xc.exe`（已静态链接 CRT，免装运行库）。

> **防火墙提示**：如局域网内无法互相发现，请在防火墙放行 TCP/UDP `53317` 端口，或在软件「接收页 → 本机信息 / 防火墙」中一键复制对应平台的放行命令。

---

## 从源码构建与审计

```bash
# 运行单元与端到端 HTTPS 协议集成测试
cargo test -j 1

# 构建 Windows Release 静态 CRT 绿色包
python packaging/build_windows_release.py

# 交叉编译并执行 Linux ARM64 / x86_64 严格 ELF <= 2.17 审计与打包（需 cargo-zigbuild + zig）
python packaging/build_rust_linux.py --arch aarch64 --glibc-target 2.17 --max-glibc 2.17
python packaging/build_rust_linux.py --arch x86_64 --glibc-target 2.17 --max-glibc 2.17
```

更多验收步骤与 Linux 自动化体检脚本见 [ACCEPTANCE_TEST_CHECKLIST.md](docs/ACCEPTANCE_TEST_CHECKLIST.md) 与 [verify_linux.sh](scripts/verify_linux.sh)。

---

## 开源协议与致谢

- 本项目遵循 [Apache License 2.0](LICENSE)，详见 [NOTICE](NOTICE) 与 [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt)。
- 致谢上游开源项目 [LocalSend](https://github.com/localsend/localsend) 原作者 Tien Do Nam (Tienisto) 及全体社区贡献者。本项目为第三方独立 Rust 重构，所有图标均为原创矢量绘制，未使用官方商标 Logo。
