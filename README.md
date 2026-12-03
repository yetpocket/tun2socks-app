# Tun2Socks

[![Build](https://github.com/taikulawo/tun2socks-app/actions/workflows/build-tun2socks-app.yml/badge.svg)](https://github.com/taikulawo/tun2socks-app/actions/workflows/build-tun2socks-app.yml)

基于 [xjasonlyu/tun2socks](https://github.com/xjasonlyu/tun2socks) (`v2.5.2`) 构建的独立跨平台（**macOS / Windows**）SOCKS5 → TUN 桌面工具：只需填入 SOCKS5 地址并点击开启，即可通过虚拟网卡（macOS `utun` / Windows `Wintun`）把本机流量透明导入 SOCKS5 代理。

它是一款**独立的通用工具**，本身不包含任何代理协议实现、订阅、节点或分流规则：只要目标是一个标准 SOCKS5 代理即可使用。

## 项目定位

本仓库只做一件事：为 [`xjasonlyu/tun2socks`](https://github.com/xjasonlyu/tun2socks) 提供一个轻量 GUI 外壳。

- **是**：Electron 界面 + 本地鉴权控制通道 + 跨平台 TUN/路由/DNS 管理，把本机流量转发到用户填写的 SOCKS5 地址。
- **不是**：任何特定 VPN / 代理客户端的一部分。它不内置账号体系、不连接任何专有服务端、不包含其他项目的协议实现或品牌，也不提供订阅、节点、规则集等代理客户端功能。
- 输入只有一个标准 SOCKS5 端点，输出只有一块 TUN 网卡；除此之外不依赖任何外部服务。

## 路由模式

- **全局模式**（默认，不配置 `routes`）：通过 `0.0.0.0/1 + 128.0.0.0/1` 接管全部 IPv4 流量（可选 `enable_ipv6` 接管 IPv6）。
- **按规则模式**（配置 `routes`）：仅把显式列出的目标 CIDR 路由进 TUN，保持系统默认路由不变；`bypass` 中的 CIDR（如 SOCKS5 服务器自身所在的网段）始终走物理网卡，避免回环。

## 核心特性

- **极简交互**：填写 SOCKS5 地址（如 `192.168.43.1:7890` 或 `socks5://user:pass@host:port`）→ 点击电源按钮即可接管全机流量，自动记住历史地址。
- **内置 `xjasonlyu/tun2socks/v2` 核心引擎**（`core/`）：
  - 使用 gVisor 用户态 TCP/IP 协议栈与 `wireguard-go` TUN 驱动。
  - **按规则路由**：支持 `routes` / `bypass` 精确控制哪些目标走 TUN、哪些走物理网卡。
  - **自动防回环**：启动前先解析 SOCKS5 域名并做握手探测；将出站 Socket 绑定到物理网卡（macOS `IP_BOUND_IF` / Windows `IP_UNICAST_IF`），并为非直连子网的 SOCKS5 服务器自动添加 `/32` 旁路路由。
  - **兼容纯 TCP SOCKS5 代理**：优先走标准 SOCKS5 `UDP ASSOCIATE`；若上游 SOCKS5 不支持 UDP（如 Android 局域网代理、`ssh -D`），针对 DNS（UDP/53）自动回退到 SOCKS5 TCP 转发（RFC 1035）。
  - **单次提权 + 无残留恢复**：macOS 通过 `osascript`、Windows 通过 UAC 仅在开启时提权一次；断开或退出时通过本地鉴权控制通道优雅关闭并还原路由与 DNS。若前端意外崩溃，核心进程的父 PID 看门狗会自动还原系统路由并退出。

## 目录结构

```text
tun2socks-app/
├── core/                  # Go 核心（嵌入 github.com/xjasonlyu/tun2socks/v2）
│   ├── main.go            # CLI、本地鉴权 SSE/HTTP 控制服务、父进程看门狗
│   ├── engine.go          # tun2socks 协议栈生命周期、SOCKS5 连通性探测
│   ├── proxy_dns.go       # SOCKS5 UDP + DNS-over-TCP 自动回退封装
│   ├── router.go          # 通用配置、代理地址解析与本地子网判断
│   ├── router_darwin.go   # macOS utun / route / networksetup DNS 管理
│   ├── router_windows.go  # Windows iphlpapi / Wintun / netsh 路由与 DNS 管理
│   └── router_linux.go    # Linux 路由管理（开发调试）
├── scripts/
│   ├── build-core.js      # 交叉编译 tun2socks-core，Windows 自动附带 wintun.dll
│   └── fetch-wintun.js    # 下载并 SHA256 校验官方 wintun-0.14.1.zip
├── src/
│   ├── main.js            # Electron 主进程（提权启动、SSE 状态同步、托盘）
│   ├── preload.js         # contextBridge 安全桥接
│   └── renderer/          # 前端界面（HTML / CSS / JS）
└── package.json
```

## 本地开发与构建

前置依赖：Go 1.20+（CI 使用 Go 1.21，以兼容当前固定版本的 gVisor）、Node.js 22+。

```bash
git clone https://github.com/taikulawo/tun2socks-app.git
cd tun2socks-app
npm install
```

### 运行测试（Go 核心）

```bash
npm run test:core
```

### 本地启动调试

```bash
npm run dev
```

### 打包 macOS 客户端

```bash
# Apple Silicon (M1/M2/M3/M4)
npm run dist:mac:arm64

# Intel Mac
npm run dist:mac:x64
```

### 打包 Windows 客户端

构建脚本会自动下载并校验官方 [Wintun 0.14.1](https://www.wintun.net/)，将对应架构的 `wintun.dll` 与 `tun2socks-core.exe` 一同打入安装包：

```bash
# Windows x64 (NSIS 安装包 + Portable 便携版)
npm run dist:win:x64

# Windows ARM64
npm run dist:win:arm64
```

如构建机离线，可手动下载 `wintun-0.14.1.zip` 并将 `wintun.dll` 放至仓库根目录下的 `vendor/wintun/amd64/wintun.dll`（或 `arm64/`）。`vendor/`、`bin/`、`release/` 与 `runtime/` 都是本地生成或运行时目录，不纳入版本控制。

## 使用注意

1. **避免本机 `127.0.0.1` 代理死循环**：若填写的 SOCKS5 代理位于局域网/手机热点（如 `192.168.43.1:7890`）或远端主机，开箱即用；若填写本机 `127.0.0.1:<port>`，请确保该本地代理自身的出站流量已做接口绑定或分流，否则会形成路由回环。
2. **管理员权限**：创建 TUN 虚拟网卡和修改全局路由需要系统管理员权限（macOS 弹窗输入密码 / Windows UAC 确认）。
