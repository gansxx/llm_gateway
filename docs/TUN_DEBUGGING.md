# LLM Gateway 本地 TUN 模式与 sing-box 共存调试指南

本文档总结了 `llm-gateway` 本地 Wintun 虚拟网卡（`llm-gw-tun`）在 Windows 宿主机环境下与 `sing-box` TUN 共存时的架构设计、安全回滚机制、端到端调试流程及已验证的排坑记录。

---

## 1. 架构与运行模式

`llm-gateway` 采用 **方案 2：Base URL 优先 + TUN 选择性 TLS MITM 兜底** 的混合架构：

| 运行模式 | `mode` 参数 | 适用场景 | 宿主机影响 |
| --- | --- | --- | --- |
| **Base URL 直连** | 无需开启 TUN | Claude Code（`ANTHROPIC_BASE_URL`）、Codex（`OPENAI_BASE_URL`）等原生支持自定义 Base URL 的 Agent | 无任何网卡或路由改动 |
| **沙箱模拟模式** | `"sandbox"` | 自动化测试与控制面板策略模拟（`cargo test` / UI 模拟器） | **绝对隔离，绝不修改宿主机网卡或路由表** |
| **宿主机真实 TUN** | `"system"` | 捕获未开放 Base URL 配置的客户端（如 Antigravity / `language_server.exe`、闭源 IDE） | 创建真实 Windows Wintun 虚拟网卡 `llm-gw-tun` 并配置高优先级路由（需管理员权限） |

- **内嵌 `wintun.dll`**：编译期若存在 `assets/wintun/x86_64/wintun.dll`（见 [build.rs](file:///g:/projects/Rust_project/llm_gateway/build.rs) 与 [system.rs](file:///g:/projects/Rust_project/llm_gateway/src/tun/system.rs) 中的 `ensure_wintun_dll()`），启动 `system` 模式时会自动做 SHA-256 校验并释放至 `./data/wintun.dll`（或 `%LOCALAPPDATA%\llm-gateway\wintun.dll`），无需目标机器手动下载 DLL。
- **RAII 路由守护**：所有宿主机路由改动均由 [win_host.rs](file:///g:/projects/Rust_project/llm_gateway/src/tun/win_host.rs) 的 `HostRouteGuard` 统一施加与回收；正常调用 `POST /api/tun/stop`、进程退出或按下 `Ctrl+C` 时均会自动执行 `rollback()`。

---

## 2. 安全前置：定时自动回滚 Watchdog 脚本

在宿主机执行真实 TUN 调试前，**强烈建议**先在另一个终端中武装定时回滚保护脚本 [tun_watchdog_rollback.ps1](file:///g:/projects/Rust_project/llm_gateway/scripts/tun_watchdog_rollback.ps1)，防止程序异常卡死时影响本机及远端模型访问。

### 常用命令

1. **启动 60 秒自动回滚定时器**：
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\tun_watchdog_rollback.ps1 -TimeoutSeconds 60
   ```
2. **开启外网连通性探活保护（若探测 `1.1.1.1:443` 失败则提前回滚）**：
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\tun_watchdog_rollback.ps1 -TimeoutSeconds 90 -CheckConnectivity -CheckIntervalSeconds 5
   ```
3. **支持取消标记文件（配合自动化测试脚本）**：
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\tun_watchdog_rollback.ps1 -TimeoutSeconds 45 -CancelFlagFile .\data\cancel.flag
   ```
4. **随时立即强制回滚**：
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\tun_watchdog_rollback.ps1 -RollbackNow
   ```

> 脚本内部动作顺序：调用 `POST http://127.0.0.1:4000/api/tun/stop` → 通过 `netsh` 与 `Remove-NetRoute` 删除 `llm-gw-tun` 上残留的 `/2`、`/1`、`/0` 路由 → 将 `*sing*` 网卡的 `IPv4 Forwarding` 恢复为 `Enabled` 且将 `0.0.0.0/0 RouteMetric` 恢复为 `0` → 记录日志至 `./data/tun_watchdog.log`。

### 回滚后必检命令

```powershell
# 1. 确认无残留 llm-gw-tun 路由（应无输出）
Get-NetRoute -AddressFamily IPv4 -InterfaceAlias "llm-gw-tun" -ErrorAction SilentlyContinue

# 2. 确认 singbox_tun 默认路由 Metric=0 且 Forwarding=Enabled
Get-NetRoute -AddressFamily IPv4 -DestinationPrefix "0.0.0.0/0" | Select-Object ifIndex, InterfaceAlias, NextHop, RouteMetric, InterfaceMetric
(Get-NetIPInterface -InterfaceAlias "singbox_tun" -AddressFamily IPv4).Forwarding

# 3. 验证远端模型/外网连通性恢复（应返回 200）
curl.exe -4 -s -o NUL -w "%{http_code}" https://www.google.com
```

---

## 3. 沙箱与宿主机端到端调试流程

### 3.1 沙箱自动化测试（不改动宿主机）

```powershell
cargo test -- --nocapture
```

验证内容（位于 [tun_sandbox_tests.rs](file:///g:/projects/Rust_project/llm_gateway/tests/tun_sandbox_tests.rs) 与 [integration_tests.rs](file:///g:/projects/Rust_project/llm_gateway/tests/integration_tests.rs)）：
- 原始 IPv4/TCP/UDP 包解析、TLS ClientHello SNI 提取与 UDP 校验和构造；
- `sing-box` 优先级与代理不可达时回退真实网卡（拒绝绑定 Loopback `ifIndex=1`）；
- Anti-Loop、QUIC (`UDP/443`) 阻断、证书固定降级及 SQLite 请求日志零密钥脱敏落库。

### 3.2 宿主机端到端实测步骤（以管理员权限运行）

1. **武装 Watchdog 并以 Debug 日志启动网关**：
   ```powershell
   Start-Process powershell -ArgumentList "-ExecutionPolicy Bypass -File .\scripts\tun_watchdog_rollback.ps1 -TimeoutSeconds 60"
   $env:RUST_LOG = "info,llm_gateway=debug"
   .\target\debug\llm-gateway.exe
   ```
   > 注意：健康检查端点为 `GET http://127.0.0.1:4000/api/health`。

2. **激活宿主机真实 TUN**：
   ```powershell
   Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:4000/api/tun/start" -ContentType "application/json" -Body '{"mode":"system","confirm_host_route_change":true}'
   ```

3. **验证激活态网络状态与流量穿通**：
   ```powershell
   # 确认 172.29.0.1 地址状态为 Preferred (AddressState = 4)
   Get-NetIPAddress -InterfaceAlias "llm-gw-tun" -AddressFamily IPv4 | Select-Object InterfaceIndex, IPAddress, AddressState

   # 确认默认路由优先级：llm-gw-tun (InterfaceMetric=1) < singbox_tun (RouteMetric=10) < 物理网卡
   Get-NetRoute -AddressFamily IPv4 -DestinationPrefix "0.0.0.0/0" | Select-Object ifIndex, InterfaceAlias, NextHop, RouteMetric, InterfaceMetric

   # 验证经由 llm-gw-tun -> singbox_tun 的 DNS 解析与 HTTPS 出站
   Resolve-DnsName -Name api.openai.com -Server 8.8.8.8 -Type A -DnsOnly
   # 若用 Windows 自带 curl.exe (Schannel) 配合本地 MITM CA 测试解密，需加 --ssl-no-revoke 跳过 CRL/OCSP 吊销检查
   curl.exe -4 --ssl-no-revoke --cacert .\data\ca\llm-gateway-root-ca.crt -s -o NUL -w "%{http_code}" https://api.openai.com/v1/models
   curl.exe -4 -s -o NUL -w "%{http_code}" https://www.google.com            # 预期 200
   ```

4. **查看实时流遥测与日志等级过滤**：
   - `GET http://127.0.0.1:4000/api/tun/flows?limit=50&level=debug`（支持 `debug` / `info` / `warn` / `error`，返回顶层 JSON 数组 `Vec<TunFlowEvent>`）。
   - `GET http://127.0.0.1:4000/api/logs?level=info&limit=50`（按等级过滤已落库的 SQLite 网关请求日志）。

5. **停止并确认干净回滚**：
   ```powershell
   Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:4000/api/tun/stop"
   powershell -ExecutionPolicy Bypass -File .\scripts\tun_watchdog_rollback.ps1 -RollbackNow
   ```

---

## 4. Windows + `sing-box` 共存核心排坑记录

以下问题均在宿主机实测中完成复现、定位与代码修复：

| 现象 | 根因分析 | 已落地的工程修复 |
| --- | --- | --- |
| **1. `IP_UNICAST_IF=14` 出站连接仍回环进入 `llm-gw-tun` 并超时** | `v2rayN` / `sing-box` (`stack: "system"`) 会为 `singbox_tun` 开启 `IPv4 Forwarding = Enabled`。当 `llm-gw-tun` 接管最低 Metric 默认路由时，Windows 将绑定 `IP_UNICAST_IF=14` 的转发流反弹回 `llm-gw-tun`。 | [win_host.rs](file:///g:/projects/Rust_project/llm_gateway/src/tun/win_host.rs) `HostRouteGuard::apply()` 在启用期间临时对 `singbox_tun` 执行 `Forwarding=Disabled`；`rollback()`/`Drop` 与 Watchdog 自动恢复 `Enabled`。 |
| **2. 激活后 DNS 报错 `A socket operation was attempted to an unreachable host`（`curl exit=6/7`）且 `FLOWS=0`** | 此前先分配静态 IP `172.29.0.1` 再调用 `adapter.start_session()`，且 Windows 默认启用 IPv4 DAD，导致 `172.29.0.1` 停留在 `AddressState = Tentative`，内核拒绝转发流量。 | [system.rs](file:///g:/projects/Rust_project/llm_gateway/src/tun/system.rs) 先启动 `adapter.start_session()`；[win_host.rs](file:///g:/projects/Rust_project/llm_gateway/src/tun/win_host.rs) 先配置 `metric` 与 `dadtransmits=0`，再配置静态 IP，`172.29.0.1` 立即进入 `Preferred`。 |
| **3. `Next-hop dial failed ... os error 10051`（`WSAENETUNREACH`）** | ① 未开启本地 `7890` 代理时，`proxy_chain` 回退错误使用了 Loopback `ifIndex=1`；② 接口发现未过滤 `ConnectionState = Connected`，误选未联网的有线网卡（如 `以太网 3`）。 | [singbox.rs](file:///g:/projects/Rust_project/llm_gateway/src/tun/singbox.rs) 与 [win_host.rs](file:///g:/projects/Rust_project/llm_gateway/src/tun/win_host.rs) 启动前探活代理端口；`if_index` 严格过滤 `idx > 1` 且仅选择 `Connected` 网卡（优先存活的 `singbox_tun`）。 |
| **4. `smoltcp` 0.11 收包后无响应（TCP 握手静默丢弃）** | `smoltcp` `add_default_ipv4_route(router)` 要求下一跳地址位于接口配置的 `ip_addrs` 子网中。 | [system.rs](file:///g:/projects/Rust_project/llm_gateway/src/tun/system.rs) 将虚拟接口路由正确指向 `peer_ip`（`172.29.0.2`）。 |
| **5. 看不到 Antigravity 日志、只见到 `language_server.exe` 或 `Antigravity.exe` 有连接但未落库** | ① 旧默认规则仅匹配 `language_server_windows*`；② Chromium/Go 后量子 `X25519MLKEM768` ClientHello 超过 1460 字节被截断导致 SNI 为 `-`；③ 触发 Pinning/HTTP2 自动降级 L4 透传后未写入 `request_logs`。 | [db/mod.rs](file:///g:/projects/Rust_project/llm_gateway/src/db/mod.rs) 已更新默认规则及域名；[packet.rs](file:///g:/projects/Rust_project/llm_gateway/src/tun/packet.rs)/[system.rs](file:///g:/projects/Rust_project/llm_gateway/src/tun/system.rs) 实现多段 ClientHello SNI 重组、TLS 1.3 拒绝自动降级及 `tun_l4_passthrough` SQLite 审计落库。 |

---

## 5. 选择性 TLS MITM 证书信任与降级说明

> 完整的系统证书库导入、多运行时环境变量配置与卸载步骤请参见：[CA_CERT_SETUP.md](file:///g:/projects/Rust_project/llm_gateway/docs/CA_CERT_SETUP.md)。

- **导出 / 获取本地 Root CA**：
  - 本地路径：`./data/ca/llm-gateway-root-ca.crt`（对应私钥保存在 `./data/ca/` 下，首次启动自动生成并持久化）。
  - 接口下载：`GET http://127.0.0.1:4000/api/tun/ca.crt` 或在控制面板中一键下载，并按需导入 Windows `CurrentUser\Root` 受信任根证书颁发机构。
- **多运行时环境变量**（针对不读取 Windows 系统证书库的 CLI / 脚本运行时）：
  - Node.js（如 Claude Code 等）：`NODE_EXTRA_CA_CERTS=<绝对路径>\llm-gateway-root-ca.crt`
  - Python / OpenSSL / Go / Rust 客户端：`SSL_CERT_FILE`、`REQUESTS_CA_BUNDLE`
  - Windows 原生 `curl.exe`（基于 Schannel）：使用 `--cacert .\data\ca\llm-gateway-root-ca.crt` 测试本地自签 CA 时需附带 `--ssl-no-revoke`，否则 Schannel 会因本地无 CRL/OCSP 服务报错 `CERT_TRUST_REVOCATION_STATUS_UNKNOWN`（`exit=60`）。
- **自动降级保护**：若闭源客户端存在证书固定（Certificate Pinning）或使用 HTTP/2 gRPC 二进制协议导致 MITM 握手被拒（如 `BadCertificate` 或 TLS 1.3 握手后关闭连接），网关会在 [mitm.rs](file:///g:/projects/Rust_project/llm_gateway/src/tun/mitm.rs) 中将该 `(process, sni)` 自动写入临时 `PinningBypassCache`，后续重连自动降级为 L4 透传并写入 `tun_l4_passthrough` 审计日志，避免 Agent 断网。可在控制面板或通过 `DELETE /api/tun/pinning-bypasses` 清理临时降级缓存。

---

## 6. 跨主机部署与新加密协议大握手报文适配

为确保网关迁移到不同网络环境（不同物理/VPN MTU：`1280` / `1492` / `1500` / `9000`）以及面对未来更长密钥共享扩展的新加密协议（如 `X25519MLKEM768`、`ML-KEM-1024`、`FrodoKEM-1344` 或 TLS Encrypted ClientHello / ECH）时依然稳定嗅探 SNI 并保持连通：

1. **按协议自描述长度动态重组，不依赖固定 MSS/MTU 字节数**
   - [packet.rs](file:///g:/projects/Rust_project/llm_gateway/src/tun/packet.rs) 与 [system.rs](file:///g:/projects/Rust_project/llm_gateway/src/tun/system.rs) 通过解析 TLS Record 2 字节长度与 Handshake ClientHello 3 字节长度（`tls_client_hello_expected_len_with_limit`），自动跨多个 TCP 分段以及多个 `0x16` Handshake 记录拼接完整握手报文后再提取 SNI。
2. **可扩展的缓冲上限与用户态 TCP 窗口**
   - [models.rs](file:///g:/projects/Rust_project/llm_gateway/src/db/models.rs) 在 `MitmConfig` 提供可配置字段 `max_tls_handshake_peek_bytes`（默认 `65_536` = **64 KiB**，覆盖 RFC 8446 16-bit 扩展长度上限，运行时可在 `4 KiB..=256 KiB` 间调节）。
   - `smoltcp` 用户态 TCP Socket 收发缓冲区已提升至 **128 KiB**（`131_072` 字节），防止超大握手包在低 MTU 主机上触发窗口阻塞。
3. **Fail-Open 无损回放与非 TLS 协议零等待**
   - 首字节非 `0x16` 且非明文 HTTP 方法的二进制/专有协议会在读取首个分段后立即放行，不等待 4 秒重组上限；`PrefixedStream` 会将已预读的所有字节原封不动回放给 `TlsAcceptor` 或下一跳直连链路，即使超过上限仍按进程规则/兜底规则无缝放行。
4. **上游 OS 原生 TLS 栈**
   - 网关出站转发上游使用 `tokio_native_tls`（Windows Schannel / Linux OpenSSL），由目标主机系统 TLS 栈原生跟随宿主环境升级密码套件。
5. **新主机 Root CA 快速信任清单**
   - **当前用户信任库（带系统弹窗确认）**：`certutil -user -addstore Root ".\data\ca\llm-gateway-root-ca.crt"` 或 PowerShell `Import-Certificate -CertStoreLocation Cert:\CurrentUser\Root`。
   - **自动化无人值守部署（管理员权限 `LocalMachine\Root`）**：在具备管理员权限的新主机安装脚本中执行 `certutil -addstore Root ".\data\ca\llm-gateway-root-ca.crt"` 可免 GUI 弹窗写入机器级根证书库；同时为 Node.js / Python / OpenSSL 客户端注入 `NODE_EXTRA_CA_CERTS`、`SSL_CERT_FILE`、`REQUESTS_CA_BUNDLE`。
