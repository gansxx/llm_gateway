# LLM Gateway TUN 退出回滚修复与去 `sing-box` 解耦报告

> 日期：2026-12-30  
> 基线提交：`61e6ec8` (`origin/main`)  
> 验证环境：本地离线测试（Windows）+ 独立远端主机 `ssh gansxx@192.168.31.2`（Windows `10.0.26300.10251`，Administrator）

---

## 1. 背景与目标

1. 拉取远端 `origin/main` 最新代码（快进至 `61e6ec8`）。
2. 定位并彻底修复 `llm-gateway` 在 `Ctrl+C` / 控制台关闭后导致原有 VPN TUN 模式无法正常运行的问题。
3. 将网关路由状态、下一跳发现与回滚机制与 `sing-box` / `sing-tun` 虚拟网卡解耦，不再假设特定 VPN 网卡名称存在。
4. 使用 `ssh gansxx@192.168.31.2` 进行真实端到端测试（不触碰本机运行的 `PID 23304` 及本机路由，避免当前会话断连）。

---

## 2. 旧日志与实测定位到的根因

结合历史日志（`data/tun_watchdog.log`、`data/tun_rollback_state.json`、`dashboard_hub` 启动日志）、本机只读网络快照（`/api/tun/status`、`netsh interface ipv4 show interface 61` / `show route`）以及 `192.168.31.2` 实测，确认了以下 5 个根因：

| # | 根因 | 实测证据 |
| --- | --- | --- |
| 1 | **入侵式修改第三方 VPN 网卡** | `tun_rollback_state.json`（`2026-12-30T01:57:22Z`）与 `netsh` 快照证实：当 `v2rayN` 处于纯 TUN 模式（`ProxyEnable=0`、无 `10808` 监听，仅有 `127.0.0.1:10814` Clash REST API）时，旧版强行把 `split_prefix_override`（`/2`）改写为 `0.0.0.0/0`（`metric=0`），**将 `singbox_tun` 的 `Forwarding` 改为 `Disabled`**，并**将其 `0.0.0.0/0` `RouteMetric` 从 `0` 抬高到 `10`**。 |
| 2 | **注入 `0.0.0.0/0` 干扰 VPN 默认出口监听** | 第三方 VPN 引擎通过 `NotifyRouteChange2` 监听 `PrefixLength == 0` 路由选择物理出口。注入 `0.0.0.0/0`（`metric=1 < WLAN 35`）易在启停时触发默认出口竞争或失联。 |
| 3 | **`wintun-tx` 线程泄漏阻止网卡销毁** | `src/tun/system.rs` 中 `wintun-tx` 持有 `Arc<wintun::Session>` 克隆并永久阻塞在 `tx_pkt_rx.blocking_recv()`，导致 `SystemTunHandle::stop()` 释放字段后仍无法触发 `WintunEndSession` / `WintunCloseAdapter`。 |
| 4 | **慢速子进程回滚 + 中文编码 + 持久化污染** | `dashboard_hub` 日志显示网关通过 UAC 提权到独立控制台运行；旧版回滚在中文 Windows 下解析 `netsh` 的 GBK 输出失败后触发多次 `powershell.exe`（4–9s），易被 Windows 控制台关闭超时（5s）或二次 `Ctrl+C` 截断；恢复逻辑还曾写入 `store=persistent` 污染持久化状态。 |
| 5 | **Windows `10.0.26300` 内核转发特性与属性名差异** | ① 在 `192.168.31.2` 实测确认：当上游 TUN 原生 `ForwardingEnabled = true` 时，即便出站 socket 同时绑定 `bind(src_ip:0)` + `IP_UNICAST_IF`，Windows `tcpip.sys` 仍按最长前缀匹配把出站包（`172.18.0.1:*`）转回 `llm-gw-tun` 的 `/2` 路由；仅在 `ActiveStore` 临时将 `ForwardingEnabled` 置 `false` 时，`/2` 路由可与上游 `0.0.0.0/0` 无冲突共存（无需改写 `RouteMetric` 或注入 `0.0.0.0/0`）。② PowerShell `Get-NetAdapter` 的属性名为 `InterfaceType` 而非 `ifType`（之前导致 `以太网` 被误识别为 `upstream_tun`，触发 `os error 10055` UDP 自回环），且需显式设置 `[Console]::OutputEncoding = [System.Text.Encoding]::UTF8`。 |

---

## 3. 核心架构改动

### 3.1 去 `sing-box` / `sing-tun` 解耦
- **[`src/tun/singbox.rs`](../src/tun/singbox.rs)**
  - 将 `InterfaceKind::SingBoxTun` 泛化为 `InterfaceKind::UpstreamTun`（保留 `#[serde(rename = "upstream_tun", alias = "sing_box_tun")]` 向后兼容历史 JSON）。
  - 在 `ResolvedNextHop` 中新增 `source_ipv4` 与 `fallback_source_ipv4`。
  - **移除 `use_equal_prefix_stacking`**：`split_prefix_override` 策略始终只安装 4 条 `/2` 分片路由（`0.0.0.0/2`, `64.0.0.0/2`, `128.0.0.0/2`, `192.0.0.0/2`），绝不强行改写为 `0.0.0.0/0`。
  - `next_hop_for_direct` 按通用优先级解析：`proxy_chain`（本地代理可用时）→ `upstream_tun`（任意拥有默认/`/1` 路由的虚拟 TUN）→ `physical_nic`（无 VPN TUN 网卡时直接使用物理出口）。
- **[`src/tun/win_host.rs`](../src/tun/win_host.rs)**
  - 重写 `discover_windows_host_interfaces`：移除对 `sing_box_patterns` 名称匹配的依赖，纯按 OS `InterfaceType`（`6`/`71` 物理网卡）、`Virtual` 属性及默认/`/1` 路由归属分类为 `Loopback` / `PhysicalNic` / `UpstreamTun`，自动跳过 Tailscale、WSL、Hyper-V、VirtualBox 等非默认出口适配器。
  - 修复 PowerShell 脚本使用 `InterfaceType` 并设置 `[Console]::OutputEncoding = [System.Text.Encoding]::UTF8`。
  - 加固 `probe_proxy_reachable`：SOCKS5 校验握手响应，HTTP 拒绝 Clash REST API（`{"hello":"clash"}`）；关闭系统代理（`ProxyEnable=0`）时不再盲扫本机常见端口。
  - 新增 `connect_anti_loop_tcp_egress` 与 `bind_anti_loop_udp_egress`，在 Windows 上执行 `bind(source_ip:0)` + `IP_UNICAST_IF`（Strong Host Send），并在 `bind` 失败时平滑回退到 `IP_UNICAST_IF`。
- **[`src/db/models.rs`](../src/db/models.rs)**：默认防回环代理守护进程列表扩展为包含 `wireguard*`、`openvpn*`、`tailscaled*`。
- **[`dashboard/app.js`](../dashboard/app.js)、[`dashboard/index.html`](../dashboard/index.html)**：兼容显示 `upstream_tun` 与历史 `sing_box_tun`，文案统一为「上游 VPN / TUN」。

### 3.2 亚毫秒级 Win32 进程内回滚与确定性退出
- **[`Cargo.toml`](../Cargo.toml)**：在 Windows `windows-sys 0.59` 中启用 `Win32_NetworkManagement_Ndis`（本地离线缓存已具备）。
- **[`src/tun/win_host.rs`](../src/tun/win_host.rs)**
  - `HostRouteGuard` 仅在 `llm-gw-tun` 上配置 `metric=1`、`dadtransmits=0`、`forwarding=disabled`、`weakhostsend=disabled`、`weakhostreceive=disabled`、`store=active` 并安装 `/2` 路由；**绝不修改任何第三方网卡的 `RouteMetric` 或 `PersistentStore`**。
  - 使用 Win32 `GetIpAddrTable` / `GetIpForwardTable` / `DeleteIpForwardEntry` 在进程内直接删除 `/2` 路由（约 `0.7–0.9 ms`，无子进程、免疫系统语言编码），并保留 detached `netsh` 作为兜底。
  - 新增 `get_ipv4_interface_forwarding_win32` / `set_ipv4_interface_forwarding_win32`（`GetIpInterfaceEntry` / `SetIpInterfaceEntry`，`SitePrefixLength = 0`，**仅 `ActiveStore`**）：仅当泛化 `upstream_tun` 原生 `ForwardingEnabled == true` 时在启动时临时置 `false` 防止 `/2` 自回环，并在 `rollback()` 时约 `0.35 ms` 恢复且回读校验为 `true`。
  - `TunRollbackJournal` 新增 `llm_if_index` 与 `temporarily_disabled_forwarding_if_index`；保留可选的旧字段以便对历史残留 journal 执行一次性自愈。
- **[`src/tun/system.rs`](../src/tun/system.rs)**
  - 将 `tx_pkt` 通道替换为 `std::sync::mpsc::sync_channel::<Vec<u8>>(1024)`，`wintun-tx` 改用 `recv_timeout(20ms)` 检查退出标志。
  - `SystemTunHandle` 保存 `pump_task`、`rx_thread`、`tx_thread`，`stop()` 按严格顺序执行：`shutdown=true` → `pump_task.abort()` → `route_guard.rollback()` → `session.shutdown()` → `join rx/tx` → 释放 `_adapter`。
  - `relay_udp_packet` 增加无出口网卡/源 IP 时拒绝转发的保护，避免 UDP 自回环耗尽端口（`WSAENOBUFS 10055`）。
- **[`src/main.rs`](../src/main.rs)**：`install_windows_ctrl_handler` 在所有控制台信号（`CTRL_C` / `CTRL_BREAK` / `CTRL_CLOSE` / `CTRL_LOGOFF` / `CTRL_SHUTDOWN`）下同步调用 `tun.stop()`，并改用 `notify_one()` 保证 tokio 信号任务收到退出许可。
- **[`scripts/tun_watchdog_rollback.ps1`](../scripts/tun_watchdog_rollback.ps1)**：移除 `*sing*` 名称匹配与 `PersistentStore` 写入，仅按 journal 记录的 `temporarily_disabled_forwarding_if_index` 恢复 `ActiveStore`。
- **[`.gitignore`](../.gitignore)**：忽略 `/target_stage/`。

---

## 4. 测试与远端实测结果

### 4.1 本地离线单元/集成测试
- `cargo test --offline --no-fail-fast`：**41 passed, 0 failed**
  - `antigravity_parser_tests`: 5 passed
  - `antigravity_rotation_tests`: 10 passed
  - `integration_tests`: 3 passed
  - `skills_pricing_tests`: 6 passed
  - `tun_sandbox_tests`: 17 passed（含新增 `test_decoupled_from_sing_tun_with_generic_vpn_and_no_vpn` 与 `test_probe_proxy_rejects_clash_rest_api_listener`）
- 启用 `Win32_NetworkManagement_Ndis` 与 `SetIpInterfaceEntry` 后重跑 `cargo test --offline --test tun_sandbox_tests`：**17 passed, 0 failed**；独立构建 `cargo build --release --offline --target-dir target_stage` 通过。

### 4.2 远端 `ssh gansxx@192.168.31.2` 真实端到端测试

| 测试场景 | 运行态观测 | `CTRL_BREAK_EVENT` 退出与恢复 | 结果 |
| --- | --- | --- | --- |
| **Test A：无 VPN TUN 网卡（解耦模式）** | `sing_box_detected=False`，`next_hop_for_direct` 与 `next_hop_for_anti_loop` 均为物理网卡 `if_index=4`（`192.168.31.2`）；仅安装 4 条 `/2` 路由（无 `0.0.0.0/0`）；运行中 `baidu.com -> 200` | `win32_deleted=4, netsh_fallback=false`，`EXIT_CODE=0`，**总耗时 `102 ms`**（前次 `73 ms`）；残留 `/2` 路由 `0`、`llm-gw-tun` 不存在、journal 已删除；`POST-EXIT direct baidu -> 200`（注：当次 `bing via 10808` 出现 `Connection reset`） | **通过** |
| **Test B Cycle 1：纯 VPN TUN（`singbox_tun` `0.0.0.0/0`, `stack=system`, 无 `10808`）** | 基线 `ifIndex=63 Forwarding=Enabled RouteMetric=0`；运行中 `ActiveForwarding=Disabled`、`PersistentForwarding` 未改动、**`RouteMetric=0` 未改动**；仅 4 条 `/2` 路由；运行中 `bing.com -> 200` & `baidu.com -> 200` | `0.9 ms` 删除 4 条 `/2` 路由（`win32_deleted=4`），`0.35 ms` 恢复并校验 `ifIndex=63 Forwarding=Enabled`；`EXIT_CODE=0`，**总耗时 `77 ms`**；未重启 `sing-box` 立即 `bing.com -> 200` & `baidu.com -> 200` | **通过** |
| **Test B Cycle 2：同环境连续复测** | 运行中 `ActiveForwarding=Disabled`、`PersistentForwarding` 未改动、**`RouteMetric=0` 未改动**；运行中 `bing.com -> 200` & `baidu.com -> 200` | `0.7 ms` 删除 4 条 `/2` 路由（`win32_deleted=4`），`0.36 ms` 恢复并校验 `ifIndex=63 Forwarding=Enabled`；`EXIT_CODE=0`，**总耗时 `76 ms`**；`rem_slash2_routes=0`、`llm_gw_tun_adapter=False`、`journal_exists=False`；未重启 `sing-box` 立即 `bing.com -> 200` & `baidu.com -> 200` | **通过** |

### 4.3 环境清理与本机安全状态
- `192.168.31.2` 已恢复原始 `sing-box` 配置（`10808` 监听正常），已删除测试目录 `C:\Users\gansxx\llm_gateway_e2e`，无残留 `llm-gw-tun` 网卡或 `/2` 路由。
- 本机 `llm-gateway`（`PID 23304`）全程保持运行，未修改任何本机路由或网络状态。

---

## 5. 本机 Release 替换命令

新版可执行文件已构建在 `target_stage\release\llm-gateway.exe`。关闭本机正在运行的 `llm-gateway`（`PID 23304`）后执行以下命令即可替换：

```powershell
Copy-Item -Force "g:\projects\Rust_project\llm_gateway\target_stage\release\llm-gateway.exe" "g:\projects\Rust_project\llm_gateway\target\release\llm-gateway.exe"
```
