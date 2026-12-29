# LLM Gateway 本地 MITM Root CA 证书导入与信任指南

启用宿主机 TUN 选择性 TLS MITM（`tun_mitm_capture`）时，网关会依据 TLS SNI 动态签发叶子证书，需要本机操作系统与不读取系统证书库的客户端运行时信任网关自签发的本地 Root CA。

> **安全边界**：本证书仅用于本机抓包与审计。私钥仅保存在当前主机的 `./data/ca/llm-gateway-root-ca.key` 中，切勿将私钥分发给他人或提交至代码仓库。

---

## 1. 证书生成与获取

- **自动生成与持久化**（见 [mitm.rs](file:///g:/projects/Rust_project/llm_gateway/src/tun/mitm.rs)）：
  - 首次激活宿主机 `system` TUN（或调用 `POST /api/tun/ca/persist`）时，网关会在 `./data/ca/` 目录自动生成并持久化一对 X.509 v3 Root CA 文件（已存在时自动复用，确保之前已信任的证书跨重启持续有效）：
    - 公钥证书（可导入/分发）：`./data/ca/llm-gateway-root-ca.crt`
    - CA 私钥（严格本地保密）：`./data/ca/llm-gateway-root-ca.key`
  - 默认 Subject：`O=Rust LLM Gateway, CN=LLM Gateway Local MITM Root CA`
- **接口或控制面板下载**：
  - HTTP 下载：`GET http://127.0.0.1:4000/api/tun/ca.crt`
  - 或在 Web 控制面板的 **本地 TUN 与路由策略** 页面一键持久化与下载 Root CA。

---

## 2. Windows 系统根证书库导入方法

### 方式 A：导入当前用户根证书库 `CurrentUser\Root`（推荐本机桌面使用）

只需当前用户权限，Windows 会弹出根证书安全警告确认框，点击 **“是（Yes）”** 即可：

```powershell
# PowerShell
Import-Certificate -FilePath ".\data\ca\llm-gateway-root-ca.crt" -CertStoreLocation Cert:\CurrentUser\Root
```

或使用 `certutil`：

```powershell
certutil -user -addstore Root ".\data\ca\llm-gateway-root-ca.crt"
```

### 方式 B：导入计算机级根证书库 `LocalMachine\Root`（适合跨主机自动化脚本 / 无人值守部署）

在**以管理员身份运行的终端**中执行（无 GUI 确认弹窗，对本机所有用户与系统服务生效）：

```powershell
# certutil 无人值守导入
certutil -addstore Root ".\data\ca\llm-gateway-root-ca.crt"

# 或 PowerShell
Import-Certificate -FilePath ".\data\ca\llm-gateway-root-ca.crt" -CertStoreLocation Cert:\LocalMachine\Root
```

### 验证证书是否已成功导入

```powershell
Get-ChildItem Cert:\CurrentUser\Root | Where-Object { $_.Subject -like "*LLM Gateway*" } | Select-Object Subject, Thumbprint, NotAfter
Get-ChildItem Cert:\LocalMachine\Root | Where-Object { $_.Subject -like "*LLM Gateway*" } | Select-Object Subject, Thumbprint, NotAfter
```

---

## 3. 多运行时 CA 环境变量（Node.js / Python / Go / Rust / OpenSSL）

在 Windows 上，许多 CLI 与脚本运行时自带 CA Bundle，**不会自动读取系统 `CurrentUser\Root` 证书库**。如需对这些进程开启完整 MITM 明文解析（而不走 `tun_l4_passthrough` 降级），需为其设置对应环境变量：

| 环境变量 | 适用运行时 / 客户端 |
| --- | --- |
| `NODE_EXTRA_CA_CERTS` | Node.js、Electron（如 Claude Code CLI、Antigravity Node 插件等） |
| `SSL_CERT_FILE` | OpenSSL、Go、Rust、部分 `curl` / TLS 客户端 |
| `REQUESTS_CA_BUNDLE` | Python `requests` / `httpx` / `openai-python` / `anthropic` SDK |

### PowerShell 配置示例

```powershell
$ca = (Resolve-Path ".\data\ca\llm-gateway-root-ca.crt").Path
$env:NODE_EXTRA_CA_CERTS = $ca
$env:SSL_CERT_FILE       = $ca
$env:REQUESTS_CA_BUNDLE  = $ca
```

> 注：方案 2 推荐 Claude Code（`ANTHROPIC_BASE_URL`）与 Codex（`OPENAI_BASE_URL`）优先走 Base URL 直连网关，无需依赖系统或运行时 CA。

### Bash / Zsh 配置示例

```bash
export NODE_EXTRA_CA_CERTS="$(pwd)/data/ca/llm-gateway-root-ca.crt"
export SSL_CERT_FILE="$(pwd)/data/ca/llm-gateway-root-ca.crt"
export REQUESTS_CA_BUNDLE="$(pwd)/data/ca/llm-gateway-root-ca.crt"
```

---

## 4. 导入证书后清理 Pinning 临时降级缓存

若在导入 Root CA 之前，网关已对某个 Agent 的 `(process, sni)` 记录过证书拒绝并加入了 `PinningBypassCache`（默认 TTL 30 分钟），则在导入证书后需清理一次缓存，才能让支持 HTTP/1.1 的 HTTPS 请求立即升级为完整 `tun_mitm_capture` 明文解析：

```powershell
Invoke-RestMethod -Method Delete -Uri "http://127.0.0.1:4000/api/tun/pinning-bypasses"
```

也可以直接在 Web 控制面板中点击清理 Pinning 临时降级列表；若网关刚重启，内存缓存本就是空的，无需额外清理。

---

## 5. Windows 原生 `curl.exe`（Schannel）验证注意事项

Windows 11 自带的 `curl.exe` 使用 **Schannel** 后端，默认会对证书链做在线 CRL/OCSP 吊销检查。由于本地自签 Root CA 不包含在线 CRL/OCSP 服务，使用 `curl.exe` 测试本地 MITM 时需附带 `--ssl-no-revoke`，否则会触发 `CERT_TRUST_REVOCATION_STATUS_UNKNOWN`（`exit=60`）：

```powershell
# 已导入 CurrentUser\Root 后，无需 --cacert，直接验证系统根证书信任是否生效
curl.exe -4 --ssl-no-revoke -s -o NUL -w "%{http_code}" https://api.openai.com/v1/models
```

---

## 6. 卸载与清理 Root CA 证书

不再使用本机 MITM 抓包时，可随时从 Windows 证书库移除该 Root CA：

```powershell
# 从当前用户库卸载
certutil -user -delstore Root "LLM Gateway Local MITM Root CA"

# 或 PowerShell 按 Thumbprint 删除
Get-ChildItem Cert:\CurrentUser\Root | Where-Object { $_.Subject -like "*LLM Gateway*" } | Remove-Item

# 如曾导入 LocalMachine\Root（需管理员权限）
certutil -delstore Root "LLM Gateway Local MITM Root CA"
```
