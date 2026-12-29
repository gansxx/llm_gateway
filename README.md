# Rust LLM Gateway (LiteLLM-style)

基于 Rust (`axum` + `reqwest` + `rusqlite`) 搭建的高性能轻量级 LLM Gateway，对标 LiteLLM Proxy 的核心可观测性与透传代理能力。

## 核心特性

1. **完整会话记录与 SQLite 元数据持久化**
   - 借助 SQLite WAL 模式 (`./data/llm_gateway.db`) 存储每次 API 调用的完整请求/响应、Token 统计（`prompt_tokens` / `completion_tokens` / `cached_tokens` / `reasoning_tokens`）、首字延迟 `ttft_ms`、端到端耗时 `latency_ms`、工具调用 `tool_calls` 及自定义元数据。
   - **自动多轮会话聚合**：显式传入 `X-Session-Id` 或 `/a/:agent_id/s/:session_id/v1/...` 时直接绑定；未传时基于 `(agent_id, credential_fingerprint, model, system_prompt, first_user_message)` 自动生成确定性 `auto-<hash>` 会话 ID，同一对话的多个轮次自动串联为完整的会话线程。

2. **多 Agent 共用同一 Credential & 模型时的独立追踪与归因**
   支持 4 层优先级归因解析（记录 `agent_resolution_source`）：
   - **L1 — URL 路径隔离（推荐，兼容所有原生 SDK）**：
     - `http://127.0.0.1:4000/a/<agent_id>/v1`
     - `http://127.0.0.1:4000/a/<agent_id>/s/<session_id>/v1`
   - **L2 — 显式 HTTP Header**：`X-Agent-Id` / `X-LLM-Agent-Id` / `X-LiteLLM-Agent-Id`、`X-Agent-Name`、`X-Agent-Role`、`X-Session-Id`、`X-Trace-Id`、`X-Parent-Span-Id`、W3C `traceparent`、`X-Gw-Meta-*`。
   - **L3 — 请求体 Metadata / OpenAI `user` 字段**：`metadata.agent_id`、`litellm_metadata.agent_id`、`gateway_metadata.agent_id`，以及结构化 `"user": "agent:coder|session:s1"`。
   - **L4 — 兜底指纹**：未显式声明时按 `User-Agent + Client IP` 生成 `unattributed-<hash>`。
   - **共享凭证归因矩阵**：按加盐单向 `SHA-256` 指纹 (`credential_fingerprint`) + 脱敏 Hint (`sk-...8f2a`) 聚合同一凭证下不同 Agent 的调用次数、Token 占比与成本拆分。

3. **零密钥存储透传（Zero-Storage Passthrough）**
   - 网关**绝不**将客户端传入的 `Authorization` / `x-api-key` / `api-key` / `x-goog-api-key` 写入 SQLite 或打印到日志。
   - 仅在内存中提取并转发给上游；持久化日志中的 `request_headers_json` 均替换为 `[REDACTED:passthrough]`，URL Query 中的密钥参数替换为 `REDACTED`。
   - 原生支持 SSE 流式透传（chunk 零缓冲实时下发，后台异步完成内容重装与 Token/TTFT 记录）。

4. **内置 Web Dashboard**
   - 编译时直接嵌入二进制（`include_str!`），启动网关即可访问 `http://127.0.0.1:4000/`：
     - **概览 Overview**：KPI 卡片、时序趋势图、Top Models / Top Agents 分布、实时请求流。
     - **会话与日志 Sessions & Logs**：多轮会话上下文回放抽屉、多条件检索、JSON 导出、脱敏请求头与原始 JSON 审查。
     - **多 Agent 追踪**：共享凭证归因矩阵、Agent 目录管理、Trace Waterfall 调用链、多语言接入代码生成器。
     - **模型与路由 Routes**：支持通配符路由规则、上游 URL、定价配置与启停管理。
     - **本地 TUN 与路由策略**：支持在控制面板调整 Agent 捕获规则（默认内置 Antigravity、Claude Code、Codex，其余流量直连下一层不经网关）、配置 `sing-box` TUN 兼容优先级与防回环策略、查看方案 2 混合接入配置，以及运行零宿主机路由改动的隔离沙箱模拟器。
     - **网关设置 Settings**：严格透传开关、动态 `X-Upstream-Base-Url` 白名单、Body 日志开关与日志清理。

5. **本地 TUN 捕获与 sing-box 共存（方案 2 混合架构）**
   - **Base URL 优先 + TUN 选择性 TLS MITM 兜底**：
     - Claude Code / Codex 优先通过 `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL` 直连网关，未配置时由本地 TUN 兜底捕获并完整写入 SQLite `request_logs` / `sessions` / `agents`。
     - Antigravity 及闭源 IDE 通过 TUN + 选择性 TLS MITM 捕获（屏蔽命中规则的 UDP/443 QUIC 迫使降级 TCP/443；若客户端存在证书固定 `unknown_ca`/`bad_certificate`，自动加入临时 bypass 列表降级为纯 L4 透传）。
   - **sing-box TUN 高优先级兼容与防回环**：
     - 采用 `/2` 分片前缀（`0.0.0.0/2`, `64.0.0.0/2`, `128.0.0.0/2`, `192.0.0.0/2`）+ 低 `Metric=1`，在 LPM + Metric 路由决策中严格优先于 `sing-box` 的 `/1` 或 `/0` TUN 网卡。
     - 硬编码 **Rule 0 防回环守卫**：拦截网关自身 PID、活跃出站 socket 元组、以及 `sing-box` / `mihomo` 等下游代理进程，强制直出物理网卡；其余非 Agent 流量通过 `127.0.0.1` 代理链或 `IP_UNICAST_IF` 直接转发到下一层，绝不回环且不解密。
   - **隔离沙箱测试**：默认运行于内存沙箱模式（`mode = "sandbox"`），测试与模拟绝不修改宿主机路由表或网卡。

---

## 快速启动

```powershell
# Windows (若系统默认 RUSTUP_HOME 未安装工具链，可指向已安装目录)
$env:RUSTUP_HOME = "C:\Users\gansxx\.rustup"

cargo run
```

默认监听 `http://127.0.0.1:4000`：
- **Dashboard**：`http://127.0.0.1:4000/`
- **OpenAI 兼容代理**：`http://127.0.0.1:4000/v1`
- **Agent 隔离代理**：`http://127.0.0.1:4000/a/<agent_id>/v1`
- **Anthropic 原生透传**：`http://127.0.0.1:4000/passthrough/anthropic/v1/messages`

### 环境变量

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `GATEWAY_HOST` | `127.0.0.1` | 监听地址 |
| `GATEWAY_PORT` | `4000` | 监听端口 |
| `GATEWAY_DB_PATH` | `./data/llm_gateway.db` | SQLite 数据库路径 |
| `GATEWAY_FINGERPRINT_SALT` | 自动生成并持久化于 DB | 凭证指纹哈希盐值 |
| `DASHBOARD_DIR` | 未设置（使用内置嵌入资源） | 指定前端目录以启用开发热加载 |

---

## 多 Agent 共用同一 Key 示例

```python
from openai import OpenAI

SHARED_KEY = "sk-your-real-openai-key"

planner = OpenAI(
    api_key=SHARED_KEY,
    base_url="http://127.0.0.1:4000/a/planner-agent/s/task-42/v1",
    default_headers={"X-Trace-Id": "trace-task-42"},
)

coder = OpenAI(
    api_key=SHARED_KEY,
    base_url="http://127.0.0.1:4000/a/coder-agent/s/task-42/v1",
    default_headers={"X-Trace-Id": "trace-task-42"},
)
```

两个 Agent 使用完全相同的 `SHARED_KEY` 调用同一模型 `gpt-4o`，网关会在不保存密钥的前提下，分别记录 `planner-agent` 与 `coder-agent` 的会话日志、Token 消耗与 Trace 调用链。

---

## 测试验证

```powershell
$env:RUSTUP_HOME = "C:\Users\gansxx\.rustup"
cargo test -- --nocapture
```
