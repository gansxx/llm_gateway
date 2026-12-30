const state = {
  currentView: "overview",
  currentSubtab: "sessions",
  currentProvSubtab: "pricing",
  currentTunSubtab: "overview",
  currentPgSubtab: "chat",
  currentTestingTab: "chat",
  hours: 24,
  logsOffset: 0,
  logsLimit: 25,
  providers: [],
  modelPricing: [],
  agents: [],
  skills: [],
  tunRules: [],
  tunStatus: null,
  tunGuideTab: "ps",
  selectedSessionIds: new Set(),
  selectedLogIds: new Set(),
  refreshTimer: null,
  bodyCache: new Map(),
  // DevTools Latency Profiler state
  latencyHistory: [],
  recentTimings: [],
  latencySourceFilter: "all",
  latencySearch: "",
  latencySelectedKey: null,
  latencyInspectorTab: "timing",
  buildProfile: "",
  // Antigravity local account auto-discovery state
  agLocalSyncedOnce: false,
  agLastLocalReport: null,
};

const VIEW_META = {
  overview: ["概览 Overview", "实时监控 API 调用、Token 消耗、透传安全与多 Agent 归因", "核心观测"],
  "sessions-logs": ["会话与日志", "按会话回放、重命名或手动删除历史会话与单条请求日志", "核心观测"],
  "multi-agent": ["多 Agent 追踪", "即使多 Agent 共用同一 API Key 与同一模型，也能精确拆分追踪", "核心观测"],
  providers: ["模型定价与路由", "精细到 Provider × Model 的 Token / 缓存单价表与上游路由配置", "路由与治理"],
  skills: ["技能挂载 Skills", "一次上传 SKILL.md / JSON，挂载到多个 Agent 自动注入代理请求；查看 /help API 文档", "路由与治理"],
  "tun-routing": ["本地 TUN 与策略", "方案 2 混合架构：子菜单化配置捕获策略、sing-box 共存防回环、接入指南与实时审计", "路由与治理"],
  "antigravity-pool": ["Antigravity 账号池", "参照 CC Switch 优先级队列：低额度自动切换、429 故障转移重试与切换审计", "路由与治理"],
  "unimplemented-guardrails": ["预算与限流", "按 Agent / 凭证指纹 / 模型的配额熔断与速率限制（尚未加入）", "规划能力"],
  "unimplemented-evals": ["提示词与评测", "Prompt 版本管理、数据集回放与效果回归评测（尚未加入）", "规划能力"],
  testing: ["测试与杂项", "统一收口对话测试、API 调试、DevTools 延迟瀑布分析与隔离沙箱模拟", "系统与工具"],
  playground: ["测试与杂项", "统一收口对话测试、API 调试、DevTools 延迟瀑布分析与隔离沙箱模拟", "系统与工具"],
  latency: ["测试与杂项", "统一收口对话测试、API 调试、DevTools 延迟瀑布分析与隔离沙箱模拟", "系统与工具"],
  settings: ["网关设置", "配置严格透传模式、动态上游白名单、自动启动 TUN 与日志永久保留策略", "系统与工具"],
};

function esc(str) {
  if (str === null || str === undefined) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function fmtNum(n) {
  if (n === null || n === undefined) return "0";
  return Number(n).toLocaleString();
}

function fmtCost(c) {
  if (c === null || c === undefined) return "-";
  return "$" + Number(c).toFixed(4);
}

function fmtTime(iso) {
  if (!iso) return "-";
  const d = new Date(iso);
  if (isNaN(d.getTime())) return iso;
  return d.toLocaleString("zh-CN", { hour12: false });
}

function fmtBytes(bytes) {
  const n = Number(bytes || 0);
  if (n <= 0) return "0 B";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function copyTextWithToast(text, label = "已复制") {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(
      () => showToast(label),
      () => showToast("复制失败，请手动复制")
    );
  } else {
    showToast(text);
  }
}

function showToast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.remove("hidden");
  setTimeout(() => el.classList.add("hidden"), 2800);
}

async function apiFetch(url, opts = {}) {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
    ...opts,
  });
  if (!res.ok) {
    let errText = `HTTP ${res.status}`;
    try {
      const j = await res.json();
      errText = j?.error?.message || errText;
    } catch (_) {}
    throw new Error(errText);
  }
  return res.json();
}

function closeMobileSidebar() {
  document.getElementById("sidebar")?.classList.remove("mobile-open");
  document.getElementById("sidebar-backdrop")?.classList.remove("open");
}

function initSidebarControls() {
  const shell = document.getElementById("app-shell");
  const sidebar = document.getElementById("sidebar");
  const backdrop = document.getElementById("sidebar-backdrop");
  const collapseBtn = document.getElementById("sidebar-collapse-btn");
  const mobileMenuBtn = document.getElementById("mobile-menu-btn");
  const searchInput = document.getElementById("sidebar-search-input");

  try {
    if (localStorage.getItem("llm_gw_sidebar_collapsed") === "1") {
      shell?.classList.add("sidebar-collapsed");
    }
  } catch (_) {}

  collapseBtn?.addEventListener("click", () => {
    if (!shell) return;
    const collapsed = shell.classList.toggle("sidebar-collapsed");
    try {
      localStorage.setItem("llm_gw_sidebar_collapsed", collapsed ? "1" : "0");
    } catch (_) {}
  });

  mobileMenuBtn?.addEventListener("click", () => {
    sidebar?.classList.toggle("mobile-open");
    backdrop?.classList.toggle("open");
  });

  backdrop?.addEventListener("click", closeMobileSidebar);

  const filterNav = (raw) => {
    const kw = (raw || "").trim().toLowerCase();
    document.querySelectorAll(".nav-group").forEach((group) => {
      let visibleCount = 0;
      group.querySelectorAll(".nav-item").forEach((item) => {
        const text = (item.textContent || "").toLowerCase();
        const extra = (item.dataset.keywords || "").toLowerCase();
        const match = !kw || text.includes(kw) || extra.includes(kw);
        item.classList.toggle("hidden-item", !match);
        if (match) visibleCount += 1;
      });
      group.classList.toggle("hidden-group", visibleCount === 0);
    });
  };

  searchInput?.addEventListener("input", (e) => filterNav(e.target.value));
  searchInput?.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      searchInput.value = "";
      filterNav("");
      searchInput.blur();
    }
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "/" && !e.ctrlKey && !e.metaKey && !e.altKey) {
      const tag = (document.activeElement?.tagName || "").toLowerCase();
      if (tag === "input" || tag === "textarea" || tag === "select") return;
      if (shell?.classList.contains("sidebar-collapsed") && window.innerWidth > 960) return;
      e.preventDefault();
      searchInput?.focus();
    }
  });
}

function switchView(view, subtab = null) {
  // Backward-compatibility aliases for consolidated Testing & Misc hub
  if (view === "playground") {
    view = "testing";
    subtab = subtab || "chat";
  } else if (view === "latency") {
    view = "testing";
    subtab = "latency";
  }

  state.currentView = view;
  document.querySelectorAll(".nav-item").forEach((b) => {
    b.classList.toggle("active", b.dataset.view === view);
  });
  document.querySelectorAll(".view").forEach((s) => {
    s.classList.toggle("active", s.id === `view-${view}`);
  });
  const [title, subtitle, group] = VIEW_META[view] || ["Dashboard", "", "核心观测"];
  const titleEl = document.getElementById("page-title");
  const subEl = document.getElementById("page-subtitle");
  if (titleEl) titleEl.textContent = title;
  if (subEl) subEl.textContent = subtitle;
  const bcGroup = document.getElementById("breadcrumb-group");
  const bcCurrent = document.getElementById("breadcrumb-current");
  if (bcGroup) bcGroup.textContent = group || "控制台";
  if (bcCurrent) bcCurrent.textContent = title;

  closeMobileSidebar();

  if (view === "sessions-logs" && subtab) {
    switchSubtab(subtab);
  }
  if (view === "testing" && subtab) {
    switchTestingTab(subtab);
  }
  refreshCurrentView();
}

function switchTestingTab(tab) {
  state.currentTestingTab = tab;
  if (tab === "chat" || tab === "api") {
    state.currentPgSubtab = tab;
  }
  document.querySelectorAll(".subtab[data-testing-tab]").forEach((b) => {
    b.classList.toggle("active", b.dataset.testingTab === tab);
  });
  document.querySelectorAll("#view-testing .testing-subview").forEach((v) => {
    v.classList.toggle("active", v.id === `testing-subview-${tab}`);
  });
}

function switchSubtab(subtab) {
  state.currentSubtab = subtab;
  document.querySelectorAll(".subtab[data-subtab]").forEach((b) => {
    b.classList.toggle("active", b.dataset.subtab === subtab);
  });
  document.querySelectorAll("#view-sessions-logs .subview").forEach((v) => {
    v.classList.toggle("active", v.id === `subview-${subtab}`);
  });
}

function switchTunSubtab(subtab) {
  state.currentTunSubtab = subtab;
  document.querySelectorAll(".subtab[data-tun-subtab]").forEach((b) => {
    b.classList.toggle("active", b.dataset.tunSubtab === subtab);
  });
  document.querySelectorAll("#view-tun-routing .tun-subview").forEach((v) => {
    v.classList.toggle("active", v.id === `tun-subview-${subtab}`);
  });
}

function switchPgSubtab(subtab) {
  state.currentPgSubtab = subtab;
  if (subtab === "chat" || subtab === "api") {
    switchTestingTab(subtab);
  }
}

function switchProvSubtab(subtab) {
  state.currentProvSubtab = subtab;
  document.querySelectorAll(".subtab[data-prov-subtab]").forEach((b) => {
    b.classList.toggle("active", b.dataset.provSubtab === subtab);
  });
  document.querySelectorAll("#view-providers .subview").forEach((v) => {
    v.classList.toggle("active", v.id === `prov-subview-${subtab}`);
  });
}

async function refreshHealth() {
  try {
    const h = await apiFetch("/api/health");
    const prof = (h.build_profile || "").toLowerCase();
    state.buildProfile = prof;
    const chip = prof
      ? `<span class="profile-chip ${prof === "release" ? "release" : "debug"}">${esc(prof)}</span>`
      : "";
    document.getElementById("health-pill").innerHTML = `<span class="dot ok"></span><span>SQLite OK · ${fmtNum(h.total_logged_requests)} 条</span>${chip}`;
  } catch (e) {
    document.getElementById("health-pill").innerHTML = `<span class="dot err"></span><span>连接异常: ${esc(e.message)}</span>`;
  }
}

async function refreshCurrentView() {
  refreshHealth();
  try {
    if (state.currentView === "overview") await loadOverview();
    else if (state.currentView === "sessions-logs") {
      if (state.currentSubtab === "sessions") await loadSessions();
      else await loadLogs();
    } else if (state.currentView === "multi-agent") await loadMultiAgent();
    else if (state.currentView === "providers") await Promise.all([loadModelPricing(), loadProviders()]);
    else if (state.currentView === "skills") await loadSkills();
    else if (state.currentView === "testing") {
      if (state.currentTestingTab === "latency") await loadLatencyView();
      else if (state.currentTestingTab === "sandboxes") await Promise.all([loadTunView(), loadAntigravityPool()]);
      else await loadPlayground();
    } else if (state.currentView === "playground") await loadPlayground();
    else if (state.currentView === "latency") await loadLatencyView();
    else if (state.currentView === "tun-routing") await loadTunView();
    else if (state.currentView === "antigravity-pool") await loadAntigravityPool();
    else if (state.currentView === "settings") await loadSettings();
    // unimplemented-* views are static placeholders and require no API fetch
  } catch (err) {
    console.error(err);
    showToast("加载失败: " + err.message);
  }
}

/* ==================== Overview ==================== */
async function loadOverview() {
  const origin = window.location.origin;
  document.getElementById("ep-openai").textContent = `${origin}/v1/chat/completions`;
  document.getElementById("ep-agent").textContent = `${origin}/a/<agent_id>/v1/chat/completions`;
  document.getElementById("ep-session").textContent = `${origin}/a/<agent_id>/s/<session_id>/v1/chat/completions`;
  document.getElementById("ep-passthrough").textContent = `${origin}/passthrough/anthropic/v1/messages`;

  const [overview, ts, models, agents, recent] = await Promise.all([
    apiFetch(`/api/stats/overview?hours=${state.hours}`),
    apiFetch(`/api/stats/timeseries?hours=${state.hours}`),
    apiFetch("/api/stats/models"),
    apiFetch("/api/stats/agents"),
    apiFetch("/api/logs?limit=10"),
  ]);

  document.getElementById("kpi-grid").innerHTML = `
    <div class="kpi-card">
      <div class="kpi-label">总请求数 (${overview.hours}h)</div>
      <div class="kpi-value">${fmtNum(overview.total_requests)}</div>
      <div class="kpi-sub">成功率 ${(100 - overview.error_rate_pct).toFixed(1)}% · 错误 ${overview.error_requests}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">活跃会话 / Agent</div>
      <div class="kpi-value">${fmtNum(overview.active_sessions)} / ${fmtNum(overview.active_agents)}</div>
      <div class="kpi-sub">活跃凭证指纹: ${fmtNum(overview.active_credentials)} 个</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">累计 Tokens</div>
      <div class="kpi-value">${fmtNum(overview.total_tokens)}</div>
      <div class="kpi-sub">In ${fmtNum(overview.total_prompt_tokens)} · Out ${fmtNum(overview.total_completion_tokens)}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">平均延迟 / TTFT</div>
      <div class="kpi-value">${Math.round(overview.avg_latency_ms)} ms</div>
      <div class="kpi-sub">首字延迟 TTFT: ${overview.avg_ttft_ms ? Math.round(overview.avg_ttft_ms) + " ms" : "-"}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">估算成本 (USD)</div>
      <div class="kpi-value">${fmtCost(overview.total_cost_usd)}</div>
      <div class="kpi-sub">基于路由单价配置</div>
    </div>
  `;

  renderTimeseriesChart(ts);
  renderDistList(
    "top-models-list",
    models.slice(0, 6).map((m) => ({
      label: `${m.model} (${m.provider})`,
      val: m.requests,
      right: `${fmtNum(m.requests)} 次 · ${fmtNum(m.total_tokens)} tok`,
    }))
  );
  renderDistList(
    "top-agents-list",
    agents.slice(0, 6).map((a) => ({
      label: a.display_name ? `${a.display_name} (${a.agent_id})` : a.agent_id,
      val: a.requests,
      right: `${fmtNum(a.requests)} 次 · ${fmtNum(a.total_tokens)} tok`,
    }))
  );

  renderLogRows("recent-logs-tbody", recent.items, true);
}

function renderTimeseriesChart(points) {
  const el = document.getElementById("timeseries-chart");
  if (!points || points.length === 0) {
    el.innerHTML = `<div class="muted text-xs">暂无请求趋势数据，发起几次代理调用后将自动绘制</div>`;
    return;
  }
  const w = 520;
  const h = 176;
  const pad = 24;
  const maxReq = Math.max(...points.map((p) => p.requests), 1);
  const slotW = (w - pad * 2) / points.length;
  const barW = Math.min(28, Math.max(6, Math.floor(slotW) - 5));
  const midY = Math.round(pad + (h - pad * 2) * 0.5);

  const bars = points
    .map((p, idx) => {
      const barH = Math.max(4, Math.round(((h - pad * 2) * p.requests) / maxReq));
      const x = pad + idx * slotW + (slotW - barW) / 2;
      const y = h - pad - barH;
      const errH = p.errors > 0 ? Math.max(3, Math.round((barH * p.errors) / p.requests)) : 0;
      return `
        <g>
          <title>${esc(p.bucket)}: ${p.requests} 次请求, ${p.errors} 错误, ${p.tokens} tokens</title>
          <rect x="${x}" y="${y}" width="${barW}" height="${barH}" rx="3" fill="#1D4AFF" opacity="0.88" />
          ${errH > 0 ? `<rect x="${x}" y="${h - pad - errH}" width="${barW}" height="${errH}" rx="2" fill="#C81E1E" />` : ""}
        </g>
      `;
    })
    .join("");

  const firstLabel = points[0]?.bucket?.slice(5) || "";
  const lastLabel = points[points.length - 1]?.bucket?.slice(5) || "";

  el.innerHTML = `
    <svg viewBox="0 0 ${w} ${h}" width="100%" height="184" role="img" aria-label="请求与 Token 时序趋势">
      <line x1="${pad}" y1="${pad}" x2="${w - pad}" y2="${pad}" stroke="#E5E5DE" stroke-width="1" stroke-dasharray="3 3" />
      <line x1="${pad}" y1="${midY}" x2="${w - pad}" y2="${midY}" stroke="#E5E5DE" stroke-width="1" stroke-dasharray="3 3" />
      <line x1="${pad}" y1="${h - pad}" x2="${w - pad}" y2="${h - pad}" stroke="#DFDFD8" stroke-width="1" />
      ${bars}
      <text x="${pad}" y="${h - 6}" fill="#6A6D77" font-size="10">${esc(firstLabel)}</text>
      <text x="${w - pad}" y="${h - 6}" fill="#6A6D77" font-size="10" text-anchor="end">${esc(lastLabel)} (峰值 ${maxReq})</text>
      <text x="${pad - 4}" y="${pad + 3}" fill="#6A6D77" font-size="9.5" text-anchor="end">${maxReq}</text>
      <text x="${pad - 4}" y="${midY + 3}" fill="#6A6D77" font-size="9.5" text-anchor="end">${Math.round(maxReq / 2)}</text>
    </svg>
  `;
}

function renderDistList(containerId, items) {
  const el = document.getElementById(containerId);
  if (!items.length) {
    el.innerHTML = `<div class="muted text-xs">暂无数据</div>`;
    return;
  }
  const maxVal = Math.max(...items.map((i) => i.val), 1);
  el.innerHTML = items
    .map(
      (i) => `
      <div class="dist-item">
        <div class="dist-row">
          <span>${esc(i.label)}</span>
          <span class="muted">${esc(i.right)}</span>
        </div>
        <div class="progress-track">
          <div class="progress-fill" style="width:${Math.max(4, Math.round((i.val / maxVal) * 100))}%"></div>
        </div>
      </div>
    `
    )
    .join("");
}

/* ==================== Sessions & Logs ==================== */
async function loadSessions() {
  const params = new URLSearchParams();
  const q = document.getElementById("sess-filter-q").value.trim();
  const agent = document.getElementById("sess-filter-agent").value.trim();
  const cred = document.getElementById("sess-filter-cred").value.trim();
  if (q) params.set("q", q);
  if (agent) params.set("agent_id", agent);
  if (cred) params.set("credential_fingerprint", cred);
  params.set("limit", "100");

  const list = await apiFetch(`/api/sessions?${params.toString()}`);
  const visibleIds = new Set(list.map((s) => s.session_id));
  for (const id of [...state.selectedSessionIds]) {
    if (!visibleIds.has(id)) state.selectedSessionIds.delete(id);
  }
  const tbody = document.getElementById("sessions-tbody");
  if (!list.length) {
    tbody.innerHTML = `<tr><td colspan="10" class="muted">暂无会话记录</td></tr>`;
    updateSessionSelectionUI();
    return;
  }

  tbody.innerHTML = list
    .map(
      (s) => `
      <tr onclick="openSessionDrawer('${esc(s.session_id)}')">
        <td onclick="event.stopPropagation()">
          <input type="checkbox" class="sess-row-check" value="${esc(s.session_id)}" ${state.selectedSessionIds.has(s.session_id) ? "checked" : ""} onchange="toggleSessionSelection('${esc(s.session_id)}', this.checked)" />
        </td>
        <td>
          <div><strong>${esc(s.title || "(未命名会话)")}</strong></div>
          <div class="mono muted">${esc(s.session_id)}</div>
        </td>
        <td><span class="badge badge-purple">${esc(s.agent_id)}</span></td>
        <td>
          <span class="badge badge-teal">${esc(s.credential_hint)}</span>
          <div class="mono muted">${esc(s.credential_fingerprint)}</div>
        </td>
        <td><span class="badge badge-blue">${esc(s.primary_model || "-")}</span></td>
        <td>${fmtNum(s.request_count)}${s.error_count > 0 ? ` <span class="badge badge-red">${s.error_count} err</span>` : ""}</td>
        <td>
          <div>${fmtNum(s.total_tokens)} <span class="muted text-xs">(${fmtNum(s.total_prompt_tokens)}/${fmtNum(s.total_completion_tokens)})</span></div>
          ${
            s.total_cached_tokens > 0
              ? `<div class="text-xs muted">缓存命中: ${fmtNum(s.total_cached_tokens)} (${s.total_prompt_tokens > 0 ? Math.round((s.total_cached_tokens / s.total_prompt_tokens) * 100) : 0}%)</div>`
              : ""
          }
        </td>
        <td>${fmtCost(s.total_cost_usd)}</td>
        <td class="text-xs muted">${fmtTime(s.last_seen_at)}</td>
        <td onclick="event.stopPropagation()" style="white-space:nowrap;">
          <button type="button" class="btn btn-sm btn-secondary" onclick="renameSessionPrompt('${esc(s.session_id)}', '${esc(s.title || "")}')">重命名</button>
          <button type="button" class="btn btn-sm btn-danger" onclick="deleteSessionById('${esc(s.session_id)}')">删除</button>
        </td>
      </tr>
    `
    )
    .join("");
  updateSessionSelectionUI();
}

function toggleSessionSelection(sessionId, checked) {
  if (checked) state.selectedSessionIds.add(sessionId);
  else state.selectedSessionIds.delete(sessionId);
  updateSessionSelectionUI();
}

function getSelectedSessionIds() {
  return [...state.selectedSessionIds];
}

function updateSessionSelectionUI() {
  const checked = getSelectedSessionIds();
  const btn = document.getElementById("sess-batch-delete-btn");
  if (btn) {
    btn.disabled = checked.length === 0;
    btn.textContent = `删除选中会话 (${checked.length})`;
  }
  const all = [...document.querySelectorAll(".sess-row-check")];
  const selectAll = document.getElementById("sess-select-all");
  if (selectAll) {
    selectAll.checked = all.length > 0 && all.every((cb) => cb.checked);
  }
}

async function recalculateCosts(sessionId = null) {
  const confirmMsg = sessionId
    ? `确定按当前 Provider × Model 单价（含缓存输入/输出折扣）重算会话 "${sessionId}" 的成本？`
    : "确定按当前 Provider × Model 单价（含缓存输入/输出折扣）重算所有历史请求与会话总成本？";
  if (!confirm(confirmMsg)) return;
  const res = await apiFetch("/api/pricing/recalculate", {
    method: "POST",
    body: JSON.stringify(sessionId ? { session_id: sessionId } : {}),
  });
  showToast(`已重算 ${res.logs_updated} 条日志与 ${res.sessions_updated} 个会话成本（含缓存折扣）`);
  await refreshCurrentView();
  if (sessionId && !document.getElementById("detail-drawer").classList.contains("hidden")) {
    openSessionDrawer(sessionId);
  }
}

async function renameSessionPrompt(sessionId, currentTitle) {
  const next = prompt("请输入新的会话标题：", currentTitle || "");
  if (next === null) return;
  await apiFetch(`/api/sessions/${encodeURIComponent(sessionId)}`, {
    method: "PATCH",
    body: JSON.stringify({ title: next.trim() }),
  });
  showToast("会话标题已更新");
  await loadSessions();
}

async function deleteSessionById(sessionId) {
  if (!confirm(`确定删除会话 "${sessionId}" 及其名下全部请求日志？此操作不可撤销。`)) return;
  const res = await apiFetch(`/api/sessions/${encodeURIComponent(sessionId)}`, {
    method: "DELETE",
  });
  state.selectedSessionIds.delete(sessionId);
  state.bodyCache.clear();
  closeDrawer();
  showToast(`已删除会话（同步清理 ${res.logs_deleted} 条请求日志）`);
  await refreshCurrentView();
}

async function batchDeleteSessions() {
  const ids = getSelectedSessionIds();
  if (!ids.length) return;
  if (!confirm(`确定永久删除选中的 ${ids.length} 个会话及其全部关联请求日志？`)) return;
  const res = await apiFetch("/api/sessions/batch-delete", {
    method: "POST",
    body: JSON.stringify({ ids }),
  });
  ids.forEach((id) => state.selectedSessionIds.delete(id));
  state.bodyCache.clear();
  showToast(`已删除 ${res.sessions_deleted} 个会话与 ${res.logs_deleted} 条日志`);
  await refreshCurrentView();
}

function toggleLogSelection(logId, checked) {
  if (checked) state.selectedLogIds.add(logId);
  else state.selectedLogIds.delete(logId);
  updateLogSelectionUI();
}

function getSelectedLogIds() {
  return [...state.selectedLogIds];
}

function updateLogSelectionUI() {
  const checked = getSelectedLogIds();
  const btn = document.getElementById("log-batch-delete-btn");
  if (btn) {
    btn.disabled = checked.length === 0;
    btn.textContent = `删除选中日志 (${checked.length})`;
  }
  const all = [...document.querySelectorAll(".log-row-check")];
  const selectAll = document.getElementById("log-select-all");
  if (selectAll) {
    selectAll.checked = all.length > 0 && all.every((cb) => cb.checked);
  }
}

async function deleteLogById(logId) {
  if (!confirm("确定永久删除该条请求日志并重算所属会话统计？")) return;
  const res = await apiFetch(`/api/logs/${encodeURIComponent(logId)}`, {
    method: "DELETE",
  });
  state.selectedLogIds.delete(logId);
  state.bodyCache.clear();
  closeDrawer();
  showToast(`已删除日志（移除空会话 ${res.sessions_deleted || 0} · 重算会话 ${res.sessions_updated || 0}）`);
  await refreshCurrentView();
}

async function batchDeleteLogs() {
  const ids = getSelectedLogIds();
  if (!ids.length) return;
  if (!confirm(`确定永久删除选中的 ${ids.length} 条请求日志并自动重算所属会话？`)) return;
  const res = await apiFetch("/api/logs/batch-delete", {
    method: "POST",
    body: JSON.stringify({ ids }),
  });
  ids.forEach((id) => state.selectedLogIds.delete(id));
  state.bodyCache.clear();
  showToast(`已删除 ${res.deleted_count} 条日志（移除空会话 ${res.sessions_deleted} · 重算会话 ${res.sessions_updated}）`);
  await refreshCurrentView();
}

async function loadLogs() {
  const params = buildLogFilterParams();
  params.set("limit", String(state.logsLimit));
  params.set("offset", String(state.logsOffset));

  const res = await apiFetch(`/api/logs?${params.toString()}`);
  renderLogRows("logs-tbody", res.items, false);

  const page = Math.floor(res.offset / res.limit) + 1;
  const totalPages = Math.max(1, Math.ceil(res.total / res.limit));
  document.getElementById("logs-pagination").innerHTML = `
    <span>共 ${fmtNum(res.total)} 条记录 · 第 ${page} / ${totalPages} 页</span>
    <div style="display:flex;gap:8px;">
      <button class="btn btn-sm btn-secondary" ${res.offset <= 0 ? "disabled" : ""} onclick="changeLogPage(-1)">上一页</button>
      <button class="btn btn-sm btn-secondary" ${res.offset + res.limit >= res.total ? "disabled" : ""} onclick="changeLogPage(1)">下一页</button>
    </div>
  `;
}

function buildLogFilterParams() {
  const params = new URLSearchParams();
  const q = document.getElementById("log-filter-q").value.trim();
  const agent = document.getElementById("log-filter-agent").value.trim();
  const cred = document.getElementById("log-filter-cred").value.trim();
  const model = document.getElementById("log-filter-model").value.trim();
  const status = document.getElementById("log-filter-status").value;
  const level = document.getElementById("log-filter-level").value;
  const auth = document.getElementById("log-filter-auth").value;
  if (q) params.set("q", q);
  if (agent) params.set("agent_id", agent);
  if (cred) params.set("credential_fingerprint", cred);
  if (model) params.set("model", model);
  if (status) params.set("status", status);
  if (level) params.set("level", level);
  if (auth) params.set("auth_mode", auth);
  return params;
}

function changeLogPage(dir) {
  state.selectedLogIds.clear();
  state.logsOffset = Math.max(0, state.logsOffset + dir * state.logsLimit);
  loadLogs();
}

function renderLogRows(tbodyId, items, compact) {
  const tbody = document.getElementById(tbodyId);
  if (!compact) {
    const visibleIds = new Set((items || []).map((r) => r.id));
    for (const id of [...state.selectedLogIds]) {
      if (!visibleIds.has(id)) state.selectedLogIds.delete(id);
    }
  }
  if (!items || !items.length) {
    tbody.innerHTML = `<tr><td colspan="${compact ? 9 : 11}" class="muted">暂无调用日志</td></tr>`;
    if (!compact) updateLogSelectionUI();
    return;
  }
  tbody.innerHTML = items
    .map((r) => {
      const statusBadge =
        r.status === "success"
          ? `<span class="badge badge-green">${r.status_code} OK</span>`
          : `<span class="badge badge-red">${r.status_code} ERR</span>`;
      const streamTag = r.is_stream ? `<span class="badge badge-amber">SSE</span>` : "";
      const summaryText = r.last_user_message || r.assistant_response || r.error_message || r.endpoint;
      return `
      <tr onclick="openLogDrawer('${esc(r.id)}')">
        ${
          compact
            ? ""
            : `<td onclick="event.stopPropagation()">
                 <input type="checkbox" class="log-row-check" value="${esc(r.id)}" ${state.selectedLogIds.has(r.id) ? "checked" : ""} onchange="toggleLogSelection('${esc(r.id)}', this.checked)" />
               </td>`
        }
        <td class="text-xs muted">${fmtTime(r.created_at)}</td>
        ${
          compact
            ? ""
            : `<td>
                 <div class="mono">${esc(r.request_id.slice(0, 14))}</div>
                 <div class="mono muted">${esc(r.session_id)}</div>
               </td>`
        }
        <td>
          <div><span class="badge badge-purple">${esc(r.agent_id)}</span></div>
          <div class="text-xs muted">${esc(r.agent_resolution_source)}</div>
        </td>
        <td>
          <span class="badge badge-teal">${esc(r.credential_hint)}</span>
          <div class="mono muted">${esc(r.credential_fingerprint)}</div>
        </td>
        <td>
          <div><span class="badge badge-blue">${esc(r.resolved_model || r.requested_model || "-")}</span> ${streamTag}</div>
          ${compact ? "" : `<div class="text-xs muted">${esc(r.provider)}</div>`}
        </td>
        ${compact ? `<td><span class="badge badge-gray">${esc(r.auth_mode)}</span></td>` : ""}
        <td>${statusBadge}</td>
        <td class="text-xs">${r.latency_ms}ms${r.ttft_ms !== null ? ` / <span class="muted">TTFT ${r.ttft_ms}ms</span>` : ""}</td>
        <td class="text-xs">${r.total_tokens !== null ? fmtNum(r.total_tokens) : "-"}</td>
        <td class="truncate text-xs">${esc(summaryText)}</td>
        ${
          compact
            ? ""
            : `<td onclick="event.stopPropagation()" style="white-space:nowrap;">
                 <button type="button" class="btn btn-sm btn-secondary" onclick="openSessionDrawer('${esc(r.session_id)}')">会话</button>
                 <button type="button" class="btn btn-sm btn-danger" onclick="deleteLogById('${esc(r.id)}')">删除</button>
               </td>`
        }
      </tr>
    `;
    })
    .join("");
  if (!compact) updateLogSelectionUI();
}

/* ==================== Drawers ==================== */
function openDrawer(title, subtitle, html) {
  document.getElementById("drawer-title").textContent = title;
  document.getElementById("drawer-subtitle").textContent = subtitle;
  document.getElementById("drawer-body").innerHTML = html;
  document.getElementById("drawer-backdrop").classList.remove("hidden");
  document.getElementById("detail-drawer").classList.remove("hidden");
}

function closeDrawer() {
  document.getElementById("drawer-backdrop").classList.add("hidden");
  document.getElementById("detail-drawer").classList.add("hidden");
}

function renderCollapsibleBubble(roleClass, title, content, defaultCollapsed = null) {
  const text = String(content ?? "");
  const lineCount = text ? text.split(/\r?\n/).length : 0;
  const charCount = text.length;
  const isLong = charCount > 420 || lineCount > 8;
  const collapsed = defaultCollapsed !== null ? defaultCollapsed : isLong;
  return `
    <div class="collapsible-bubble ${roleClass}" data-long="${isLong ? "1" : "0"}">
      <div class="bubble-header">
        <div>
          <strong>${esc(title)}</strong>
          <span class="muted text-xs" style="margin-left:6px;">${fmtNum(charCount)} 字符 · ${lineCount} 行</span>
        </div>
        <div class="bubble-actions">
          ${
            isLong
              ? `<button type="button" class="btn btn-sm btn-secondary" onclick="toggleBubbleCollapse(this)">${collapsed ? "展开全文" : "折叠上下文"}</button>`
              : ""
          }
          <button type="button" class="btn btn-sm btn-secondary" onclick="copyBubbleText(this)">复制</button>
        </div>
      </div>
      <div class="bubble-body${collapsed ? " clamped" : ""}">${esc(text)}<div class="bubble-fade"></div></div>
    </div>
  `;
}

function toggleBubbleCollapse(btn) {
  const bubble = btn.closest(".collapsible-bubble");
  if (!bubble) return;
  const body = bubble.querySelector(".bubble-body");
  if (!body) return;
  const isNowCollapsed = body.classList.toggle("clamped");
  btn.textContent = isNowCollapsed ? "展开全文" : "折叠上下文";
}

function setAllDrawerBubbles(collapse) {
  const drawerBody = document.getElementById("drawer-body");
  if (!drawerBody) return;
  drawerBody.querySelectorAll(".collapsible-bubble").forEach((bubble) => {
    const body = bubble.querySelector(".bubble-body");
    const toggleBtn = bubble.querySelector('.bubble-actions button[onclick*="toggleBubbleCollapse"]');
    if (!body) return;
    if (collapse && bubble.dataset.long === "1") {
      body.classList.add("clamped");
      if (toggleBtn) toggleBtn.textContent = "展开全文";
    } else if (!collapse) {
      body.classList.remove("clamped");
      if (toggleBtn) toggleBtn.textContent = "折叠上下文";
    }
  });
}

function copyBubbleText(btn) {
  const bubble = btn.closest(".collapsible-bubble");
  const body = bubble?.querySelector(".bubble-body");
  if (!body) return;
  copyText(body.textContent || "");
}

async function openSessionDrawer(sessionId) {
  try {
    const detail = await apiFetch(
      `/api/sessions/${encodeURIComponent(sessionId)}?include_bodies=false`
    );
    const s = detail.session;
    let sessMetaObj = {};
    try {
      sessMetaObj = s.metadata_json ? JSON.parse(s.metadata_json) : {};
    } catch (_) {}
    const sessKeySrc = sessMetaObj?.session_key_source || "-";

    const turnsHtml = detail.turns
      .map((t, idx) => {
        const reqBytes = Number(t.request_body_bytes || 0);
        const respBytes = Number(t.response_body_bytes || 0);
        const lazyContainerId = `turn-lazy-resp-${idx}`;
        return `
        <div class="chat-turn">
          <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:6px;">
            <div>
              <strong>Turn #${idx + 1}</strong>
              <span class="badge badge-purple">${esc(t.agent_id)}</span>
              <span class="badge badge-blue">${esc(t.resolved_model || t.requested_model || "-")}</span>
              ${t.is_stream ? '<span class="badge badge-amber">SSE</span>' : ""}
              <span class="badge ${t.status === "success" ? "badge-green" : "badge-red"}">${t.status_code}</span>
              <span class="mono text-xs muted">${esc(t.http_method)} ${esc(t.endpoint)}</span>
            </div>
            <div class="text-xs muted" style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
              <span>${t.latency_ms}ms · ${fmtNum(t.total_tokens || 0)} tok</span>
              <span class="payload-size-badge">Req ${fmtBytes(reqBytes)}</span>
              <span class="payload-size-badge">Resp ${fmtBytes(respBytes)}</span>
              ${
                respBytes > 0
                  ? `<button type="button" class="btn btn-sm btn-secondary" onclick="toggleTurnLazyResponse('${esc(t.id)}', '${lazyContainerId}', this, ${respBytes})">📦 懒加载响应结构 (${fmtBytes(respBytes)})</button>`
                  : ""
              }
              <a href="#" style="color:var(--accent)" onclick="event.preventDefault(); openLogDrawer('${esc(t.id)}')">查看原始请求</a>
            </div>
          </div>
          ${t.system_prompt && idx === 0 ? renderCollapsibleBubble("chat-system", "System", t.system_prompt) : ""}
          ${t.last_user_message ? renderCollapsibleBubble("chat-user", "User", t.last_user_message) : ""}
          ${t.assistant_response ? renderCollapsibleBubble("chat-assistant", "Assistant / Summary", t.assistant_response) : ""}
          ${t.tool_calls_json ? renderCollapsibleBubble("chat-system", "Tool Calls", t.tool_calls_json) : ""}
          ${t.error_message ? renderCollapsibleBubble("chat-error", "Error", t.error_message, false) : ""}
          <div id="${lazyContainerId}" class="hidden"></div>
        </div>
      `;
      })
      .join("");

    const html = `
      <div class="inline-form" style="margin-bottom:14px;justify-content:space-between;">
        <div style="display:flex;gap:8px;flex:1;min-width:240px;">
          <input type="text" id="edit-session-title" value="${esc(s.title || "")}" placeholder="会话标题..." />
          <button class="btn btn-primary" onclick="saveSessionTitle('${esc(s.session_id)}')">保存标题</button>
          <button type="button" class="btn btn-danger" onclick="deleteSessionById('${esc(s.session_id)}')">🗑 删除会话</button>
          <button type="button" class="btn btn-secondary" onclick="recalculateCosts('${esc(s.session_id)}')">♻️ 重算缓存成本</button>
        </div>
        <div style="display:flex;gap:6px;">
          <button type="button" class="btn btn-sm btn-secondary" onclick="setAllDrawerBubbles(false)">全部展开长上下文</button>
          <button type="button" class="btn btn-sm btn-secondary" onclick="setAllDrawerBubbles(true)">全部折叠长上下文</button>
        </div>
      </div>
      <div class="meta-kv-grid">
        <div class="meta-kv"><div class="k">Agent ID · 会话归因来源</div><div class="v">${esc(s.agent_id)} · ${esc(sessKeySrc)}</div></div>
        <div class="meta-kv"><div class="k">凭证 Hint / 指纹</div><div class="v">${esc(s.credential_hint)} (${esc(s.credential_fingerprint)})</div></div>
        <div class="meta-kv"><div class="k">总轮次 / Tokens (In/Out/Total · CachedIn)</div><div class="v">${s.request_count} 次 · ${fmtNum(s.total_prompt_tokens)} / ${fmtNum(s.total_completion_tokens)} / ${fmtNum(s.total_tokens)}${s.total_cached_tokens > 0 ? ` · 缓存 ${fmtNum(s.total_cached_tokens)} (${s.total_prompt_tokens > 0 ? Math.round((s.total_cached_tokens / s.total_prompt_tokens) * 100) : 0}%)` : ""}</div></div>
        <div class="meta-kv"><div class="k">估算总成本（含缓存折扣）</div><div class="v">${fmtCost(s.total_cost_usd)}</div></div>
      </div>
      ${turnsHtml}
    `;
    openDrawer(`会话回放 · ${s.title || s.session_id}`, `Session ID: ${s.session_id}`, html);
  } catch (e) {
    showToast("打开会话失败: " + e.message);
  }
}

async function saveSessionTitle(sessionId) {
  const title = document.getElementById("edit-session-title").value;
  await apiFetch(`/api/sessions/${encodeURIComponent(sessionId)}`, {
    method: "PATCH",
    body: JSON.stringify({ title }),
  });
  showToast("会话标题已更新");
  refreshCurrentView();
}

async function regroupSessions() {
  try {
    const res = await apiFetch("/api/sessions/regroup", { method: "POST" });
    state.bodyCache.clear();
    showToast(
      `重新归类完成: 扫描 ${res.logs_scanned} 条 · 更新 ${res.logs_updated} 条 · 会话 ${res.sessions_before} → ${res.sessions_after}`
    );
    await refreshHealth();
    if (state.currentView === "sessions-logs") {
      if (state.currentSubtab === "sessions") await loadSessions();
      else await loadLogs();
    }
  } catch (e) {
    showToast("重新归类会话失败: " + e.message);
  }
}

/* ==================== Interactive JSON Structure Parser ==================== */
function repairTruncatedJsonText(trimmed) {
  const suffix = "...[truncated]";
  if (!trimmed.endsWith(suffix)) return null;
  const raw = trimmed.slice(0, -suffix.length).trimStart();
  if (!raw.startsWith("{") && !raw.startsWith("[")) return null;
  const stack = [];
  let inStr = false;
  let escape = false;
  let lastSafe = null;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (inStr) {
      if (escape) escape = false;
      else if (ch === "\\") escape = true;
      else if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') inStr = true;
    else if (ch === "{") stack.push("}");
    else if (ch === "[") stack.push("]");
    else if (ch === "}" || ch === "]") {
      if (stack.length && stack[stack.length - 1] === ch) {
        stack.pop();
        lastSafe = { end: i + 1, close: stack.slice() };
      }
    } else if (ch === ",") {
      lastSafe = { end: i, close: stack.slice() };
    }
  }
  if (!lastSafe) return null;
  const repaired = raw.slice(0, lastSafe.end) + lastSafe.close.reverse().join("");
  try {
    return JSON.parse(repaired);
  } catch (_) {
    return null;
  }
}

function parseTextForTree(rawText) {
  if (!rawText || !String(rawText).trim()) {
    return { ok: false, isSse: false, truncated: false, data: null };
  }
  const trimmed = String(rawText).trim();
  try {
    return { ok: true, isSse: false, truncated: false, data: JSON.parse(trimmed) };
  } catch (_) {}

  const repaired = repairTruncatedJsonText(trimmed);
  if (repaired !== null) {
    return { ok: true, isSse: false, truncated: true, data: repaired };
  }

  // Support multi-frame SSE `data: {...}` streams
  const events = [];
  for (const line of trimmed.split(/\r?\n/)) {
    const l = line.trim();
    if (!l.startsWith("data:")) continue;
    const payload = l.slice(5).trim();
    if (!payload || payload === "[DONE]") continue;
    try {
      events.push(JSON.parse(payload));
    } catch (_) {
      events.push(payload);
    }
  }
  if (events.length > 0) {
    return {
      ok: true,
      isSse: true,
      truncated: false,
      data: { sse_event_count: events.length, sse_events: events },
    };
  }
  return { ok: false, isSse: false, truncated: false, data: null };
}

function nodeMatchesQuery(val, keyName, queryLower, depth = 0) {
  if (!queryLower) return true;
  if (keyName && String(keyName).toLowerCase().includes(queryLower)) return true;
  if (val === null || val === undefined) return "null".includes(queryLower);
  if (typeof val !== "object") return String(val).toLowerCase().includes(queryLower);
  if (depth > 8) return false;
  if (Array.isArray(val)) {
    for (let i = 0; i < Math.min(val.length, 200); i++) {
      if (nodeMatchesQuery(val[i], String(i), queryLower, depth + 1)) return true;
    }
    return false;
  }
  for (const [k, v] of Object.entries(val)) {
    if (nodeMatchesQuery(v, k, queryLower, depth + 1)) return true;
  }
  return false;
}

function mountJsonTree(container, rawText) {
  if (!container) return;
  const parsed = parseTextForTree(rawText);
  if (!parsed.ok) {
    container.innerHTML = `<pre class="code-block">${esc(rawText || "(空)")}</pre>`;
    return;
  }

  const rootVal = parsed.data;
  let searchQuery = "";
  let expandMode = "default"; // "default" (depth < 2) | "all" | "collapse"

  container.innerHTML = `
    <div class="jt-toolbar">
      ${parsed.isSse ? `<span class="badge badge-amber">SSE 结构化视图 (${rootVal.sse_event_count} 帧)</span>` : `<span class="badge badge-blue">JSON 结构</span>`}
      ${parsed.truncated ? `<span class="badge badge-amber">已截断修复预览</span>` : ""}
      <input type="text" class="jt-search-input" placeholder="过滤 Key / Value..." />
      <button type="button" class="btn btn-sm btn-secondary jt-btn-default">默认展开</button>
      <button type="button" class="btn btn-sm btn-secondary jt-btn-expand">展开全部</button>
      <button type="button" class="btn btn-sm btn-secondary jt-btn-collapse">折叠全部</button>
      <button type="button" class="btn btn-sm btn-secondary jt-btn-copy">复制 JSON</button>
    </div>
    <div class="jt-tree jt-root"></div>
  `;

  const treeEl = container.querySelector(".jt-tree");
  const searchInput = container.querySelector(".jt-search-input");

  const buildNodeEl = (keyName, val, depth, pathStr) => {
    const q = searchQuery.trim().toLowerCase();
    const keyMatched = q && keyName !== null && String(keyName).toLowerCase().includes(q);
    const isObj = val !== null && typeof val === "object";
    const isArr = Array.isArray(val);

    const nodeDiv = document.createElement("div");
    nodeDiv.className = "jt-node";

    const rowDiv = document.createElement("div");
    rowDiv.className = "jt-row";

    if (!isObj) {
      const spacer = document.createElement("span");
      spacer.className = "jt-toggle";
      spacer.textContent = "·";
      rowDiv.appendChild(spacer);

      if (keyName !== null) {
        const keySpan = document.createElement("span");
        keySpan.className = `jt-key${keyMatched ? " jt-match" : ""}`;
        keySpan.title = `点击复制路径: ${pathStr}`;
        keySpan.textContent = `"${keyName}"`;
        keySpan.addEventListener("click", () => copyTextWithToast(pathStr, `已复制路径: ${pathStr}`));
        rowDiv.appendChild(keySpan);

        const colon = document.createElement("span");
        colon.className = "jt-colon";
        colon.textContent = ": ";
        rowDiv.appendChild(colon);
      }

      const valSpan = document.createElement("span");
      const valStr = val === null ? "null" : typeof val === "string" ? `"${val}"` : String(val);
      const valMatched = q && String(val === null ? "null" : val).toLowerCase().includes(q);
      if (val === null) valSpan.className = "jt-null";
      else if (typeof val === "string") valSpan.className = "jt-str";
      else if (typeof val === "number") valSpan.className = "jt-num";
      else if (typeof val === "boolean") valSpan.className = "jt-bool";
      if (valMatched) valSpan.classList.add("jt-match");
      valSpan.textContent = valStr.length > 600 ? valStr.slice(0, 600) + "...(truncated)" : valStr;
      rowDiv.appendChild(valSpan);
      nodeDiv.appendChild(rowDiv);
      return nodeDiv;
    }

    const entries = isArr ? val.map((v, i) => [String(i), v]) : Object.entries(val);
    const countLabel = isArr ? `[${entries.length}]` : `{${entries.length}}`;
    const shouldExpand =
      expandMode === "all" ||
      (q && nodeMatchesQuery(val, keyName, q, depth)) ||
      (expandMode === "default" && depth < 2 && entries.length > 0 && entries.length <= 40);

    const toggle = document.createElement("span");
    toggle.className = "jt-toggle";
    toggle.textContent = entries.length === 0 ? "·" : shouldExpand ? "▾" : "▸";
    rowDiv.appendChild(toggle);

    if (keyName !== null) {
      const keySpan = document.createElement("span");
      keySpan.className = `jt-key${keyMatched ? " jt-match" : ""}`;
      keySpan.title = `点击复制路径: ${pathStr}`;
      keySpan.textContent = isArr ? `[${keyName}]` : `"${keyName}"`;
      keySpan.addEventListener("click", () => copyTextWithToast(pathStr, `已复制路径: ${pathStr}`));
      rowDiv.appendChild(keySpan);

      const colon = document.createElement("span");
      colon.className = "jt-colon";
      colon.textContent = ": ";
      rowDiv.appendChild(colon);
    }

    const badge = document.createElement("span");
    badge.className = "jt-badge";
    badge.textContent = isArr ? `Array ${countLabel}` : `Object ${countLabel}`;
    rowDiv.appendChild(badge);
    nodeDiv.appendChild(rowDiv);

    if (entries.length > 0) {
      const childrenDiv = document.createElement("div");
      childrenDiv.className = `jt-children${shouldExpand ? "" : " collapsed"}`;
      let rendered = false;

      const renderChildren = () => {
        if (rendered) return;
        rendered = true;
        const filteredEntries = q
          ? entries.filter(([k, v]) => nodeMatchesQuery(v, k, q, depth + 1))
          : entries;
        const CHUNK = 40;
        let offset = 0;

        const appendChunk = () => {
          const slice = filteredEntries.slice(offset, offset + CHUNK);
          for (const [k, childVal] of slice) {
            const childPath = isArr ? `${pathStr}[${k}]` : `${pathStr}.${k}`;
            childrenDiv.appendChild(buildNodeEl(k, childVal, depth + 1, childPath));
          }
          offset += slice.length;
          if (offset < filteredEntries.length) {
            const moreBtn = document.createElement("button");
            moreBtn.type = "button";
            moreBtn.className = "btn btn-sm btn-secondary jt-more-btn";
            moreBtn.textContent = `展开更多 (${filteredEntries.length - offset} 项)...`;
            moreBtn.addEventListener("click", () => {
              moreBtn.remove();
              appendChunk();
            });
            childrenDiv.appendChild(moreBtn);
          }
        };
        appendChunk();
      };

      if (shouldExpand) renderChildren();

      const flip = () => {
        const collapsed = childrenDiv.classList.toggle("collapsed");
        toggle.textContent = collapsed ? "▸" : "▾";
        if (!collapsed) renderChildren();
      };
      toggle.addEventListener("click", flip);
      badge.style.cursor = "pointer";
      badge.addEventListener("click", flip);
      nodeDiv.appendChild(childrenDiv);
    }

    return nodeDiv;
  };

  const redraw = () => {
    treeEl.innerHTML = "";
    treeEl.appendChild(buildNodeEl(null, rootVal, 0, "$"));
  };

  redraw();

  let debounceTimer = null;
  searchInput.addEventListener("input", (e) => {
    clearTimeout(debounceTimer);
    debounceTimer = setTimeout(() => {
      searchQuery = e.target.value || "";
      redraw();
    }, 180);
  });
  container.querySelector(".jt-btn-default").addEventListener("click", () => {
    expandMode = "default";
    redraw();
  });
  container.querySelector(".jt-btn-expand").addEventListener("click", () => {
    expandMode = "all";
    redraw();
  });
  container.querySelector(".jt-btn-collapse").addEventListener("click", () => {
    expandMode = "collapse";
    redraw();
  });
  container.querySelector(".jt-btn-copy").addEventListener("click", () => {
    copyTextWithToast(JSON.stringify(rootVal, null, 2), "已复制格式化 JSON");
  });
}

/* ==================== Antigravity Response Parser UI ==================== */
function renderAntigravityView(container, ag) {
  if (!container || !ag) return;

  if (ag.kind === "generate_content") {
    const u = ag.usage || {};
    const toolCards = (ag.tool_calls || [])
      .map(
        (tc, i) => `
        <div class="ag-tool-card">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;">
            <strong>🔧 Tool #${i + 1}: <code>${esc(tc.name || "function")}</code></strong>
            ${tc.id ? `<span class="mono text-xs muted">${esc(tc.id)}</span>` : ""}
          </div>
          <pre class="code-block" style="margin-top:6px;">${esc(JSON.stringify(tc.args ?? tc, null, 2))}</pre>
        </div>`
      )
      .join("");

    container.innerHTML = `
      <div class="ag-panel">
        <div class="ag-meta-bar">
          <span class="badge badge-purple">Antigravity GenerateContent</span>
          ${ag.is_sse ? `<span class="badge badge-amber">SSE (${ag.sse_event_count} 帧)</span>` : '<span class="badge badge-teal">JSON</span>'}
          ${ag.model_version ? `<span class="badge badge-blue">${esc(ag.model_version)}</span>` : ""}
          ${ag.finish_reason ? `<span class="badge badge-green">finish: ${esc(ag.finish_reason)}</span>` : ""}
          ${ag.session_id ? `<span class="badge badge-teal">Session (${esc(ag.session_id_source || "meta")}): ${esc(ag.session_id)}</span>` : ""}
          ${ag.trace_id ? `<span class="mono text-xs muted">traceId: ${esc(ag.trace_id)}</span>` : ""}
          ${ag.response_id ? `<span class="mono text-xs muted">responseId: ${esc(ag.response_id)}</span>` : ""}
        </div>

        <div class="ag-usage-grid">
          <div class="ag-usage-cell"><div class="k">Prompt Tokens</div><div class="v">${u.prompt_tokens ?? "-"}</div></div>
          <div class="ag-usage-cell"><div class="k">Output Tokens</div><div class="v">${u.candidates_tokens ?? "-"}</div></div>
          <div class="ag-usage-cell"><div class="k">Cached Tokens</div><div class="v">${u.cached_tokens ?? "-"}</div></div>
          <div class="ag-usage-cell"><div class="k">Thoughts Tokens</div><div class="v">${u.thoughts_tokens ?? "-"}</div></div>
          <div class="ag-usage-cell"><div class="k">Total Tokens</div><div class="v">${u.total_tokens ?? "-"}</div></div>
        </div>

        ${
          ag.thinking_text
            ? `<details class="ag-thinking" open>
                 <summary>🧠 推理 / Thinking 内容 (${fmtNum(ag.thinking_text.length)} chars)</summary>
                 <pre>${esc(ag.thinking_text)}</pre>
               </details>`
            : ""
        }

        ${
          ag.assistant_text
            ? `<div class="chat-bubble chat-assistant" style="margin-top:0;"><strong>Assistant Output:</strong>\n${esc(ag.assistant_text)}</div>`
            : ""
        }

        ${toolCards}
      </div>
    `;
    return;
  }

  if (ag.kind === "available_models") {
    const models = ag.details?.models || [];
    container.innerHTML = `
      <div class="ag-panel">
        <div class="ag-meta-bar">
          <span class="badge badge-purple">Antigravity Available Models</span>
          <span class="badge badge-blue">${esc(ag.summary || `${models.length} models`)}</span>
          <input type="text" class="ag-model-filter" placeholder="过滤模型名 / Provider..." style="margin-left:auto;padding:4px 8px;font-size:12px;" />
        </div>
        <div class="ag-table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>模型 (Display / ID)</th>
                <th>Provider</th>
                <th>上下文 / 输出</th>
                <th>能力</th>
                <th>剩余配额</th>
              </tr>
            </thead>
            <tbody class="ag-models-tbody"></tbody>
          </table>
        </div>
      </div>
    `;

    const tbody = container.querySelector(".ag-models-tbody");
    const renderRows = (q = "") => {
      const ql = q.trim().toLowerCase();
      const filtered = ql
        ? models.filter((m) =>
            `${m.id} ${m.display_name} ${m.api_provider || ""}`.toLowerCase().includes(ql)
          )
        : models;
      tbody.innerHTML = filtered
        .map((m) => {
          const frac = m.remaining_fraction;
          const pct = frac !== null && frac !== undefined ? Math.round(frac * 100) : null;
          return `
            <tr>
              <td>
                <div><strong>${esc(m.display_name)}</strong> ${m.recommended ? '<span class="badge badge-green">推荐</span>' : ""}</div>
                <div class="mono text-xs muted">${esc(m.id)}</div>
              </td>
              <td class="text-xs">${esc(m.api_provider || m.model_provider || "-")}</td>
              <td class="text-xs mono">${m.max_tokens ? fmtNum(m.max_tokens) : "-"} / ${m.max_output_tokens ? fmtNum(m.max_output_tokens) : "-"}</td>
              <td class="text-xs">
                ${m.supports_thinking ? '<span class="badge badge-purple">Thinking</span>' : ""}
                ${m.supports_images ? '<span class="badge badge-blue">Vision</span>' : ""}
              </td>
              <td class="text-xs">
                ${
                  pct !== null
                    ? `<div class="ag-quota-track"><div class="ag-quota-fill" style="width:${pct}%"></div></div><strong>${pct}%</strong>${m.reset_time ? `<div class="muted">${esc(fmtTime(m.reset_time))}</div>` : ""}`
                    : "-"
                }
              </td>
            </tr>`;
        })
        .join("");
    };
    renderRows();
    container.querySelector(".ag-model-filter").addEventListener("input", (e) => renderRows(e.target.value));
    return;
  }

  if (ag.kind === "load_code_assist") {
    const tier = ag.details?.current_tier || {};
    container.innerHTML = `
      <div class="ag-panel">
        <div class="ag-meta-bar">
          <span class="badge badge-purple">Antigravity LoadCodeAssist</span>
          <span class="badge badge-green">${esc(tier.name || tier.id || "-")}</span>
          <span class="badge badge-blue">Project: ${esc(ag.details?.project || "-")}</span>
        </div>
        ${tier.description ? `<div class="muted text-xs">${esc(tier.description)}</div>` : ""}
        <div id="ag-lca-tree"></div>
      </div>
    `;
    mountJsonTree(container.querySelector("#ag-lca-tree"), JSON.stringify(ag.details || ag));
    return;
  }

  if (ag.kind === "mendel_flags") {
    const d = ag.details || {};
    const list = d.experiments_preview || [];
    container.innerHTML = `
      <div class="ag-panel">
        <div class="ag-meta-bar">
          <span class="badge badge-purple">Mendel Feature Flags</span>
          <span class="badge badge-blue">${esc(ag.summary || "")}</span>
        </div>
        <div class="ag-table-wrap">
          <table class="data-table">
            <thead><tr><th>Key</th><th>状态</th><th>Source</th></tr></thead>
            <tbody>
              ${list
                .map(
                  (f) => `
                  <tr>
                    <td class="mono text-xs">${esc(f.key)}</td>
                    <td>${f.disabled ? '<span class="badge badge-gray">disabled</span>' : '<span class="badge badge-green">enabled</span>'}</td>
                    <td class="text-xs muted">${esc(f.source)}</td>
                  </tr>`
                )
                .join("")}
            </tbody>
          </table>
        </div>
      </div>
    `;
    return;
  }

  if (ag.kind === "cascade_nuxes") {
    const items = ag.details?.items || [];
    container.innerHTML = `
      <div class="ag-panel">
        <div class="ag-meta-bar">
          <span class="badge badge-purple">Cascade NUXes</span>
          <span class="badge badge-blue">${esc(ag.summary || "")}</span>
        </div>
        ${items
          .map(
            (n) => `
            <div class="ag-tool-card">
              <div><strong>#${esc(n.uid)} · ${esc(n.title)}</strong> <span class="badge badge-gray">${esc(n.location)}</span></div>
              ${n.body ? `<div class="text-xs muted" style="margin-top:4px;">${esc(n.body)}</div>` : ""}
            </div>`
          )
          .join("")}
      </div>
    `;
    return;
  }

  // `fetch_config`, `user_info`, `generic_antigravity`
  container.innerHTML = `
    <div class="ag-panel">
      <div class="ag-meta-bar">
        <span class="badge badge-purple">Antigravity: ${esc(ag.kind)}</span>
        ${ag.summary ? `<span class="badge badge-blue">${esc(ag.summary)}</span>` : ""}
        ${ag.session_id ? `<span class="badge badge-teal">Session: ${esc(ag.session_id)}</span>` : ""}
      </div>
      <div class="ag-generic-tree"></div>
    </div>
  `;
  mountJsonTree(
    container.querySelector(".ag-generic-tree"),
    JSON.stringify(ag.details ?? ag, null, 2)
  );
}

/* ==================== Lazy Body Loader & Tabbed Inspector ==================== */
async function fetchLogBodyCached(logId, part) {
  const key = `${logId}:${part}`;
  if (state.bodyCache.has(key)) {
    return state.bodyCache.get(key);
  }
  const data = await apiFetch(
    `/api/logs/${encodeURIComponent(logId)}/body?part=${encodeURIComponent(part)}`
  );
  state.bodyCache.set(key, data);
  return data;
}

function renderPayloadInspector(container, rawText, agParsed, preferredTab = null) {
  if (!container) return;
  const hasAg = Boolean(agParsed);
  const initialTab = preferredTab || (hasAg ? "ag" : "tree");

  container.innerHTML = `
    <div class="inspector-wrap">
      <div class="inspector-tabs">
        ${hasAg ? `<button type="button" class="inspector-tab ${initialTab === "ag" ? "active" : ""}" data-tab="ag">✨ Antigravity 解析</button>` : ""}
        <button type="button" class="inspector-tab ${initialTab === "tree" ? "active" : ""}" data-tab="tree">🌳 JSON 结构</button>
        <button type="button" class="inspector-tab ${initialTab === "raw" ? "active" : ""}" data-tab="raw">📄 原始文本</button>
        <span class="payload-size-badge" style="margin-left:auto;">${fmtBytes(rawText ? rawText.length : 0)}</span>
      </div>
      <div class="inspector-pane" data-pane="ag" style="${initialTab === "ag" && hasAg ? "" : "display:none;"}"></div>
      <div class="inspector-pane" data-pane="tree" style="${initialTab === "tree" ? "" : "display:none;"}"></div>
      <div class="inspector-pane" data-pane="raw" style="${initialTab === "raw" ? "" : "display:none;"}"></div>
    </div>
  `;

  const renderedTabs = new Set();
  const activateTab = (tab) => {
    container.querySelectorAll(".inspector-tab").forEach((b) => {
      b.classList.toggle("active", b.dataset.tab === tab);
    });
    container.querySelectorAll(".inspector-pane").forEach((p) => {
      p.style.display = p.dataset.pane === tab ? "" : "none";
    });
    if (renderedTabs.has(tab)) return;
    renderedTabs.add(tab);
    const pane = container.querySelector(`.inspector-pane[data-pane="${tab}"]`);
    if (tab === "ag" && agParsed) {
      renderAntigravityView(pane, agParsed);
    } else if (tab === "tree") {
      mountJsonTree(pane, rawText);
    } else if (tab === "raw") {
      let formatted = rawText || "(空)";
      try {
        formatted = JSON.stringify(JSON.parse(rawText), null, 2);
      } catch (_) {}
      pane.innerHTML = `<pre class="code-block">${esc(formatted)}</pre>`;
    }
  };

  container.querySelectorAll(".inspector-tab").forEach((btn) => {
    btn.addEventListener("click", () => activateTab(btn.dataset.tab));
  });
  activateTab(initialTab);
}

function mountLazyPayloadInspector(container, logId, part, byteLen) {
  if (!container) return;
  const label = part === "request" ? "请求体 (Request Body)" : "响应体 (Response Body)";
  if (!byteLen || Number(byteLen) <= 0) {
    container.innerHTML = `<div class="lazy-body-box muted text-xs">${label} 为空或未启用存储</div>`;
    return;
  }

  container.innerHTML = `
    <div class="lazy-body-box">
      <div class="lazy-trigger-row">
        <div class="text-xs muted">
          ⚡ <strong>${label}</strong> 处于懒加载状态，点击后按需拉取并解析结构
          <span class="payload-size-badge">${fmtBytes(byteLen)}</span>
        </div>
        <button type="button" class="btn btn-sm btn-primary lazy-load-btn">加载并解析 (${fmtBytes(byteLen)})</button>
      </div>
    </div>
  `;

  const btn = container.querySelector(".lazy-load-btn");
  btn.addEventListener("click", async () => {
    btn.disabled = true;
    btn.textContent = "加载中...";
    try {
      const data = await fetchLogBodyCached(logId, part);
      const rawText = part === "request" ? data.request_body_json : data.response_body_json;
      renderPayloadInspector(
        container,
        rawText,
        part === "response" ? data.antigravity_parsed : null
      );
    } catch (e) {
      btn.disabled = false;
      btn.textContent = `重试加载 (${fmtBytes(byteLen)})`;
      showToast("懒加载失败: " + e.message);
    }
  });
}

async function toggleTurnLazyResponse(logId, containerId, btnEl, byteLen) {
  const el = document.getElementById(containerId);
  if (!el) return;
  if (!el.classList.contains("hidden")) {
    el.classList.add("hidden");
    btnEl.textContent = `📦 懒加载响应结构 (${fmtBytes(byteLen)})`;
    return;
  }
  el.classList.remove("hidden");
  if (el.dataset.loaded === "1") {
    btnEl.textContent = "🔽 收起响应结构";
    return;
  }
  btnEl.disabled = true;
  btnEl.textContent = "加载中...";
  try {
    const data = await fetchLogBodyCached(logId, "response");
    renderPayloadInspector(el, data.response_body_json, data.antigravity_parsed);
    el.dataset.loaded = "1";
    btnEl.disabled = false;
    btnEl.textContent = "🔽 收起响应结构";
  } catch (e) {
    btnEl.disabled = false;
    btnEl.textContent = `📦 重试加载 (${fmtBytes(byteLen)})`;
    showToast("加载响应结构失败: " + e.message);
  }
}

async function openLogDrawer(logId) {
  try {
    const r = await apiFetch(
      `/api/logs/${encodeURIComponent(logId)}?include_bodies=false`
    );
    let metaObj = {};
    try {
      metaObj = r.custom_metadata_json ? JSON.parse(r.custom_metadata_json) : {};
    } catch (_) {}
    const sessionKeySrc = metaObj?.session_key_source || "-";
    const reqBytes = Number(r.request_body_bytes || 0);
    const respBytes = Number(r.response_body_bytes || 0);
    const routingTimings = metaObj?.routing_timings || null;

    const timingCardHtml = routingTimings
      ? `
      <div style="margin:12px 0;">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
          <h4 style="margin:0;">⏱️ 本机各阶段路由延迟 (DevTools Timing · ${esc(routingTimings.pipeline || "proxy")})</h4>
          <button type="button" class="btn btn-sm btn-secondary" onclick="openLatencyForRequest('${esc(r.id)}')">在延迟分析器中打开 →</button>
        </div>
        ${renderTimingWaterfallHtml(routingTimings.stages || [], routingTimings.local_overhead_ms, routingTimings.network_overhead_ms, routingTimings.total_ms)}
      </div>`
      : "";

    const html = `
      <div class="meta-kv-grid">
        <div class="meta-kv"><div class="k">Agent ID (来源)</div><div class="v">${esc(r.agent_id)} [${esc(r.agent_resolution_source)}]</div></div>
        <div class="meta-kv"><div class="k">凭证 Hint / 指纹 (零明文存储)</div><div class="v">${esc(r.credential_hint)} · ${esc(r.credential_fingerprint)} (${esc(r.auth_mode)})</div></div>
        <div class="meta-kv"><div class="k">Session ID · 归因依据</div><div class="v"><a href="#" style="color:var(--accent)" onclick="event.preventDefault(); openSessionDrawer('${esc(r.session_id)}')">${esc(r.session_id)}</a> · ${esc(sessionKeySrc)}</div></div>
        <div class="meta-kv"><div class="k">Trace ID / Span</div><div class="v"><a href="#" style="color:var(--accent)" onclick="event.preventDefault(); closeDrawer(); switchView('multi-agent'); inspectTrace('${esc(r.trace_id)}')">${esc(r.trace_id)}</a> · ${esc(r.span_id)}</div></div>
        <div class="meta-kv"><div class="k">模型 / Provider</div><div class="v">${esc(r.requested_model || "-")} → ${esc(r.resolved_model || "-")} (${esc(r.provider)})</div></div>
        <div class="meta-kv"><div class="k">状态 / 耗时 / TTFT</div><div class="v">${r.status_code} (${esc(r.status)}) · ${r.latency_ms}ms · TTFT ${r.ttft_ms ?? "-"}ms</div></div>
        <div class="meta-kv"><div class="k">Tokens (Prompt / Completion / CachedIn / CachedOut / Thoughts / Total)</div><div class="v">${r.prompt_tokens ?? "-"} / ${r.completion_tokens ?? "-"} / ${r.cached_tokens ?? "-"} / ${r.cached_output_tokens ?? "-"} / ${r.reasoning_tokens ?? "-"} / ${r.total_tokens ?? "-"}</div></div>
        <div class="meta-kv"><div class="k">Upstream URL</div><div class="v">${esc(r.upstream_url)}</div></div>
      </div>

      <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;margin-bottom:8px;flex-wrap:wrap;">
        <button type="button" class="btn btn-sm btn-danger" onclick="deleteLogById('${esc(r.id)}')">🗑 删除此条日志</button>
        <div style="display:flex;gap:6px;">
          <button type="button" class="btn btn-sm btn-secondary" onclick="setAllDrawerBubbles(false)">全部展开长上下文</button>
          <button type="button" class="btn btn-sm btn-secondary" onclick="setAllDrawerBubbles(true)">全部折叠长上下文</button>
        </div>
      </div>
      ${r.system_prompt ? renderCollapsibleBubble("chat-system", "System Prompt", r.system_prompt) : ""}
      ${r.last_user_message ? renderCollapsibleBubble("chat-user", "User Message", r.last_user_message) : ""}
      ${r.assistant_response ? renderCollapsibleBubble("chat-assistant", "Assistant Response", r.assistant_response) : ""}
      ${r.error_message ? renderCollapsibleBubble("chat-error", "Error", r.error_message, false) : ""}
      ${timingCardHtml}

      <h4 style="margin:16px 0 6px;">响应体 (Response Body · 懒加载) <span class="payload-size-badge">${fmtBytes(respBytes)}</span></h4>
      <div id="drawer-lazy-response"></div>

      <h4 style="margin:16px 0 6px;">请求体 (Request Body · 懒加载) <span class="payload-size-badge">${fmtBytes(reqBytes)}</span></h4>
      <div id="drawer-lazy-request"></div>

      <h4 style="margin:16px 0 6px;">Custom Metadata &amp; Tags</h4>
      <div id="drawer-meta-tree"></div>

      <h4 style="margin:16px 0 6px;">脱敏请求头 (Redacted Headers - 密钥已脱敏)</h4>
      <div id="drawer-headers-tree"></div>
    `;
    openDrawer(`请求详情 · ${r.request_id}`, `${fmtTime(r.created_at)} · ${r.http_method} ${r.endpoint}`, html);

    mountLazyPayloadInspector(document.getElementById("drawer-lazy-response"), r.id, "response", respBytes);
    mountLazyPayloadInspector(document.getElementById("drawer-lazy-request"), r.id, "request", reqBytes);
    mountJsonTree(document.getElementById("drawer-meta-tree"), r.custom_metadata_json || "{}");
    mountJsonTree(document.getElementById("drawer-headers-tree"), r.request_headers_json || "{}");
  } catch (e) {
    showToast("加载请求详情失败: " + e.message);
  }
}

/* ==================== Multi-Agent & Attribution ==================== */
async function loadMultiAgent() {
  const [matrix, agents] = await Promise.all([
    apiFetch("/api/stats/credentials"),
    apiFetch("/api/stats/agents"),
  ]);
  state.agents = agents;

  const matrixEl = document.getElementById("credential-matrix-container");
  if (!matrix.length) {
    matrixEl.innerHTML = `<div class="muted text-xs">暂无凭证归因数据。让多个 Agent 使用同一 API Key 调用网关后，这里会自动按凭证指纹拆分展示每个 Agent 的调用占比。</div>`;
  } else {
    matrixEl.innerHTML = matrix
      .map(
        (g) => `
        <div class="cred-group">
          <div class="cred-group-header">
            <div>
              <span class="badge badge-teal">🔑 ${esc(g.credential_hint)}</span>
              <span class="mono muted" style="margin-left:8px;">Fingerprint: ${esc(g.credential_fingerprint)}</span>
              <span class="badge badge-gray" style="margin-left:6px;">${esc(g.auth_mode)}</span>
            </div>
            <div class="text-xs">
              <strong>${g.distinct_agents}</strong> 个 Agent 共享 ·
              <strong>${g.distinct_models}</strong> 个模型 ·
              总计 <strong>${fmtNum(g.total_requests)}</strong> 次请求 ·
              <strong>${fmtNum(g.total_tokens)}</strong> tokens ·
              ${fmtCost(g.total_cost_usd)}
            </div>
          </div>
          <div class="cred-slice-list">
            ${g.agents
              .map(
                (s) => `
              <div class="cred-slice">
                <div>
                  <span class="badge badge-purple">${esc(s.agent_id)}</span>
                  <span class="text-xs muted" style="margin-left:6px;">(${esc(s.resolution_source)})</span>
                  ${s.agent_role ? `<div class="text-xs muted">${esc(s.agent_role)}</div>` : ""}
                </div>
                <div>
                  <span class="badge badge-blue">${esc(s.model)}</span>
                </div>
                <div>
                  <div class="dist-row text-xs">
                    <span>调用占比 ${s.request_share_pct.toFixed(1)}% (${s.requests} 次)</span>
                    <span class="muted">Token ${s.token_share_pct.toFixed(1)}%</span>
                  </div>
                  <div class="progress-track">
                    <div class="progress-fill" style="width:${Math.max(3, Math.round(s.request_share_pct))}%"></div>
                  </div>
                </div>
                <div style="text-align:right;">
                  <div class="text-xs">${fmtNum(s.total_tokens)} tok · ${Math.round(s.avg_latency_ms)}ms</div>
                  <button class="btn btn-sm btn-secondary" style="margin-top:4px;" onclick="filterLogsByAgentAndCred('${esc(s.agent_id)}','${esc(g.credential_fingerprint)}')">查看日志</button>
                </div>
              </div>
            `
              )
              .join("")}
          </div>
        </div>
      `
      )
      .join("");
  }

  const agentsTbody = document.getElementById("agents-tbody");
  if (!agents.length) {
    agentsTbody.innerHTML = `<tr><td colspan="6" class="muted">暂无 Agent 记录</td></tr>`;
  } else {
    agentsTbody.innerHTML = agents
      .map(
        (a) => `
      <tr>
        <td><span class="badge badge-purple">${esc(a.agent_id)}</span></td>
        <td>
          <div>${esc(a.display_name || "-")}</div>
          <div class="text-xs muted">${esc(a.role || "")}</div>
        </td>
        <td>${a.auto_discovered ? '<span class="badge badge-gray">自动发现</span>' : '<span class="badge badge-green">已注册</span>'}</td>
        <td class="text-xs">${fmtNum(a.requests)} 次 / ${fmtNum(a.sessions)} 会话</td>
        <td class="text-xs">${fmtNum(a.total_tokens)}</td>
        <td>
          <button class="btn btn-sm btn-secondary" onclick="openAgentModal('${esc(a.agent_id)}')">编辑</button>
        </td>
      </tr>
    `
      )
      .join("");
  }

  updateSnippet();
}

function filterLogsByAgentAndCred(agentId, credFp) {
  document.getElementById("log-filter-agent").value = agentId;
  document.getElementById("log-filter-cred").value = credFp;
  state.logsOffset = 0;
  switchView("sessions-logs", "logs");
}

async function inspectTrace(traceId) {
  if (!traceId) return;
  document.getElementById("trace-search-input").value = traceId;
  const box = document.getElementById("trace-result-box");
  try {
    const tr = await apiFetch(`/api/traces/${encodeURIComponent(traceId)}`);
    box.innerHTML = `
      <div class="text-xs" style="margin-bottom:8px;">
        Trace <strong>${esc(tr.trace_id)}</strong> · ${tr.span_count} Spans · ${fmtNum(tr.total_tokens)} tokens · ${fmtCost(tr.total_cost_usd)}
      </div>
      ${tr.spans
        .map(
          (sp) => `
        <div class="trace-span" onclick="openLogDrawer('${esc(sp.id)}')">
          <div style="display:flex;justify-content:space-between;">
            <div>
              <span class="badge badge-purple">${esc(sp.agent_id)}</span>
              <span class="badge badge-blue">${esc(sp.resolved_model || sp.requested_model || "-")}</span>
              <span class="mono muted">${esc(sp.span_id)}</span>
              ${sp.parent_span_id ? `<span class="text-xs muted">← parent: ${esc(sp.parent_span_id)}</span>` : `<span class="badge badge-teal">root</span>`}
            </div>
            <div class="text-xs">${sp.latency_ms}ms · ${fmtNum(sp.total_tokens || 0)} tok</div>
          </div>
        </div>
      `
        )
        .join("")}
    `;
  } catch (e) {
    box.innerHTML = `<div class="muted text-xs">未找到 Trace "${esc(traceId)}": ${esc(e.message)}</div>`;
  }
}

function updateSnippet() {
  const origin = window.location.origin;
  const agent = document.getElementById("snip-agent").value.trim() || "planner-agent";
  const session = document.getElementById("snip-session").value.trim() || "sess-demo-001";
  const trace = document.getElementById("snip-trace").value.trim() || "trace-001";
  const model = document.getElementById("snip-model").value.trim() || "gpt-4o";
  const mode = document.getElementById("snip-mode").value;

  let code = "";
  if (mode === "scoped") {
    code = `# Python OpenAI SDK (URL 隔离模式: 每个 Agent 使用独立 base_url，密钥仍直接透传)
from openai import OpenAI

client = OpenAI(
    api_key="sk-your-real-upstream-key",  # 网关不保存，直接透传给上游
    base_url="${origin}/a/${agent}/s/${session}/v1",
    default_headers={"X-Trace-Id": "${trace}"}
)

resp = client.chat.completions.create(
    model="${model}",
    messages=[{"role": "user", "content": "你好，请分析任务"}]
)
print(resp.choices[0].message.content)`;
  } else if (mode === "header") {
    code = `# curl Header 透传模式 (多 Agent 共用同一网关地址与同一 API Key)
curl ${origin}/v1/chat/completions \\
  -H "Content-Type: application/json" \\
  -H "Authorization: Bearer sk-your-real-upstream-key" \\
  -H "X-Agent-Id: ${agent}" \\
  -H "X-Session-Id: ${session}" \\
  -H "X-Trace-Id: ${trace}" \\
  -H "X-Gw-Meta-Env: production" \\
  -d '{
    "model": "${model}",
    "messages": [{"role": "user", "content": "Hello from ${agent}"}]
  }'`;
  } else {
    code = `# Anthropic 原生协议透传模式 (/passthrough/anthropic)
curl ${origin}/a/${agent}/s/${session}/passthrough/anthropic/v1/messages \\
  -H "Content-Type: application/json" \\
  -H "x-api-key: sk-ant-your-real-key" \\
  -H "anthropic-version: 2023-06-01" \\
  -H "X-Trace-Id: ${trace}" \\
  -d '{
    "model": "claude-3-5-sonnet-20241022",
    "max_tokens": 256,
    "messages": [{"role": "user", "content": "Hello Claude"}]
  }'`;
  }

  document.getElementById("snippet-code").textContent = code;
}

/* ==================== Providers & Routes ==================== */
async function loadProviders() {
  const routes = await apiFetch("/api/providers");
  state.providers = routes;
  const tbody = document.getElementById("providers-tbody");
  tbody.innerHTML = routes
    .map(
      (r) => `
      <tr>
        <td>${r.priority}</td>
        <td><strong>${esc(r.name)}</strong></td>
        <td class="mono">${esc(r.model_pattern)}</td>
        <td><span class="badge badge-gray">${esc(r.provider_type)}</span></td>
        <td class="mono">${esc(r.upstream_base_url)}</td>
        <td><span class="badge badge-teal">${esc(r.auth_mode)}</span></td>
        <td class="text-xs">
          <div>${r.input_cost_per_1m ?? "-"} / ${r.output_cost_per_1m ?? "-"}</div>
          <div class="muted">缓存: ${r.cached_input_cost_per_1m ?? "-"} / ${r.cached_output_cost_per_1m ?? "-"}</div>
        </td>
        <td>${r.enabled ? '<span class="badge badge-green">启用</span>' : '<span class="badge badge-red">禁用</span>'}</td>
        <td>
          <button class="btn btn-sm btn-secondary" onclick="openProviderModal('${esc(r.id)}')">编辑</button>
          <button class="btn btn-sm btn-danger" onclick="deleteProvider('${esc(r.id)}')">删除</button>
        </td>
      </tr>
    `
    )
    .join("");
}

function openModal(title, html) {
  document.getElementById("modal-title").textContent = title;
  document.getElementById("modal-body").innerHTML = html;
  document.getElementById("modal-backdrop").classList.remove("hidden");
}

function closeModal() {
  document.getElementById("modal-backdrop").classList.add("hidden");
}

function openAgentModal(agentId = null) {
  const existing = state.agents.find((a) => a.agent_id === agentId);
  openModal(
    existing ? `编辑 Agent: ${agentId}` : "注册新 Agent",
    `
    <form class="modal-form" onsubmit="saveAgentForm(event, ${existing ? `'${esc(agentId)}'` : "null"})">
      <label>Agent ID <input type="text" id="ag-id" value="${esc(existing?.agent_id || "")}" ${existing ? "disabled" : "required"} placeholder="例如 planner-agent" /></label>
      <label>显示名称 <input type="text" id="ag-name" value="${esc(existing?.display_name || "")}" placeholder="规划智能体" /></label>
      <label>角色 Role <input type="text" id="ag-role" value="${esc(existing?.role || "")}" placeholder="orchestrator / coder / reviewer" /></label>
      <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:8px;">
        <button type="button" class="btn btn-secondary" onclick="closeModal()">取消</button>
        <button type="submit" class="btn btn-primary">保存</button>
      </div>
    </form>
  `
  );
}

async function saveAgentForm(ev, existingId) {
  ev.preventDefault();
  const id = existingId || document.getElementById("ag-id").value.trim();
  const payload = {
    agent_id: id,
    display_name: document.getElementById("ag-name").value.trim() || null,
    role: document.getElementById("ag-role").value.trim() || null,
    description: null,
    default_tags_json: null,
  };
  if (existingId) {
    await apiFetch(`/api/agents/${encodeURIComponent(id)}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    });
  } else {
    await apiFetch("/api/agents", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }
  closeModal();
  showToast("Agent 已保存");
  loadMultiAgent();
}

function openProviderModal(routeId = null) {
  const existing = state.providers.find((p) => p.id === routeId);
  openModal(
    existing ? `编辑路由: ${existing.name}` : "新增模型路由",
    `
    <form class="modal-form" onsubmit="saveProviderForm(event, ${existing ? `'${esc(existing.id)}'` : "null"})">
      <label>路由名称 <input type="text" id="pr-name" value="${esc(existing?.name || "")}" required placeholder="local-vllm" /></label>
      <label>模型匹配 Pattern (逗号分隔，支持 *) <input type="text" id="pr-pattern" value="${esc(existing?.model_pattern || "")}" required placeholder="qwen-*,llama-*" /></label>
      <label>Provider 类型
        <select id="pr-type">
          <option value="openai_compatible" ${existing?.provider_type === "openai_compatible" ? "selected" : ""}>openai_compatible</option>
          <option value="anthropic" ${existing?.provider_type === "anthropic" ? "selected" : ""}>anthropic</option>
        </select>
      </label>
      <label>上游 Base URL <input type="text" id="pr-url" value="${esc(existing?.upstream_base_url || "https://api.openai.com")}" required /></label>
      <label>认证模式 (推荐 passthrough)
        <select id="pr-auth">
          <option value="passthrough" ${!existing || existing.auth_mode === "passthrough" ? "selected" : ""}>passthrough (零存储透传客户端密钥)</option>
          <option value="env_var" ${existing?.auth_mode === "env_var" ? "selected" : ""}>env_var (仅非严格透传模式回退环境变量)</option>
          <option value="stored_key" ${existing?.auth_mode === "stored_key" ? "selected" : ""}>stored_key (仅非严格透传模式回退存储密钥)</option>
        </select>
      </label>
      <label>环境变量名 (可选) <input type="text" id="pr-env" value="${esc(existing?.api_key_env_var || "")}" placeholder="OPENAI_API_KEY" /></label>
      <label>内置测试 API Key（可选，供「对话测试」内部调用，从不回传明文）
        <input type="password" id="pr-stored-key" placeholder="${existing?.has_stored_key ? "已存储密钥 (" + esc(existing.stored_key_hint || "****") + ")，留空保持不变" : "sk-...（留空则不保存）"}" />
      </label>
      ${
        existing?.has_stored_key
          ? `<label style="flex-direction:row;align-items:center;gap:8px;"><input type="checkbox" id="pr-clear-key" /> 清除已存储密钥</label>`
          : ""
      }
      <div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px;">
        <label>输入 $/1M <input type="number" step="0.001" id="pr-in-cost" value="${existing?.input_cost_per_1m ?? ""}" /></label>
        <label>输出 $/1M <input type="number" step="0.001" id="pr-out-cost" value="${existing?.output_cost_per_1m ?? ""}" /></label>
        <label>优先级 <input type="number" id="pr-prio" value="${existing?.priority ?? 100}" /></label>
      </div>
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;">
        <label>缓存输入 $/1M (留空默认按输入 25%) <input type="number" step="0.001" id="pr-cached-in-cost" value="${existing?.cached_input_cost_per_1m ?? ""}" /></label>
        <label>缓存输出 $/1M (留空默认按输出 25%) <input type="number" step="0.001" id="pr-cached-out-cost" value="${existing?.cached_output_cost_per_1m ?? ""}" /></label>
      </div>
      <label style="flex-direction:row;align-items:center;gap:8px;">
        <input type="checkbox" id="pr-enabled" ${!existing || existing.enabled ? "checked" : ""} /> 启用此路由
      </label>
      <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:8px;">
        <button type="button" class="btn btn-secondary" onclick="closeModal()">取消</button>
        <button type="submit" class="btn btn-primary">保存路由</button>
      </div>
    </form>
  `
  );
}

async function saveProviderForm(ev, routeId) {
  ev.preventDefault();
  const numOrNull = (id) => {
    const v = document.getElementById(id).value.trim();
    return v === "" ? null : Number(v);
  };
  const storedKeyVal = (document.getElementById("pr-stored-key")?.value || "").trim();
  const clearStoredKey = Boolean(document.getElementById("pr-clear-key")?.checked);
  const payload = {
    name: document.getElementById("pr-name").value.trim(),
    model_pattern: document.getElementById("pr-pattern").value.trim(),
    provider_type: document.getElementById("pr-type").value,
    upstream_base_url: document.getElementById("pr-url").value.trim(),
    auth_mode: document.getElementById("pr-auth").value,
    api_key_env_var: document.getElementById("pr-env").value.trim() || null,
    input_cost_per_1m: numOrNull("pr-in-cost"),
    output_cost_per_1m: numOrNull("pr-out-cost"),
    cached_input_cost_per_1m: numOrNull("pr-cached-in-cost"),
    cached_output_cost_per_1m: numOrNull("pr-cached-out-cost"),
    priority: Number(document.getElementById("pr-prio").value) || 100,
    enabled: document.getElementById("pr-enabled").checked,
  };
  if (storedKeyVal) {
    payload.api_key_value = storedKeyVal;
  } else if (routeId && clearStoredKey) {
    payload.clear_stored_key = true;
  }
  if (routeId) {
    await apiFetch(`/api/providers/${encodeURIComponent(routeId)}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    });
  } else {
    await apiFetch("/api/providers", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }
  closeModal();
  showToast("路由配置已保存");
  loadProviders();
}

function openBatchPricingModal() {
  const sampleItems = (state.providers.length
    ? state.providers.slice(0, 5).map((r) => ({
        name: r.name,
        model_pattern: r.model_pattern,
        input_cost_per_1m: r.input_cost_per_1m ?? 2.5,
        output_cost_per_1m: r.output_cost_per_1m ?? 10.0,
        cached_input_cost_per_1m: r.cached_input_cost_per_1m ?? 1.25,
        cached_output_cost_per_1m: r.cached_output_cost_per_1m ?? 2.5,
      }))
    : [
        {
          model_pattern: "gpt-*",
          input_cost_per_1m: 2.5,
          output_cost_per_1m: 10.0,
          cached_input_cost_per_1m: 1.25,
          cached_output_cost_per_1m: 2.5,
        },
      ]);

  openModal(
    "💲 动态批量更新模型单价 (POST /api/providers/pricing)",
    `
    <form class="modal-form" onsubmit="submitBatchPricing(event)">
      <div class="muted text-xs">外部 Agent 也可直接调用 <code>POST /api/providers/pricing</code> 或 <code>PATCH /api/providers/:id/pricing</code>，支持按 <code>id</code>、<code>name</code> 或 <code>model_pattern</code> 更新输入/输出/缓存输入/缓存输出价格（$/1M Tokens）。</div>
      <label>Pricing JSON Payload
        <textarea id="batch-pricing-json" rows="12" class="mono">${esc(JSON.stringify({ items: sampleItems }, null, 2))}</textarea>
      </label>
      <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:8px;">
        <button type="button" class="btn btn-secondary" onclick="closeModal()">取消</button>
        <button type="submit" class="btn btn-primary">提交更新价格</button>
      </div>
    </form>
  `
  );
}

async function submitBatchPricing(ev) {
  ev.preventDefault();
  const raw = document.getElementById("batch-pricing-json").value.trim();
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (e) {
    showToast("JSON 格式错误: " + e.message);
    return;
  }
  const res = await apiFetch("/api/providers/pricing", {
    method: "POST",
    body: JSON.stringify(parsed),
  });
  closeModal();
  const msg = `已更新 ${res.updated_count} 条路由价格` + (res.unmatched?.length ? `（未匹配: ${res.unmatched.join(", ")}）` : "");
  showToast(msg);
  loadProviders();
}

async function deleteProvider(id) {
  if (!confirm("确定删除该模型路由？")) return;
  await apiFetch(`/api/providers/${encodeURIComponent(id)}`, { method: "DELETE" });
  showToast("路由已删除");
  loadProviders();
}

/* ==================== Settings ==================== */
async function loadSettings() {
  const s = await apiFetch("/api/settings");
  document.getElementById("set-default-url").value = s.default_upstream_base_url;
  document.getElementById("set-strict-passthrough").checked = s.passthrough_strict_mode;
  document.getElementById("set-allow-dynamic").checked = s.allow_dynamic_upstream_header;
  document.getElementById("set-allowlist").value = (s.upstream_url_allowlist || []).join("\n");
  document.getElementById("set-store-req").checked = s.store_request_body;
  document.getElementById("set-store-resp").checked = s.store_response_body;
  document.getElementById("set-max-bytes").value = s.max_body_log_bytes;
  document.getElementById("set-inject-usage").checked = s.inject_stream_usage;
  document.getElementById("set-require-agent").checked = s.require_agent_id;
  document.getElementById("set-auto-start-tun").checked = Boolean(s.auto_start_tun);
  document.getElementById("set-auto-start-tun-mode").value = s.auto_start_tun_mode || "system";
  document.getElementById("set-retention-days").value = s.log_retention_days;
}

async function saveSettings(ev) {
  ev.preventDefault();
  const allowlist = document
    .getElementById("set-allowlist")
    .value.split("\n")
    .map((s) => s.trim())
    .filter(Boolean);

  const payload = {
    default_upstream_base_url: document.getElementById("set-default-url").value.trim(),
    passthrough_strict_mode: document.getElementById("set-strict-passthrough").checked,
    allow_dynamic_upstream_header: document.getElementById("set-allow-dynamic").checked,
    upstream_url_allowlist: allowlist,
    store_request_body: document.getElementById("set-store-req").checked,
    store_response_body: document.getElementById("set-store-resp").checked,
    max_body_log_bytes: Number(document.getElementById("set-max-bytes").value) || 262144,
    inject_stream_usage: document.getElementById("set-inject-usage").checked,
    require_agent_id: document.getElementById("set-require-agent").checked,
    auto_start_tun: document.getElementById("set-auto-start-tun").checked,
    auto_start_tun_mode: document.getElementById("set-auto-start-tun-mode").value || "system",
    log_retention_days: (() => {
      const raw = document.getElementById("set-retention-days").value.trim();
      const parsed = Number(raw);
      return raw === "" || Number.isNaN(parsed) ? -1 : parsed;
    })(),
  };

  await apiFetch("/api/settings", { method: "PUT", body: JSON.stringify(payload) });
  showToast("网关设置已保存");
  document.getElementById("settings-status").textContent = "已保存 " + new Date().toLocaleTimeString();
}

async function purgeOldLogs() {
  const raw = document.getElementById("set-retention-days").value.trim();
  const days = raw === "" ? -1 : Number(raw);
  if (Number.isNaN(days) || days <= 0) {
    showToast("当前保留天数为 -1（永久保留），不会删除任何记录；如需定时清理请改为正整数或使用「按时间段清理」。");
    return;
  }
  if (!confirm(`确定清理 ${days} 天前的历史日志与空会话？`)) return;
  const res = await apiFetch("/api/logs/purge", {
    method: "POST",
    body: JSON.stringify({ days }),
  });
  showToast(`已清理 ${res.purged_count} 条历史日志`);
}

function toDatetimeLocalValue(d) {
  const pad = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function openPurgeRangeModal() {
  const now = new Date();
  const oneHourAgo = new Date(now.getTime() - 60 * 60 * 1000);
  const currentAgent = (document.getElementById("log-filter-agent")?.value || "").trim();

  openModal(
    "🕒 按时间段清理调试日志",
    `
    <div class="modal-form">
      <div class="muted text-xs">选择时间范围（可选按 Agent ID 过滤）清理调试期间产生的历史日志，并自动重算或移除受影响会话。建议先点击「预览命中条数」确认。</div>
      <div class="tun-presets">
        <button type="button" class="btn btn-sm btn-secondary" onclick="applyPurgeRangePreset('15m')">最近 15 分钟</button>
        <button type="button" class="btn btn-sm btn-secondary" onclick="applyPurgeRangePreset('1h')">最近 1 小时</button>
        <button type="button" class="btn btn-sm btn-secondary" onclick="applyPurgeRangePreset('6h')">最近 6 小时</button>
        <button type="button" class="btn btn-sm btn-secondary" onclick="applyPurgeRangePreset('today')">今天全部</button>
      </div>
      <label>开始时间 (Start)
        <input type="datetime-local" id="purge-start-at" value="${toDatetimeLocalValue(oneHourAgo)}" />
      </label>
      <label>结束时间 (End，留空表示不设上限；整分钟默认包含至 :59 秒)
        <input type="datetime-local" id="purge-end-at" value="${toDatetimeLocalValue(now)}" />
      </label>
      <label>限定 Agent ID（可选，留空清理所有 Agent）
        <input type="text" id="purge-agent-id" value="${esc(currentAgent)}" placeholder="例如 antigravity / claude-code" />
      </label>
      <div id="purge-range-preview" class="muted text-xs" style="min-height:18px;"></div>
      <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:6px;">
        <button type="button" class="btn btn-secondary" onclick="closeModal()">取消</button>
        <button type="button" class="btn btn-primary" onclick="runPurgeRange(true)">🔍 预览命中条数</button>
        <button type="button" class="btn btn-danger" onclick="runPurgeRange(false)">🗑 确认删除该时间段日志</button>
      </div>
    </div>
    `
  );
}

function applyPurgeRangePreset(preset) {
  const now = new Date();
  let start;
  if (preset === "15m") start = new Date(now.getTime() - 15 * 60 * 1000);
  else if (preset === "1h") start = new Date(now.getTime() - 60 * 60 * 1000);
  else if (preset === "6h") start = new Date(now.getTime() - 6 * 60 * 60 * 1000);
  else start = new Date(now.getFullYear(), now.getMonth(), now.getDate(), 0, 0, 0);

  document.getElementById("purge-start-at").value = toDatetimeLocalValue(start);
  document.getElementById("purge-end-at").value = toDatetimeLocalValue(now);
  runPurgeRange(true);
}

async function runPurgeRange(dryRun) {
  const startRaw = (document.getElementById("purge-start-at")?.value || "").trim();
  const endRaw = (document.getElementById("purge-end-at")?.value || "").trim();
  const agentId = (document.getElementById("purge-agent-id")?.value || "").trim() || null;
  const previewEl = document.getElementById("purge-range-preview");

  if (!startRaw && !endRaw) {
    showToast("请至少填写开始时间或结束时间");
    return;
  }

  const startMs = startRaw ? new Date(startRaw).getTime() : null;
  const endMs = endRaw
    ? new Date(endRaw).getTime() + (endRaw.length === 16 ? 59_999 : 0)
    : null;

  if (startMs !== null && Number.isNaN(startMs)) {
    showToast("开始时间格式无效");
    return;
  }
  if (endMs !== null && Number.isNaN(endMs)) {
    showToast("结束时间格式无效");
    return;
  }
  if (startMs !== null && endMs !== null && startMs > endMs) {
    showToast("开始时间不能晚于结束时间");
    return;
  }

  if (!dryRun) {
    const previewRes = await apiFetch("/api/logs/purge-range", {
      method: "POST",
      body: JSON.stringify({
        start_ms: startMs,
        end_ms: endMs,
        agent_id: agentId,
        dry_run: true,
      }),
    });
    if (previewRes.deleted_count === 0) {
      previewEl.textContent = "该时间段内没有可删除的日志。";
      showToast("未命中任何日志");
      return;
    }
    if (
      !confirm(
        `即将在指定时间段内永久删除 ${previewRes.deleted_count} 条请求日志并自动重算会话统计，确定继续？`
      )
    ) {
      return;
    }
  }

  try {
    const res = await apiFetch("/api/logs/purge-range", {
      method: "POST",
      body: JSON.stringify({
        start_ms: startMs,
        end_ms: endMs,
        agent_id: agentId,
        dry_run: dryRun,
      }),
    });
    if (dryRun) {
      previewEl.innerHTML = `🔍 预览命中：<strong>${fmtNum(res.deleted_count)}</strong> 条请求日志`;
    } else {
      state.bodyCache.clear();
      closeModal();
      showToast(
        `已清理 ${res.deleted_count} 条日志（删除空会话 ${res.sessions_deleted} 个 · 重算会话 ${res.sessions_updated} 个）`
      );
      await refreshCurrentView();
    }
  } catch (e) {
    showToast("清理日志失败: " + e.message);
  }
}

/* ==================== Init & Events ==================== */
document.addEventListener("DOMContentLoaded", () => {
  initSidebarControls();

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });
  document.querySelectorAll(".subtab[data-subtab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      switchSubtab(btn.dataset.subtab);
      refreshCurrentView();
    });
  });
  document.querySelectorAll(".subtab[data-tun-subtab]").forEach((btn) => {
    btn.addEventListener("click", () => switchTunSubtab(btn.dataset.tunSubtab));
  });
  document.querySelectorAll(".subtab[data-pg-subtab]").forEach((btn) => {
    btn.addEventListener("click", () => switchPgSubtab(btn.dataset.pgSubtab));
  });
  document.querySelectorAll(".subtab[data-testing-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      switchTestingTab(btn.dataset.testingTab);
      if (state.currentView === "testing") refreshCurrentView();
    });
  });
  document.querySelectorAll(".subtab[data-prov-subtab]").forEach((btn) => {
    btn.addEventListener("click", () => switchProvSubtab(btn.dataset.provSubtab));
  });

  document.getElementById("time-window-select").addEventListener("change", (e) => {
    state.hours = Number(e.target.value) || 24;
    refreshCurrentView();
  });
  document.getElementById("refresh-now-btn").addEventListener("click", refreshCurrentView);

  // Antigravity multi-account pool controls
  document.getElementById("ag-config-form")?.addEventListener("submit", saveAntigravityConfig);
  document.getElementById("ag-sync-local-btn")?.addEventListener("click", () => syncAntigravityLocalAccounts(true));
  document.getElementById("ag-add-account-btn")?.addEventListener("click", () => openAntigravityAccountModal(null));
  document.getElementById("ag-force-rotate-btn")?.addEventListener("click", forceRotateAntigravityAccount);
  document.getElementById("ag-refresh-pool-btn")?.addEventListener("click", loadAntigravityPool);
  document.getElementById("ag-run-sim-btn")?.addEventListener("click", runAntigravitySimulation);
  document.getElementById("ag-clear-switches-btn")?.addEventListener("click", clearAntigravitySwitches);

  const toggleEl = document.getElementById("auto-refresh-toggle");
  const startTimer = () => {
    if (state.refreshTimer) clearInterval(state.refreshTimer);
    if (toggleEl.checked) {
      state.refreshTimer = setInterval(() => {
        if (state.currentView === "overview") {
          refreshCurrentView();
        } else if (state.currentView === "sessions-logs") {
          // Pause list re-rendering while the user has active multi-select checkboxes
          const selecting =
            (state.currentSubtab === "sessions" && state.selectedSessionIds.size > 0) ||
            (state.currentSubtab === "logs" && state.selectedLogIds.size > 0);
          if (!selecting) {
            refreshCurrentView();
          }
        }
      }, 5000);
    }
  };
  toggleEl.addEventListener("change", startTimer);
  startTimer();

  // Filters & Manual Session/Log Management
  document.getElementById("sess-search-btn").addEventListener("click", loadSessions);
  document.getElementById("sess-regroup-btn").addEventListener("click", regroupSessions);
  document.getElementById("sess-recalc-cost-btn").addEventListener("click", () => recalculateCosts(null));
  document.getElementById("sess-batch-delete-btn").addEventListener("click", batchDeleteSessions);
  document.getElementById("sess-select-all").addEventListener("change", (e) => {
    document.querySelectorAll(".sess-row-check").forEach((cb) => {
      cb.checked = e.target.checked;
      if (e.target.checked) state.selectedSessionIds.add(cb.value);
      else state.selectedSessionIds.delete(cb.value);
    });
    updateSessionSelectionUI();
  });
  document.getElementById("sess-reset-btn").addEventListener("click", () => {
    document.getElementById("sess-filter-q").value = "";
    document.getElementById("sess-filter-agent").value = "";
    document.getElementById("sess-filter-cred").value = "";
    loadSessions();
  });

  document.getElementById("log-search-btn").addEventListener("click", () => {
    state.logsOffset = 0;
    loadLogs();
  });
  document.getElementById("log-reset-btn").addEventListener("click", () => {
    ["log-filter-q", "log-filter-agent", "log-filter-cred", "log-filter-model"].forEach((id) => {
      document.getElementById(id).value = "";
    });
    document.getElementById("log-filter-status").value = "";
    document.getElementById("log-filter-level").value = "";
    document.getElementById("log-filter-auth").value = "";
    state.logsOffset = 0;
    loadLogs();
  });
  document.getElementById("log-export-btn").addEventListener("click", () => {
    const params = buildLogFilterParams();
    window.open(`/api/logs/export?${params.toString()}`, "_blank");
  });
  document.getElementById("log-batch-delete-btn").addEventListener("click", batchDeleteLogs);
  document.getElementById("log-select-all").addEventListener("change", (e) => {
    document.querySelectorAll(".log-row-check").forEach((cb) => {
      cb.checked = e.target.checked;
      if (e.target.checked) state.selectedLogIds.add(cb.value);
      else state.selectedLogIds.delete(cb.value);
    });
    updateLogSelectionUI();
  });
  document.getElementById("log-purge-range-btn").addEventListener("click", openPurgeRangeModal);

  // Multi-agent controls
  document.getElementById("add-agent-btn").addEventListener("click", () => openAgentModal(null));
  document.getElementById("trace-search-btn").addEventListener("click", () => {
    inspectTrace(document.getElementById("trace-search-input").value.trim());
  });
  ["snip-agent", "snip-session", "snip-trace", "snip-model", "snip-mode"].forEach((id) => {
    document.getElementById(id).addEventListener("input", updateSnippet);
    document.getElementById(id).addEventListener("change", updateSnippet);
  });

  // Providers, Model Pricing, Skills, Playground & Settings
  document.getElementById("pricing-recalc-cost-btn").addEventListener("click", () => recalculateCosts(null));
  document.getElementById("add-model-pricing-btn").addEventListener("click", () => openModelPricingModal(null));
  document.getElementById("batch-model-pricing-btn").addEventListener("click", openBatchModelPricingModal);
  document.getElementById("reset-model-pricing-btn").addEventListener("click", resetModelPricing);
  document.getElementById("pricing-filter-btn").addEventListener("click", loadModelPricing);
  document.getElementById("pricing-filter-provider").addEventListener("change", loadModelPricing);
  document.getElementById("add-provider-btn").addEventListener("click", () => openProviderModal(null));
  document.getElementById("batch-pricing-btn").addEventListener("click", openBatchPricingModal);
  document.getElementById("add-skill-btn").addEventListener("click", () => openSkillModal(null));
  document.getElementById("skill-filter-btn").addEventListener("click", loadSkills);
  document.getElementById("skill-help-btn").addEventListener("click", loadHelpDocs);
  document.getElementById("skill-upload-file-btn").addEventListener("click", () => {
    document.getElementById("skill-file-input").click();
  });
  document.getElementById("skill-file-input").addEventListener("change", (e) => {
    const file = e.target.files?.[0];
    if (file) uploadSkillFile(file);
    e.target.value = "";
  });
  document.getElementById("pg-route-select").addEventListener("change", onPlaygroundRouteChange);
  document.getElementById("pg-chat-form").addEventListener("submit", submitPlaygroundChat);
  document.getElementById("pg-api-send-btn").addEventListener("click", sendGatewayApiRequest);

  // DevTools-style Latency Profiler controls
  document.getElementById("lat-run-btn").addEventListener("click", runLatencyProbe);
  document.getElementById("lat-clear-history-btn").addEventListener("click", clearLatencyHistory);
  document.getElementById("lat-refresh-btn").addEventListener("click", loadLatencyView);
  document.getElementById("lat-route-select").addEventListener("change", onLatencyRouteChange);
  document.getElementById("lat-search-input").addEventListener("input", (e) => {
    state.latencySearch = e.target.value.trim().toLowerCase();
    renderLatencyTable();
  });
  document.querySelectorAll("[data-lat-source]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.latencySourceFilter = btn.dataset.latSource;
      document.querySelectorAll("[data-lat-source]").forEach((b) => {
        b.classList.toggle("active", b.dataset.latSource === state.latencySourceFilter);
      });
      renderLatencyTable();
    });
  });
  document.querySelectorAll("[data-lat-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.latencyInspectorTab = btn.dataset.latTab;
      document.querySelectorAll("[data-lat-tab]").forEach((b) => {
        b.classList.toggle("active", b.dataset.latTab === state.latencyInspectorTab);
      });
      renderLatencyInspector();
    });
  });
  document.getElementById("lat-copy-json-btn").addEventListener("click", () => {
    const entry = getSelectedLatencyEntry();
    if (!entry) return showToast("请先选择一条记录");
    copyTextWithToast(JSON.stringify(entry.raw, null, 2), "已复制延迟分析 JSON");
  });

  document.getElementById("settings-form").addEventListener("submit", saveSettings);
  document.getElementById("purge-logs-btn").addEventListener("click", purgeOldLogs);
  document.getElementById("settings-purge-range-btn").addEventListener("click", openPurgeRangeModal);

  // Local TUN & Routing Policies controls
  document.getElementById("tun-start-system-btn").addEventListener("click", startTunSystem);
  document.getElementById("tun-start-sandbox-btn").addEventListener("click", startTunSandbox);
  document.getElementById("tun-stop-btn").addEventListener("click", stopTunEngine);
  document.getElementById("tun-add-rule-btn").addEventListener("click", () => openTunRuleModal(null));
  document.getElementById("tun-reset-rules-btn").addEventListener("click", resetTunRules);
  document.getElementById("tun-config-form").addEventListener("submit", saveTunConfig);
  document.getElementById("sim-run-btn").addEventListener("click", () => runTunSimulation());
  document.getElementById("tun-clear-flows-btn").addEventListener("click", clearTunFlows);
  document.getElementById("tun-flow-level-filter").addEventListener("change", loadTunView);
  document.getElementById("tun-clear-pinning-btn").addEventListener("click", clearTunPinningBypasses);
  document.querySelectorAll("[data-sim-preset]").forEach((btn) => {
    btn.addEventListener("click", () => applyTunSimPreset(btn.dataset.simPreset));
  });
  document.querySelectorAll(".tun-guide-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.tunGuideTab = btn.dataset.guideTab;
      document.querySelectorAll(".tun-guide-tab").forEach((b) => {
        b.classList.toggle("active", b.dataset.guideTab === state.tunGuideTab);
      });
      renderTunGuideTab();
    });
  });

  // Drawer & Modal close
  document.getElementById("drawer-close-btn").addEventListener("click", closeDrawer);
  document.getElementById("drawer-backdrop").addEventListener("click", closeDrawer);
  document.getElementById("modal-close-btn").addEventListener("click", closeModal);

  refreshCurrentView();
});

/* ==================== Local TUN & Routing Policies ==================== */
function fmtTunActionBadge(action) {
  if (action === "capture") return `<span class="badge badge-purple">CAPTURE → LLM 网关</span>`;
  if (action === "direct_next_hop") return `<span class="badge badge-teal">DIRECT → 下一层</span>`;
  if (action === "bypass_physical") return `<span class="badge badge-amber">BYPASS → 物理网卡</span>`;
  if (action === "block_quic") return `<span class="badge badge-amber">DROP QUIC → 降级 TCP</span>`;
  return `<span class="badge badge-red">BLOCK</span>`;
}

function fmtCaptureModeBadge(mode) {
  if (mode === "base_url_first_tun_fallback") return `<span class="badge badge-blue">Base URL 优先 + TUN 兜底</span>`;
  if (mode === "tun_mitm") return `<span class="badge badge-purple">TUN + 选择性 MITM</span>`;
  return `<span class="badge badge-gray">纯 L4 透传</span>`;
}

function fmtLogLevelBadge(level) {
  const l = (level || "info").toLowerCase();
  if (l === "error") return `<span class="badge badge-red">ERROR</span>`;
  if (l === "warn" || l === "warning") return `<span class="badge badge-amber">WARN</span>`;
  if (l === "info") return `<span class="badge badge-blue">INFO</span>`;
  return `<span class="badge badge-gray">DEBUG</span>`;
}

async function loadTunView() {
  const levelFilter = document.getElementById("tun-flow-level-filter")?.value || "debug";
  const [status, rules, flows] = await Promise.all([
    apiFetch("/api/tun/status"),
    apiFetch("/api/tun/rules"),
    apiFetch(`/api/tun/flows?limit=80&level=${encodeURIComponent(levelFilter)}`),
  ]);
  state.tunStatus = status;
  state.tunRules = rules;

  // State badge & Host Preflight bar
  const badge = document.getElementById("tun-state-badge");
  if (status.state === "running_sandbox") {
    badge.className = "badge badge-green";
    badge.textContent = "沙箱运行中 (仅测试 · 零宿主机路由变更)";
  } else if (status.state === "running_system") {
    badge.className = "badge badge-purple";
    badge.textContent = "宿主机真实 Wintun 运行中 (退出自动回滚路由)";
  } else {
    badge.className = "badge badge-gray";
    badge.textContent = "已停止";
  }

  const pf = status.system_preflight;
  document.getElementById("tun-preflight-bar").innerHTML = `
    <span>宿主机预检 (${esc(pf.os)}):</span>
    ${pf.wintun_dll_found ? `<span class="badge badge-green">wintun.dll 已就绪 (${esc(pf.wintun_dll_path)})</span>` : `<span class="badge badge-amber">缺少 wintun.dll</span>`}
    ${pf.is_admin ? `<span class="badge badge-green">管理员权限 ✓</span>` : `<span class="badge badge-amber">需管理员权限启动真实 TUN</span>`}
    <span>Root CA 指纹: <code>${esc((status.hybrid_setup_guide.ca_fingerprint_sha256 || "").slice(0, 16))}...</code></span>
  `;

  // KPI cards
  const s = status.stats;
  document.getElementById("tun-kpi-grid").innerHTML = `
    <div class="kpi-card"><div class="kpi-label">处理总流量</div><div class="kpi-value">${fmtNum(s.total_flows)}</div><div class="kpi-sub">Active Outbound Tuples: ${s.active_outbound_tuples}</div></div>
    <div class="kpi-card"><div class="kpi-label">Agent 捕获 / 写日志</div><div class="kpi-value kpi-purple">${fmtNum(s.captured_flows)} / ${fmtNum(s.captured_logged_to_sqlite)}</div><div class="kpi-sub">MITM Leaf Cache: ${s.cached_mitm_leaf_certs}</div></div>
    <div class="kpi-card"><div class="kpi-label">直连下一层 (不经网关)</div><div class="kpi-value kpi-teal">${fmtNum(s.direct_next_hop_flows)}</div><div class="kpi-sub">纯 L4 透传不解密</div></div>
    <div class="kpi-card"><div class="kpi-label">防回环拦截</div><div class="kpi-value kpi-amber">${fmtNum(s.loops_prevented)}</div><div class="kpi-sub">Self-PID=${status.self_pid} · sing-box 隔离</div></div>
    <div class="kpi-card"><div class="kpi-label">QUIC 降级 / Pinning 降级</div><div class="kpi-value">${fmtNum(s.quic_downgrades)} / ${fmtNum(s.pinning_fallbacks)}</div><div class="kpi-sub">临时 Pinning Bypass: ${status.pinning_bypasses.length}</div></div>
  `;

  // Rules table
  document.getElementById("tun-rules-tbody").innerHTML = rules
    .map(
      (r) => `
      <tr>
        <td><strong>${r.priority}</strong></td>
        <td>
          <strong>${esc(r.name)}</strong>
          ${r.description ? `<div class="muted text-xs">${esc(r.description)}</div>` : ""}
        </td>
        <td>${fmtTunActionBadge(r.action)}</td>
        <td>${fmtCaptureModeBadge(r.capture_mode)}</td>
        <td>${r.agent_id ? `<code>${esc(r.agent_id)}</code>` : `<span class="muted">-</span>`}</td>
        <td><code class="text-xs">${esc(r.process_patterns)}</code></td>
        <td><code class="text-xs">${esc(r.domain_patterns)}</code></td>
        <td><span class="text-xs">${esc(r.port_patterns)} / ${esc(r.protocol.toUpperCase())}</span></td>
        <td>
          <label class="toggle-chip" style="padding:2px 6px;">
            <input type="checkbox" ${r.enabled ? "checked" : ""} onchange="toggleTunRule('${esc(r.id)}', this.checked)" />
            <span>${r.enabled ? "启用" : "停用"}</span>
          </label>
        </td>
        <td style="white-space:nowrap;">
          <button class="btn btn-sm btn-secondary" onclick="openTunRuleModal('${esc(r.id)}')">编辑</button>
          <button class="btn btn-sm btn-danger" onclick="deleteTunRule('${esc(r.id)}')">删除</button>
        </td>
      </tr>`
    )
    .join("");

  // Priority topology
  const rp = status.route_plan;
  document.getElementById("tun-priority-note").textContent = rp.priority_verification_note;
  document.getElementById("tun-topology-box").innerHTML = `
    <table class="data-table">
      <thead><tr><th>网卡</th><th>角色</th><th>IP / 网段</th><th>Metric</th><th>路由前缀</th></tr></thead>
      <tbody>
        ${status.interfaces
          .slice()
          .sort((a, b) => a.metric - b.metric)
          .map(
            (iface) => `
            <tr>
              <td><strong>${esc(iface.name)}</strong> (if=${iface.if_index})</td>
              <td>${
                iface.kind === "llm_gateway_tun"
                  ? `<span class="badge badge-purple">LLM Gateway TUN (最高优先)</span>`
                  : iface.kind === "upstream_tun" || iface.kind === "sing_box_tun"
                  ? `<span class="badge badge-blue">上游 VPN / TUN (下一层)</span>`
                  : iface.kind === "physical_nic"
                  ? `<span class="badge badge-teal">物理网卡 (防回环出口)</span>`
                  : `<span class="badge badge-gray">Loopback</span>`
              }</td>
              <td><code>${esc(iface.ipv4)}/${iface.prefix_len}</code></td>
              <td><strong>${iface.metric}</strong></td>
              <td><code class="text-xs">${esc(iface.routes.map((rt) => rt.destination_cidr).join(", "))}</code></td>
            </tr>`
          )
          .join("")}
      </tbody>
    </table>
    <div class="muted text-xs" style="margin-top:8px;">
      <strong>直连下一跳：</strong><code>${esc(rp.next_hop_for_direct.target)}</code> (${esc(rp.next_hop_for_direct.reason)})<br/>
      <strong>防回环出口：</strong><code>${esc(rp.next_hop_for_anti_loop.target)}</code>
    </div>
  `;

  // Populate config form
  const c = status.config;
  document.getElementById("tun-cfg-strategy").value = c.route_strategy;
  document.getElementById("tun-cfg-nexthop").value = c.sing_box_compat.next_hop_mode;
  document.getElementById("tun-cfg-proxy-url").value = c.sing_box_compat.upstream_proxy_url || "";
  document.getElementById("tun-cfg-ip").value = c.tun_ipv4;
  document.getElementById("tun-cfg-metric").value = c.interface_metric;
  document.getElementById("tun-cfg-mitm").checked = c.mitm.enable_selective_mitm;
  document.getElementById("tun-cfg-quic").checked = c.mitm.block_quic_for_captured;
  document.getElementById("tun-cfg-pinning").checked = c.mitm.auto_pinning_fallback;
  document.getElementById("tun-cfg-exclude-meta").checked = c.mitm.exclude_non_chat_metadata !== false;
  document.getElementById("tun-cfg-antiloop").checked = c.sing_box_compat.strict_anti_loop;

  renderTunGuideTab();

  // Flows table
  document.getElementById("tun-flows-tbody").innerHTML = flows.length
    ? flows
        .map(
          (f) => `
          <tr>
            <td class="text-xs muted">
              ${fmtLogLevelBadge(f.level)}
              <div style="margin-top:3px;">${fmtTime(f.timestamp)}</div>
            </td>
            <td><code>${esc(f.process_name)}</code>${f.pid ? `<div class="muted text-xs">PID ${f.pid}</div>` : ""}</td>
            <td><strong>${esc(f.domain || "-")}</strong><div class="muted text-xs">${esc(f.protocol.toUpperCase())} ${esc(f.dst)}</div></td>
            <td><code class="text-xs">${esc(f.l3_winning_interface)}</code></td>
            <td>${fmtTunActionBadge(f.action)}</td>
            <td>
              <div>${esc(f.matched_rule_name || "-")}</div>
              ${f.attributed_agent_id ? `<span class="badge badge-purple">agent: ${esc(f.attributed_agent_id)}</span>` : ""}
              ${f.loop_guard_triggered ? `<span class="badge badge-amber">Loop Guard</span>` : ""}
              ${f.pinning_fallback_triggered ? `<span class="badge badge-amber">Pinning Fallback</span>` : ""}
            </td>
            <td>
              <div class="text-xs">${esc(f.next_hop)}</div>
              <div class="muted text-xs" style="max-width:260px;">${esc(f.reason)}</div>
              ${f.logged_request_id ? `<span class="badge badge-green">SQLite Log: ${esc(f.logged_request_id)}</span>` : ""}
            </td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="7" class="muted" style="text-align:center;">当前等级筛选下暂无流量记录</td></tr>`;
}

function renderTunGuideTab() {
  const st = state.tunStatus;
  if (!st) return;
  const codeEl = document.getElementById("tun-guide-code");
  const pinBox = document.getElementById("tun-pinning-box");

  if (state.tunGuideTab === "pinning") {
    codeEl.classList.add("hidden");
    pinBox.classList.remove("hidden");
    const list = st.pinning_bypasses || [];
    document.getElementById("tun-pinning-list").innerHTML = list.length
      ? list
          .map(
            (p) => `
          <div class="endpoint-row" style="justify-content:space-between;">
            <div>
              <strong>${esc(p.process_name)}</strong> → <code>${esc(p.sni)}</code>
              <div class="muted text-xs">${esc(p.reason)} (命中 ${p.hit_count} 次，过期 ${fmtTime(p.expires_at)})</div>
            </div>
            <span class="badge badge-amber">L4 Bypass</span>
          </div>`
          )
          .join("")
      : `<div class="muted text-xs">当前无证书固定降级条目（可使用模拟器「Cert Pinning 自动降级」预设验证）。</div>`;
  } else if (state.tunGuideTab === "singbox") {
    pinBox.classList.add("hidden");
    codeEl.classList.remove("hidden");
    codeEl.textContent = st.route_plan.sing_box_recommended_snippet;
  } else {
    pinBox.classList.add("hidden");
    codeEl.classList.remove("hidden");
    codeEl.textContent =
      st.hybrid_setup_guide.powershell_snippet +
      "\n\n# 安装本地 Root CA 到当前用户根证书库 (仅 System TUN MITM 时需要)\n" +
      st.hybrid_setup_guide.windows_root_store_cmd;
  }
}

async function startTunSystem() {
  const isAdmin = Boolean(state.tunStatus?.system_preflight?.is_admin);
  if (!isAdmin) {
    if (
      !confirm(
        "当前网关未以管理员权限运行。\n点击「确定」将触发 Windows UAC 提权窗口，以管理员身份重启网关并自动开启宿主机真实 TUN（旧非特权进程会自动移交端口）。\n\n是否触发 Windows UAC 提权？"
      )
    ) {
      return;
    }
    try {
      const res = await apiFetch("/api/tun/elevate", { method: "POST" });
      showToast(res.message || "已触发 Windows UAC 提权，正在重启...");
      if (res.elevated_launched) {
        setTimeout(() => {
          loadTunView().catch(() => {});
        }, 3000);
      }
    } catch (err) {
      showToast("Windows UAC 提权失败: " + err.message);
    }
    return;
  }

  if (
    !confirm(
      "即将在宿主机创建真实 Wintun 虚拟网卡 (llm-gw-tun) 并安装高优先级 /2 路由（停止或 Ctrl+C 退出时自动回滚）。\n请确认已准备 wintun.dll 并以管理员权限运行。\n\n继续启动宿主机真实 TUN？"
    )
  ) {
    return;
  }
  try {
    await apiFetch("/api/tun/start", {
      method: "POST",
      body: JSON.stringify({ mode: "system", confirm_host_route_change: true }),
    });
    showToast("宿主机真实 Wintun 虚拟网卡已启动并接管路由");
    await loadTunView();
  } catch (err) {
    showToast("启动宿主机 TUN 失败: " + err.message);
  }
}

async function startTunSandbox() {
  await apiFetch("/api/tun/start", {
    method: "POST",
    body: JSON.stringify({ mode: "sandbox", confirm_host_route_change: false }),
  });
  showToast("已启动隔离沙箱 TUN 引擎（宿主机路由未改变）");
  await loadTunView();
}

async function stopTunEngine() {
  await apiFetch("/api/tun/stop", { method: "POST" });
  showToast("TUN 引擎已停止");
  await loadTunView();
}

async function saveTunConfig(e) {
  e.preventDefault();
  if (!state.tunStatus) return;
  const cfg = JSON.parse(JSON.stringify(state.tunStatus.config));
  cfg.route_strategy = document.getElementById("tun-cfg-strategy").value;
  cfg.sing_box_compat.next_hop_mode = document.getElementById("tun-cfg-nexthop").value;
  cfg.sing_box_compat.upstream_proxy_url =
    document.getElementById("tun-cfg-proxy-url").value.trim() || null;
  cfg.tun_ipv4 = document.getElementById("tun-cfg-ip").value.trim() || "172.29.0.1";
  cfg.interface_metric = Number(document.getElementById("tun-cfg-metric").value) || 1;
  cfg.mitm.enable_selective_mitm = document.getElementById("tun-cfg-mitm").checked;
  cfg.mitm.block_quic_for_captured = document.getElementById("tun-cfg-quic").checked;
  cfg.mitm.auto_pinning_fallback = document.getElementById("tun-cfg-pinning").checked;
  cfg.mitm.exclude_non_chat_metadata = document.getElementById("tun-cfg-exclude-meta").checked;
  cfg.sing_box_compat.strict_anti_loop = document.getElementById("tun-cfg-antiloop").checked;

  await apiFetch("/api/tun/config", { method: "PUT", body: JSON.stringify(cfg) });
  showToast("TUN 路由与防回环配置已保存");
  await loadTunView();
}

async function toggleTunRule(id, enabled) {
  await apiFetch(`/api/tun/rules/${encodeURIComponent(id)}`, {
    method: "PUT",
    body: JSON.stringify({ enabled }),
  });
  showToast(enabled ? "规则已启用" : "规则已停用");
  await loadTunView();
}

async function deleteTunRule(id) {
  if (!confirm("确定删除这条 TUN 路由策略？")) return;
  await apiFetch(`/api/tun/rules/${encodeURIComponent(id)}`, { method: "DELETE" });
  showToast("策略已删除");
  await loadTunView();
}

async function resetTunRules() {
  if (!confirm("确定重置为默认 TUN 路由策略（Antigravity / Claude Code / Codex + 其余直连下一层）？")) return;
  await apiFetch("/api/tun/rules/reset-defaults", { method: "POST" });
  showToast("已重置默认 TUN 路由策略");
  await loadTunView();
}

function openTunRuleModal(ruleId) {
  const existing = ruleId ? state.tunRules.find((r) => r.id === ruleId) : null;
  document.getElementById("modal-title").textContent = existing ? "编辑 TUN 路由策略" : "新增 TUN 路由策略";
  document.getElementById("modal-body").innerHTML = `
    <form id="tun-rule-form" class="settings-form">
      <div class="form-row"><label>策略名称</label><input id="tr-name" required value="${esc(existing?.name || "")}" placeholder="如 Antigravity / Custom Agent" /></div>
      <div class="form-row"><label>优先级 (越小越优先)</label><input id="tr-priority" type="number" required value="${existing ? existing.priority : 35}" /></div>
      <div class="form-row"><label>路由动作</label>
        <select id="tr-action">
          <option value="capture" ${existing?.action === "capture" || !existing ? "selected" : ""}>capture (捕获进入 LLM 网关并记录日志)</option>
          <option value="direct_next_hop" ${existing?.action === "direct_next_hop" ? "selected" : ""}>direct_next_hop (直连下一层 VPN TUN / 物理网卡)</option>
          <option value="bypass_physical" ${existing?.action === "bypass_physical" ? "selected" : ""}>bypass_physical (强制直出物理网卡防回环)</option>
          <option value="block" ${existing?.action === "block" ? "selected" : ""}>block (拦截)</option>
        </select>
      </div>
      <div class="form-row"><label>捕获模式 (方案 2)</label>
        <select id="tr-capture-mode">
          <option value="base_url_first_tun_fallback" ${existing?.capture_mode === "base_url_first_tun_fallback" ? "selected" : ""}>base_url_first_tun_fallback (Base URL 优先 + TUN 兜底)</option>
          <option value="tun_mitm" ${existing?.capture_mode === "tun_mitm" || !existing ? "selected" : ""}>tun_mitm (TUN + 选择性 TLS MITM)</option>
          <option value="l4_passthrough" ${existing?.capture_mode === "l4_passthrough" ? "selected" : ""}>l4_passthrough (纯 L4 透传不解密)</option>
        </select>
      </div>
      <div class="form-row"><label>归因 Agent ID</label><input id="tr-agent" value="${esc(existing?.agent_id || "")}" placeholder="如 antigravity / claude-code / codex" /></div>
      <div class="form-row"><label>进程匹配 (逗号分隔通配符)</label><input id="tr-proc" required value="${esc(existing?.process_patterns || "*")}" placeholder="如 claude*,claude-code*" /></div>
      <div class="form-row"><label>域名 / SNI 匹配</label><input id="tr-domain" required value="${esc(existing?.domain_patterns || "*")}" placeholder="如 api.anthropic.com,*.openai.com" /></div>
      <div class="form-row"><label>目标端口 / 协议</label>
        <div style="display:flex; gap:8px;">
          <input id="tr-ports" style="flex:2;" value="${esc(existing?.port_patterns || "80,443,4000,8080")}" />
          <select id="tr-proto" style="flex:1;">
            <option value="any" ${existing?.protocol === "any" || !existing ? "selected" : ""}>ANY</option>
            <option value="tcp" ${existing?.protocol === "tcp" ? "selected" : ""}>TCP</option>
            <option value="udp" ${existing?.protocol === "udp" ? "selected" : ""}>UDP</option>
          </select>
        </div>
      </div>
      <div class="form-row"><label>说明</label><input id="tr-desc" value="${esc(existing?.description || "")}" /></div>
      <div class="form-actions">
        <button type="submit" class="btn btn-primary">💾 保存策略</button>
      </div>
    </form>
  `;
  document.getElementById("modal-backdrop").classList.remove("hidden");

  document.getElementById("tun-rule-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const payload = {
      name: document.getElementById("tr-name").value.trim(),
      priority: Number(document.getElementById("tr-priority").value) || 100,
      enabled: existing ? existing.enabled : true,
      action: document.getElementById("tr-action").value,
      capture_mode: document.getElementById("tr-capture-mode").value,
      agent_id: document.getElementById("tr-agent").value.trim() || null,
      process_patterns: document.getElementById("tr-proc").value.trim() || "*",
      domain_patterns: document.getElementById("tr-domain").value.trim() || "*",
      cidr_patterns: "*",
      port_patterns: document.getElementById("tr-ports").value.trim() || "*",
      protocol: document.getElementById("tr-proto").value,
      description: document.getElementById("tr-desc").value.trim() || null,
    };
    if (existing) {
      await apiFetch(`/api/tun/rules/${encodeURIComponent(existing.id)}`, {
        method: "PUT",
        body: JSON.stringify(payload),
      });
    } else {
      await apiFetch("/api/tun/rules", { method: "POST", body: JSON.stringify(payload) });
    }
    closeModal();
    showToast("TUN 路由策略已保存");
    await loadTunView();
  });
}

function applyTunSimPreset(preset) {
  const map = {
    antigravity: { process: "antigravity.exe", domain: "cloudcode-pa.googleapis.com", ip: "142.250.190.10", port: 443, proto: "tcp", via_base_url: false, pinning: null, log: true },
    "claude-base": { process: "claude.exe", domain: "api.anthropic.com", ip: "160.79.104.10", port: 443, proto: "tcp", via_base_url: true, pinning: null, log: true },
    "claude-tun": { process: "claude.exe", domain: "api.anthropic.com", ip: "160.79.104.10", port: 443, proto: "tcp", via_base_url: false, pinning: null, log: true },
    "codex-tun": { process: "codex.exe", domain: "api.openai.com", ip: "104.18.32.47", port: 443, proto: "tcp", via_base_url: false, pinning: null, log: true },
    quic: { process: "antigravity.exe", domain: "cloudcode-pa.googleapis.com", ip: "142.250.190.10", port: 443, proto: "udp", via_base_url: false, pinning: null, log: false },
    pinning: { process: "antigravity.exe", domain: "pinned-cloudcode.googleapis.com", ip: "142.250.190.99", port: 443, proto: "tcp", via_base_url: false, pinning: 48, log: false },
    chrome: { process: "chrome.exe", domain: "github.com", ip: "140.82.121.4", port: 443, proto: "tcp", via_base_url: false, pinning: null, log: false },
    "singbox-loop": { process: "sing-box.exe", domain: "proxy-node.example.com", ip: "203.0.113.55", port: 443, proto: "tcp", via_base_url: false, pinning: null, log: false },
  };
  const p = map[preset];
  if (!p) return;
  document.getElementById("sim-process").value = p.process;
  document.getElementById("sim-domain").value = p.domain;
  document.getElementById("sim-dst-ip").value = p.ip;
  document.getElementById("sim-dst-port").value = p.port;
  document.getElementById("sim-protocol").value = p.proto;
  document.getElementById("sim-record-log").checked = p.log;
  runTunSimulation({ via_base_url: p.via_base_url, simulate_tls_pinning_alert: p.pinning });
}

async function runTunSimulation(extra = {}) {
  const payload = {
    process_name: document.getElementById("sim-process").value.trim() || "unknown.exe",
    domain: document.getElementById("sim-domain").value.trim() || null,
    dst_ip: document.getElementById("sim-dst-ip").value.trim() || "104.18.32.47",
    dst_port: Number(document.getElementById("sim-dst-port").value) || 443,
    protocol: document.getElementById("sim-protocol").value || "tcp",
    via_base_url: Boolean(extra.via_base_url),
    simulate_tls_pinning_alert: extra.simulate_tls_pinning_alert ?? null,
    record_sample_log: document.getElementById("sim-record-log").checked,
  };
  const res = await apiFetch("/api/tun/simulate", {
    method: "POST",
    body: JSON.stringify(payload),
  });
  const ev = res.event;
  document.getElementById("sim-result-box").innerHTML = `
    <div style="display:flex; gap:10px; align-items:center; flex-wrap:wrap;">
      ${fmtTunActionBadge(ev.action)}
      ${fmtCaptureModeBadge(ev.capture_mode)}
      <span>L3 命中网卡: <code>${esc(ev.l3_winning_interface)}</code></span>
      ${ev.attributed_agent_id ? `<span class="badge badge-purple">Agent: ${esc(ev.attributed_agent_id)}</span>` : ""}
      ${ev.logged_request_id ? `<span class="badge badge-green">已写入 SQLite 日志: ${esc(ev.logged_request_id)}</span>` : ""}
      ${res.minted_leaf_sni ? `<span class="badge badge-blue">MITM 动态签发证书 SNI: ${esc(res.minted_leaf_sni)}</span>` : ""}
    </div>
    <div style="margin-top:6px;">${esc(ev.reason)}</div>
    <div class="hop-chain">
      ${ev.hop_path.map((h) => `<span class="hop-node">${esc(h)}</span>`).join(`<span class="hop-arrow">→</span>`)}
    </div>
  `;
  await loadTunView();
}

async function clearTunFlows() {
  await apiFetch("/api/tun/flows", { method: "DELETE" });
  showToast("已清空沙箱流量审计记录");
  await loadTunView();
}

async function clearTunPinningBypasses() {
  await apiFetch("/api/tun/pinning-bypasses", { method: "DELETE" });
  showToast("已清空 Cert Pinning 临时降级列表");
  await loadTunView();
}


/* ==================== Skills Mounting & /help Docs ==================== */
async function loadSkills() {
  const agent = (document.getElementById("skill-filter-agent")?.value || "").trim();
  const qs = agent ? `?agent_id=${encodeURIComponent(agent)}` : "";
  const list = await apiFetch(`/api/skills${qs}`);
  state.skills = Array.isArray(list) ? list : [];

  const box = document.getElementById("skills-list-box");
  if (!box) return;
  if (!state.skills.length) {
    box.innerHTML = `<div class="muted text-xs" style="padding:14px;">暂无已注册的 Skill。点击右上角「+ 新建 / 编辑 Skill」、「📤 上传 SKILL.md 文件」，或由外部工具调用 <code>POST /api/skills/upload</code> 创建。</div>`;
    return;
  }

  box.innerHTML = state.skills
    .map((sk) => {
      const agents = Array.isArray(sk.mounted_agents) ? sk.mounted_agents : [];
      const agentBadges = agents.length
        ? agents.map((a) => `<span class="badge badge-purple">${esc(a === "*" ? "* (全部 Agent)" : a)}</span>`).join(" ")
        : `<span class="badge badge-gray">未挂载 Agent</span>`;
      const tagBadges = (sk.tags || []).map((t) => `<span class="badge badge-gray">#${esc(t)}</span>`).join(" ");
      return `
        <div class="skill-card">
          <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px;flex-wrap:wrap;">
            <div>
              <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                <strong>${esc(sk.name)}</strong>
                <span class="badge badge-blue">v${esc(sk.version || "1.0.0")}</span>
                ${sk.enabled ? '<span class="badge badge-green">已启用</span>' : '<span class="badge badge-red">已禁用</span>'}
                ${sk.inject_into_proxy ? '<span class="badge badge-teal">自动注入代理</span>' : '<span class="badge badge-gray">仅存储不注入</span>'}
                ${tagBadges}
              </div>
              <div class="muted text-xs" style="margin-top:4px;">${esc(sk.description || "无描述")}</div>
              <div style="margin-top:6px;display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
                <span class="muted text-xs">已挂载 Agent:</span>
                ${agentBadges}
              </div>
            </div>
            <div style="display:flex;gap:6px;flex-wrap:wrap;">
              <button type="button" class="btn btn-sm btn-primary" onclick="openMountSkillModal('${esc(sk.id)}')">🔗 挂载 Agent</button>
              <button type="button" class="btn btn-sm btn-secondary" onclick="openSkillModal('${esc(sk.id)}')">编辑</button>
              <button type="button" class="btn btn-sm btn-secondary" onclick="toggleSkillFlag('${esc(sk.id)}', 'inject_into_proxy', ${!sk.inject_into_proxy})">${sk.inject_into_proxy ? "关闭代理注入" : "开启代理注入"}</button>
              <button type="button" class="btn btn-sm btn-secondary" onclick="toggleSkillFlag('${esc(sk.id)}', 'enabled', ${!sk.enabled})">${sk.enabled ? "禁用" : "启用"}</button>
              <button type="button" class="btn btn-sm btn-danger" onclick="deleteSkill('${esc(sk.id)}')">删除</button>
            </div>
          </div>
          <pre class="skill-content-preview">${esc(sk.content)}</pre>
        </div>
      `;
    })
    .join("");
}

function openSkillModal(skillId = null) {
  const existing = state.skills.find((s) => s.id === skillId);
  const mountedStr = (existing?.mounted_agents || []).join(", ");
  const tagsStr = (existing?.tags || []).join(", ");
  openModal(
    existing ? `编辑 Skill: ${existing.name}` : "新建 / 更新可复用 Skill",
    `
    <form class="modal-form" onsubmit="saveSkillForm(event, ${existing ? `'${esc(existing.id)}'` : "null"})">
      <label>Skill 名称（唯一标识，同名会更新）
        <input type="text" id="sk-name" value="${esc(existing?.name || "")}" required placeholder="例如 rust-code-reviewer" />
      </label>
      <div style="display:grid;grid-template-columns:2fr 1fr;gap:8px;">
        <label>描述 Description
          <input type="text" id="sk-desc" value="${esc(existing?.description || "")}" placeholder="简洁说明该 Skill 适用场景" />
        </label>
        <label>版本号
          <input type="text" id="sk-version" value="${esc(existing?.version || "1.0.0")}" />
        </label>
      </div>
      <label>挂载 Agent IDs（逗号分隔；填 <code>*</code> 表示对所有 Agent 生效）
        <input type="text" id="sk-agents" value="${esc(mountedStr)}" placeholder="antigravity, claude-code, *" />
      </label>
      <label>标签 Tags（逗号分隔，可选）
        <input type="text" id="sk-tags" value="${esc(tagsStr)}" placeholder="rust, security, review" />
      </label>
      <label>Skill 正文 / 指令内容（Markdown）
        <textarea id="sk-content" rows="9" required class="mono" placeholder="输入可复用的提示词 / SKILL.md 正文...">${esc(existing?.content || "")}</textarea>
      </label>
      <div style="display:flex;gap:16px;flex-wrap:wrap;">
        <label style="flex-direction:row;align-items:center;gap:6px;">
          <input type="checkbox" id="sk-enabled" ${!existing || existing.enabled ? "checked" : ""} /> 启用此 Skill
        </label>
        <label style="flex-direction:row;align-items:center;gap:6px;">
          <input type="checkbox" id="sk-inject" ${!existing || existing.inject_into_proxy ? "checked" : ""} /> 在匹配的代理请求中自动注入上下文
        </label>
      </div>
      <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:8px;">
        <button type="button" class="btn btn-secondary" onclick="closeModal()">取消</button>
        <button type="submit" class="btn btn-primary">保存 Skill</button>
      </div>
    </form>
  `
  );
}

async function saveSkillForm(ev, skillId) {
  ev.preventDefault();
  const splitCsv = (val) =>
    val
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
  const payload = {
    name: document.getElementById("sk-name").value.trim(),
    description: document.getElementById("sk-desc").value.trim() || null,
    version: document.getElementById("sk-version").value.trim() || "1.0.0",
    mounted_agents: splitCsv(document.getElementById("sk-agents").value),
    tags: splitCsv(document.getElementById("sk-tags").value),
    content: document.getElementById("sk-content").value,
    enabled: document.getElementById("sk-enabled").checked,
    inject_into_proxy: document.getElementById("sk-inject").checked,
  };
  if (skillId) {
    await apiFetch(`/api/skills/${encodeURIComponent(skillId)}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    });
  } else {
    await apiFetch("/api/skills", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }
  closeModal();
  showToast("Skill 已保存");
  loadSkills();
}

async function uploadSkillFile(file) {
  try {
    const text = await file.text();
    const isJson = file.name.toLowerCase().endsWith(".json");
    const hasFrontmatterName = /^---\s*\r?\n[\s\S]*?\r?\nname\s*:/i.test(text);
    const baseName = file.name.replace(/\.(md|txt|json)$/i, "") || "uploaded-skill";
    const qs = !isJson && !hasFrontmatterName ? `?name=${encodeURIComponent(baseName)}` : "";

    const resp = await fetch(`/api/skills/upload${qs}`, {
      method: "POST",
      headers: {
        "Content-Type": isJson ? "application/json" : "text/markdown; charset=utf-8",
      },
      body: text,
    });
    if (!resp.ok) {
      const errText = await resp.text();
      throw new Error(errText || `HTTP ${resp.status}`);
    }
    const saved = await resp.json();
    showToast(`已上传 Skill: ${saved.name}`);
    loadSkills();
  } catch (e) {
    showToast("上传 Skill 失败: " + e.message);
  }
}

function openMountSkillModal(skillId) {
  const existing = state.skills.find((s) => s.id === skillId);
  if (!existing) return;
  openModal(
    `🔗 挂载 Agent · ${existing.name}`,
    `
    <form class="modal-form" onsubmit="submitMountSkill(event, '${esc(existing.id)}')">
      <div class="muted text-xs">当前已挂载: <code>${esc((existing.mounted_agents || []).join(", ") || "无")}</code></div>
      <label>目标 Agent IDs（逗号分隔，支持 <code>*</code> 通配所有 Agent）
        <input type="text" id="mount-agent-ids" value="${esc((existing.mounted_agents || []).join(", "))}" placeholder="antigravity, claude-code, playground-tester" required />
      </label>
      <label>挂载操作模式
        <select id="mount-mode">
          <option value="replace">replace — 替换全部挂载列表</option>
          <option value="add">add — 追加到已有挂载列表</option>
          <option value="remove">remove — 从已有挂载列表中移除</option>
        </select>
      </label>
      <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:8px;">
        <button type="button" class="btn btn-secondary" onclick="closeModal()">取消</button>
        <button type="submit" class="btn btn-primary">确认挂载</button>
      </div>
    </form>
  `
  );
}

async function submitMountSkill(ev, skillId) {
  ev.preventDefault();
  const agentIds = document
    .getElementById("mount-agent-ids")
    .value.split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const mode = document.getElementById("mount-mode").value || "replace";
  await apiFetch(`/api/skills/${encodeURIComponent(skillId)}/mount`, {
    method: "POST",
    body: JSON.stringify({ agent_ids: agentIds, mode }),
  });
  closeModal();
  showToast("Agent 挂载配置已更新");
  loadSkills();
}

async function toggleSkillFlag(skillId, field, nextVal) {
  const existing = state.skills.find((s) => s.id === skillId);
  if (!existing) return;
  const payload = {
    name: existing.name,
    description: existing.description,
    content: existing.content,
    version: existing.version,
    tags: existing.tags,
    mounted_agents: existing.mounted_agents,
    enabled: field === "enabled" ? nextVal : existing.enabled,
    inject_into_proxy: field === "inject_into_proxy" ? nextVal : existing.inject_into_proxy,
  };
  await apiFetch(`/api/skills/${encodeURIComponent(skillId)}`, {
    method: "PUT",
    body: JSON.stringify(payload),
  });
  showToast("Skill 状态已更新");
  loadSkills();
}

async function deleteSkill(skillId) {
  if (!confirm("确定永久删除该 Skill？")) return;
  await apiFetch(`/api/skills/${encodeURIComponent(skillId)}`, { method: "DELETE" });
  showToast("Skill 已删除");
  loadSkills();
}

async function loadHelpDocs() {
  try {
    const resp = await fetch("/help");
    const md = await resp.text();
    const card = document.getElementById("skill-help-card");
    const pre = document.getElementById("skill-help-content");
    if (pre) pre.textContent = md;
    if (card) card.classList.remove("hidden");
  } catch (e) {
    showToast("加载 /help 文档失败: " + e.message);
  }
}

/* ==================== Internal Credential Playground & Gateway API ==================== */
async function loadPlayground() {
  const routes = await apiFetch("/api/providers");
  state.providers = Array.isArray(routes) ? routes : [];

  const select = document.getElementById("pg-route-select");
  if (!select) return;
  const prevVal = select.value;
  const routeOptions = state.providers
    .map((r) => {
      const credLabel = r.has_stored_key
        ? `Stored Key: ${r.stored_key_hint || "****"}`
        : r.api_key_env_var
          ? `Env: ${r.api_key_env_var}`
          : r.auth_mode;
      return `<option value="${esc(r.id)}">${esc(r.name)} (${esc(r.model_pattern)} · ${esc(r.provider_type)} · [${esc(credLabel)}])</option>`;
    })
    .join("");
  select.innerHTML = `${routeOptions}<option value="">自动按 Model 匹配路由</option>`;
  if (prevVal && [...select.options].some((o) => o.value === prevVal)) {
    select.value = prevVal;
  }
  onPlaygroundRouteChange();
}

function onPlaygroundRouteChange() {
  const routeId = document.getElementById("pg-route-select")?.value;
  const route = state.providers.find((r) => r.id === routeId);
  const modelEl = document.getElementById("pg-model");
  if (!route || !modelEl) return;
  const firstPat = (route.model_pattern || "").split(",")[0].trim();
  if (!firstPat) return;
  if (firstPat.includes("gpt-4o")) modelEl.value = "gpt-4o";
  else if (firstPat.includes("gpt-")) modelEl.value = "gpt-4o-mini";
  else if (firstPat.includes("claude")) modelEl.value = "claude-3-7-sonnet-latest";
  else if (firstPat.includes("deepseek")) modelEl.value = "deepseek-chat";
  else if (firstPat.includes("gemini")) modelEl.value = "gemini-2.5-pro";
  else if (!firstPat.includes("*")) modelEl.value = firstPat;
}

async function submitPlaygroundChat(ev) {
  ev.preventDefault();
  const btn = document.getElementById("pg-send-btn");
  const resultEl = document.getElementById("pg-chat-result");
  const payload = {
    route_id: document.getElementById("pg-route-select").value || null,
    model: document.getElementById("pg-model").value.trim(),
    agent_id: document.getElementById("pg-agent").value.trim() || "playground-tester",
    system_prompt: document.getElementById("pg-system").value.trim() || null,
    prompt: document.getElementById("pg-prompt").value,
    inject_skills: document.getElementById("pg-inject-skills").checked,
    api_key_override: document.getElementById("pg-key-override").value.trim() || null,
  };

  if (btn) {
    btn.disabled = true;
    btn.textContent = "请求中...";
  }
  try {
    const res = await apiFetch("/api/playground/chat", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    const okBadge = res.status_code >= 200 && res.status_code < 300 ? "badge-green" : "badge-red";
    const usage = res.usage || {};
    resultEl.innerHTML = `
      <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:10px;">
        <span class="badge ${okBadge}">HTTP ${res.status_code}</span>
        <span class="badge badge-blue">${esc(res.provider_name)} (${esc(res.provider_type)})</span>
        <span class="badge badge-teal">凭证来源: ${esc(res.credential_source)}</span>
        <span class="badge badge-gray">${res.latency_ms}ms</span>
        ${
          res.request_id
            ? `<a href="#" style="color:var(--accent);font-size:12px;" onclick="event.preventDefault(); openLogDrawer('${esc(res.request_id)}')">查看关联请求日志 →</a>`
            : ""
        }
      </div>
      ${renderCollapsibleBubble("chat-assistant", `回复 (${res.model})`, res.assistant_reply || "(无文本回复，请展开下方原始 JSON)", false)}
      <div class="meta-kv-grid" style="margin-top:10px;">
        <div class="meta-kv"><div class="k">Tokens (In / Out / Total)</div><div class="v">${usage.prompt_tokens ?? "-"} / ${usage.completion_tokens ?? "-"} / ${usage.total_tokens ?? "-"}</div></div>
        <div class="meta-kv"><div class="k">缓存 Tokens (CachedIn / CachedOut)</div><div class="v">${usage.cached_tokens ?? "-"} / ${usage.cached_output_tokens ?? "-"}</div></div>
      </div>
      <h4 style="margin:10px 0 6px;">原始响应 JSON</h4>
      <div id="pg-raw-json-tree"></div>
    `;
    mountJsonTree(document.getElementById("pg-raw-json-tree"), JSON.stringify(res.raw_response || {}));
  } catch (e) {
    resultEl.innerHTML = `<div class="chat-bubble chat-error"><strong>调用失败:</strong> ${esc(e.message)}</div>`;
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = "发送测试对话";
    }
  }
}

function applyGatewayApiPreset(preset) {
  const methodEl = document.getElementById("pg-api-method");
  const pathEl = document.getElementById("pg-api-path");
  const bodyEl = document.getElementById("pg-api-body");
  if (!methodEl || !pathEl || !bodyEl) return;

  const presets = {
    health: { method: "GET", path: "/api/health", body: "" },
    help: { method: "GET", path: "/help?format=json", body: "" },
    skills: { method: "GET", path: "/api/skills", body: "" },
    providers: { method: "GET", path: "/api/providers", body: "" },
    pricing: {
      method: "POST",
      path: "/api/pricing",
      body: JSON.stringify(
        {
          items: [
            {
              provider: "openai",
              model_pattern: "gpt-4o-mini*",
              input_cost_per_1m: 0.15,
              output_cost_per_1m: 0.6,
              cached_input_cost_per_1m: 0.075,
              cached_output_cost_per_1m: 0.15,
              priority: 25,
            },
          ],
        },
        null,
        2
      ),
    },
    tun: { method: "GET", path: "/api/tun/status", body: "" },
  };
  const p = presets[preset];
  if (!p) return;
  methodEl.value = p.method;
  pathEl.value = p.path;
  bodyEl.value = p.body;
}

async function sendGatewayApiRequest() {
  const method = (document.getElementById("pg-api-method")?.value || "GET").toUpperCase();
  const path = (document.getElementById("pg-api-path")?.value || "/api/health").trim();
  const rawBody = (document.getElementById("pg-api-body")?.value || "").trim();
  const statusEl = document.getElementById("pg-api-status");
  const resultEl = document.getElementById("pg-api-result");

  const opts = { method, headers: {} };
  if (method !== "GET" && method !== "DELETE" && rawBody) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = rawBody;
  }

  try {
    const started = performance.now();
    const resp = await fetch(path, opts);
    const elapsed = Math.round(performance.now() - started);
    const text = await resp.text();

    if (statusEl) {
      statusEl.className = `badge ${resp.ok ? "badge-green" : "badge-red"}`;
      statusEl.textContent = `HTTP ${resp.status} · ${elapsed}ms`;
    }
    try {
      JSON.parse(text);
      resultEl.innerHTML = `<div id="pg-api-json-tree"></div>`;
      mountJsonTree(document.getElementById("pg-api-json-tree"), text);
    } catch (_) {
      resultEl.innerHTML = `<pre class="code-block" style="max-height:460px;overflow:auto;white-space:pre-wrap;">${esc(text)}</pre>`;
    }
  } catch (e) {
    if (statusEl) {
      statusEl.className = "badge badge-red";
      statusEl.textContent = "请求异常";
    }
    resultEl.innerHTML = `<div class="chat-bubble chat-error"><strong>请求异常:</strong> ${esc(e.message)}</div>`;
  }
}


/* ==================== Granular Provider × Model Pricing ==================== */
async function loadModelPricing() {
  const params = new URLSearchParams();
  const provider = (document.getElementById("pricing-filter-provider")?.value || "").trim();
  const q = (document.getElementById("pricing-filter-q")?.value || "").trim();
  if (provider) params.set("provider", provider);
  if (q) params.set("q", q);

  const list = await apiFetch(`/api/pricing?${params.toString()}`);
  state.modelPricing = Array.isArray(list) ? list : [];

  const tbody = document.getElementById("model-pricing-tbody");
  if (!tbody) return;
  if (!state.modelPricing.length) {
    tbody.innerHTML = `<tr><td colspan="10" class="muted">暂无匹配的模型定价规则</td></tr>`;
    return;
  }

  tbody.innerHTML = state.modelPricing
    .map(
      (p) => `
      <tr>
        <td><span class="badge badge-purple">${esc(p.provider)}</span></td>
        <td class="mono"><strong>${esc(p.model_pattern)}</strong></td>
        <td>${p.priority}</td>
        <td class="mono">${p.input_cost_per_1m}</td>
        <td class="mono">${p.output_cost_per_1m}</td>
        <td class="mono muted">${p.cached_input_cost_per_1m ?? "按输入 25%"}</td>
        <td class="mono muted">${p.cached_output_cost_per_1m ?? "按输出 25%"}</td>
        <td>${p.enabled ? '<span class="badge badge-green">启用</span>' : '<span class="badge badge-red">禁用</span>'}</td>
        <td class="text-xs muted truncate">${esc(p.notes || "-")}</td>
        <td style="white-space:nowrap;">
          <button type="button" class="btn btn-sm btn-secondary" onclick="openModelPricingModal('${esc(p.id)}')">编辑</button>
          <button type="button" class="btn btn-sm btn-danger" onclick="deleteModelPricing('${esc(p.id)}')">删除</button>
        </td>
      </tr>
    `
    )
    .join("");
}

function openModelPricingModal(pricingId = null) {
  const existing = state.modelPricing.find((p) => p.id === pricingId);
  openModal(
    existing ? `编辑模型定价 · ${existing.provider} / ${existing.model_pattern}` : "新增 Provider × Model 定价",
    `
    <form class="modal-form" onsubmit="saveModelPricingForm(event, ${existing ? `'${esc(existing.id)}'` : "null"})">
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;">
        <label>Provider（如 openai / anthropic / google / deepseek / *）
          <input type="text" id="mp-provider" value="${esc(existing?.provider || "openai")}" required placeholder="openai" />
        </label>
        <label>模型匹配 Pattern（支持 * 通配）
          <input type="text" id="mp-pattern" value="${esc(existing?.model_pattern || "")}" required placeholder="gpt-4o-mini*" />
        </label>
      </div>
      <div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px;">
        <label>输入 $/1M
          <input type="number" step="0.0001" id="mp-in" value="${existing?.input_cost_per_1m ?? 0.15}" required />
        </label>
        <label>输出 $/1M
          <input type="number" step="0.0001" id="mp-out" value="${existing?.output_cost_per_1m ?? 0.6}" required />
        </label>
        <label>优先级（越小越优先）
          <input type="number" id="mp-prio" value="${existing?.priority ?? 30}" />
        </label>
      </div>
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;">
        <label>缓存输入 $/1M（留空按输入 25%）
          <input type="number" step="0.0001" id="mp-cin" value="${existing?.cached_input_cost_per_1m ?? ""}" />
        </label>
        <label>缓存输出 $/1M（留空按输出 25%）
          <input type="number" step="0.0001" id="mp-cout" value="${existing?.cached_output_cost_per_1m ?? ""}" />
        </label>
      </div>
      <label>备注 Notes（可选）
        <input type="text" id="mp-notes" value="${esc(existing?.notes || "")}" placeholder="例如 OpenAI 官方定价 2026-12" />
      </label>
      <label style="flex-direction:row;align-items:center;gap:8px;">
        <input type="checkbox" id="mp-enabled" ${!existing || existing.enabled ? "checked" : ""} /> 启用此模型定价
      </label>
      <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:8px;">
        <button type="button" class="btn btn-secondary" onclick="closeModal()">取消</button>
        <button type="submit" class="btn btn-primary">保存定价</button>
      </div>
    </form>
  `
  );
}

async function saveModelPricingForm(ev, pricingId) {
  ev.preventDefault();
  const numOrNull = (id) => {
    const v = document.getElementById(id).value.trim();
    return v === "" ? null : Number(v);
  };
  const payload = {
    provider: document.getElementById("mp-provider").value.trim(),
    model_pattern: document.getElementById("mp-pattern").value.trim(),
    input_cost_per_1m: Number(document.getElementById("mp-in").value),
    output_cost_per_1m: Number(document.getElementById("mp-out").value),
    cached_input_cost_per_1m: numOrNull("mp-cin"),
    cached_output_cost_per_1m: numOrNull("mp-cout"),
    priority: Number(document.getElementById("mp-prio").value) || 50,
    enabled: document.getElementById("mp-enabled").checked,
    notes: document.getElementById("mp-notes").value.trim() || null,
  };
  if (pricingId) {
    await apiFetch(`/api/pricing/${encodeURIComponent(pricingId)}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    });
  } else {
    await apiFetch("/api/pricing", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }
  closeModal();
  showToast("模型定价已保存");
  loadModelPricing();
}

function openBatchModelPricingModal() {
  const sampleItems = state.modelPricing.length
    ? state.modelPricing.slice(0, 6).map((p) => ({
        provider: p.provider,
        model_pattern: p.model_pattern,
        input_cost_per_1m: p.input_cost_per_1m,
        output_cost_per_1m: p.output_cost_per_1m,
        cached_input_cost_per_1m: p.cached_input_cost_per_1m,
        cached_output_cost_per_1m: p.cached_output_cost_per_1m,
        priority: p.priority,
      }))
    : [
        {
          provider: "openai",
          model_pattern: "gpt-4o-mini*",
          input_cost_per_1m: 0.15,
          output_cost_per_1m: 0.6,
          cached_input_cost_per_1m: 0.075,
          cached_output_cost_per_1m: 0.15,
          priority: 25,
        },
      ];

  openModal(
    "📦 批量更新 Provider × Model 定价 (POST /api/pricing)",
    `
    <form class="modal-form" onsubmit="submitBatchModelPricing(event)">
      <div class="muted text-xs">按 <code>(provider, model_pattern)</code> 幂等创建或覆盖更新（支持外部 Agent 直接调用 <code>POST /api/pricing</code>）。</div>
      <label>Model Pricing JSON Payload
        <textarea id="batch-model-pricing-json" rows="13" class="mono">${esc(JSON.stringify({ items: sampleItems }, null, 2))}</textarea>
      </label>
      <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:8px;">
        <button type="button" class="btn btn-secondary" onclick="closeModal()">取消</button>
        <button type="submit" class="btn btn-primary">提交批量更新</button>
      </div>
    </form>
  `
  );
}

async function submitBatchModelPricing(ev) {
  ev.preventDefault();
  let parsed;
  try {
    parsed = JSON.parse(document.getElementById("batch-model-pricing-json").value.trim());
  } catch (e) {
    showToast("JSON 格式错误: " + e.message);
    return;
  }
  const res = await apiFetch("/api/pricing", {
    method: "POST",
    body: JSON.stringify(parsed),
  });
  closeModal();
  showToast(`已写入/更新 ${res.upserted_count} 条 Provider × Model 定价`);
  loadModelPricing();
}

async function deleteModelPricing(id) {
  if (!confirm("确定删除该模型定价规则？")) return;
  await apiFetch(`/api/pricing/${encodeURIComponent(id)}`, { method: "DELETE" });
  showToast("模型定价规则已删除");
  loadModelPricing();
}

async function resetModelPricing() {
  if (!confirm("确定将 Provider × Model 定价表重置为内置默认价格？自定义价格规则将被清除。")) return;
  await apiFetch("/api/pricing/reset-defaults", { method: "POST" });
  showToast("已恢复默认 Provider × Model 定价表");
  loadModelPricing();
}

/* ==================== DevTools-Style Latency Profiler ==================== */
function fmtMs(val) {
  if (val === null || val === undefined || isNaN(Number(val))) return "-";
  const n = Number(val);
  if (n >= 1000) return `${(n / 1000).toFixed(2)} s`;
  if (n >= 100) return `${n.toFixed(1)} ms`;
  return `${n.toFixed(2)} ms`;
}

function getLatencyBuiltinPresets() {
  return [
    { label: "本地网关 (/api/health)", url: `${window.location.origin}/api/health`, mode: "direct", tun: true },
    { label: "OpenAI", url: "https://api.openai.com/v1/models", mode: "auto", tun: true },
    { label: "Anthropic", url: "https://api.anthropic.com/v1/messages", mode: "auto", tun: true },
    { label: "Gemini", url: "https://generativelanguage.googleapis.com/", mode: "auto", tun: true },
    { label: "Antigravity (CloudCode)", url: "https://cloudcode-pa.googleapis.com/", mode: "auto", tun: true },
    { label: "DeepSeek", url: "https://api.deepseek.com/v1/models", mode: "auto", tun: true },
  ];
}

function renderLatencyPresets() {
  const bar = document.getElementById("lat-presets-bar");
  const routeSel = document.getElementById("lat-route-select");
  if (!bar || !routeSel) return;

  const builtins = getLatencyBuiltinPresets();
  const routeBtns = state.providers
    .filter((r) => r.enabled && r.upstream_base_url)
    .slice(0, 6)
    .map((r) => ({
      label: `路由: ${r.name}`,
      url: r.upstream_base_url,
      routeId: r.id,
      mode: "auto",
      tun: true,
    }));

  const all = [...builtins, ...routeBtns];
  bar.innerHTML = all
    .map(
      (p, idx) =>
        `<button type="button" class="btn btn-sm btn-secondary" onclick="applyLatencyPreset(${idx})">${esc(p.label)}</button>`
    )
    .join("");
  bar._presets = all;

  const prev = routeSel.value;
  routeSel.innerHTML =
    `<option value="">— 不绑定特定路由 —</option>` +
    state.providers
      .map(
        (r) =>
          `<option value="${esc(r.id)}" data-url="${esc(r.upstream_base_url)}">${esc(r.name)} (${esc(r.model_pattern)})</option>`
      )
      .join("");
  if (prev) routeSel.value = prev;
}

function applyLatencyPreset(idx) {
  const bar = document.getElementById("lat-presets-bar");
  const p = bar?._presets?.[idx];
  if (!p) return;
  document.getElementById("lat-target-url").value = p.url;
  document.getElementById("lat-transport-mode").value = p.mode || "auto";
  document.getElementById("lat-include-tun").checked = p.tun !== false;
  if (p.routeId) {
    document.getElementById("lat-route-select").value = p.routeId;
  } else {
    document.getElementById("lat-route-select").value = "";
  }
}

function onLatencyRouteChange(ev) {
  const opt = ev.target.selectedOptions?.[0];
  const url = opt?.dataset?.url;
  if (url) {
    document.getElementById("lat-target-url").value = url;
  }
}

async function loadLatencyView() {
  const [providers, history, recent] = await Promise.all([
    apiFetch("/api/providers"),
    apiFetch("/api/diagnostics/latency-history"),
    apiFetch("/api/diagnostics/recent-timings?limit=50"),
  ]);
  state.providers = Array.isArray(providers) ? providers : [];
  state.latencyHistory = Array.isArray(history) ? history : [];
  state.recentTimings = Array.isArray(recent) ? recent : [];

  renderLatencyPresets();
  const entries = getNormalizedLatencyEntries();
  if (!state.latencySelectedKey && entries.length) {
    state.latencySelectedKey = entries[0].key;
  }
  renderLatencyKpis();
  renderLatencyTable();
  renderLatencyInspector();
}

async function runLatencyProbe() {
  const btn = document.getElementById("lat-run-btn");
  const targetUrl = document.getElementById("lat-target-url").value.trim();
  const routeId = document.getElementById("lat-route-select").value || null;
  const transportMode = document.getElementById("lat-transport-mode").value;
  const method = document.getElementById("lat-method").value;
  const iterations = Number(document.getElementById("lat-iterations").value) || 3;
  const includeTun = document.getElementById("lat-include-tun").checked;

  btn.disabled = true;
  btn.textContent = "⏳ 探测中...";
  try {
    const report = await apiFetch("/api/diagnostics/latency-probe", {
      method: "POST",
      body: JSON.stringify({
        target_url: targetUrl || null,
        route_id: routeId,
        method,
        transport_mode: transportMode,
        iterations,
        include_tun_stages: includeTun,
      }),
    });
    state.latencyHistory = [report, ...state.latencyHistory].slice(0, 50);
    state.latencySelectedKey = `probe:${report.id}`;
    state.latencyInspectorTab = "timing";
    document.querySelectorAll("[data-lat-tab]").forEach((b) => {
      b.classList.toggle("active", b.dataset.latTab === "timing");
    });
    renderLatencyKpis();
    renderLatencyTable();
    renderLatencyInspector();
    showToast(`探测完成：平均 ${fmtMs(report.stats?.avg_ms)} (本机 ${fmtMs(report.stats?.avg_local_ms)})`);
  } catch (e) {
    showToast("延迟探测失败: " + e.message);
  } finally {
    btn.disabled = false;
    btn.textContent = "▶ 开始延迟测试";
  }
}

async function clearLatencyHistory() {
  await apiFetch("/api/diagnostics/latency-history", { method: "DELETE" });
  state.latencyHistory = [];
  const entries = getNormalizedLatencyEntries();
  state.latencySelectedKey = entries.length ? entries[0].key : null;
  renderLatencyKpis();
  renderLatencyTable();
  renderLatencyInspector();
  showToast("已清空探测历史");
}

function getNormalizedLatencyEntries() {
  const probes = (state.latencyHistory || []).map((r) => ({
    key: `probe:${r.id}`,
    source: "probe",
    title: r.target_url,
    subtitle: `${r.method} · ${r.stats.iterations}x · ${r.created_at ? fmtTime(r.created_at) : ""}`,
    pipelineLabel: r.transport_mode === "both" ? "probe (direct vs proxy)" : `probe (${r.primary_run?.transport_used || r.transport_mode})`,
    pipelineKind: "probe",
    statusCode: r.primary_run?.http_status ?? (r.primary_run?.ok ? 200 : "ERR"),
    statusOk: Boolean(r.primary_run?.ok),
    localMs: Number(r.primary_run?.local_overhead_ms || 0),
    netMs: Number(r.primary_run?.network_overhead_ms || 0),
    ttfbMs: r.primary_run?.ttfb_ms ?? null,
    totalMs: Number(r.primary_run?.total_ms || 0),
    stages: r.primary_run?.stages || [],
    synthesized: false,
    raw: r,
  }));

  const reqs = (state.recentTimings || []).map((x) => {
    const isTun = (x.pipeline || "").startsWith("tun");
    return {
      key: `req:${x.id}`,
      source: isTun ? "tun" : "proxy",
      title: `${x.http_method} ${x.endpoint}`,
      subtitle: `${x.model || x.provider} · ${x.agent_id} · ${fmtTime(x.created_at)}`,
      pipelineLabel: x.synthesized ? `${x.pipeline} (合成)` : x.pipeline,
      pipelineKind: isTun ? "tun" : "proxy",
      statusCode: x.status_code,
      statusOk: x.status === "success",
      localMs: Number(x.local_overhead_ms || 0),
      netMs: Number(x.network_overhead_ms || 0),
      ttfbMs: x.ttft_ms ?? null,
      totalMs: Number(x.total_ms || 0),
      stages: x.stages || [],
      synthesized: Boolean(x.synthesized),
      raw: x,
    };
  });

  return [...probes, ...reqs];
}

function getFilteredLatencyEntries() {
  const all = getNormalizedLatencyEntries();
  return all.filter((item) => {
    if (state.latencySourceFilter !== "all" && item.source !== state.latencySourceFilter) {
      return false;
    }
    if (state.latencySearch) {
      const hay = `${item.title} ${item.subtitle} ${item.pipelineLabel}`.toLowerCase();
      if (!hay.includes(state.latencySearch)) return false;
    }
    return true;
  });
}

function getSelectedLatencyEntry() {
  const all = getNormalizedLatencyEntries();
  return all.find((x) => x.key === state.latencySelectedKey) || null;
}

function renderLatencyKpis() {
  const grid = document.getElementById("lat-kpi-grid");
  if (!grid) return;
  const latestProbe = state.latencyHistory?.[0] || null;
  const sel = getSelectedLatencyEntry();

  if (latestProbe) {
    const st = latestProbe.stats;
    const pr = latestProbe.primary_run;
    const bottleneckCount = (latestProbe.findings || []).filter((f) => f.severity === "bottleneck").length;
    const warnCount = (latestProbe.findings || []).filter((f) => f.severity === "warn").length;
    const healthLabel =
      bottleneckCount > 0 ? `发现 ${bottleneckCount} 处瓶颈` : warnCount > 0 ? `${warnCount} 项提醒` : "健康";
    const healthSub =
      latestProbe.findings?.[0]?.title || "未发现明显本机延迟瓶颈";

    grid.innerHTML = `
      <div class="kpi-card">
        <div class="kpi-label">总延迟 Avg / P95</div>
        <div class="kpi-value">${esc(fmtMs(st.avg_ms))}</div>
        <div class="kpi-sub">P95 ${esc(fmtMs(st.p95_ms))} · 抖动 ${esc(fmtMs(st.jitter_ms))}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">本机路由开销 (Local + TUN + MITM)</div>
        <div class="kpi-value">${esc(fmtMs(pr.local_overhead_ms))}</div>
        <div class="kpi-sub">占总耗时 ${Number(pr.local_share_pct || 0).toFixed(1)}%</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">网络 / 代理开销</div>
        <div class="kpi-value">${esc(fmtMs(pr.network_overhead_ms))}</div>
        <div class="kpi-sub">路径: ${esc(pr.transport_used)}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">首字节 TTFB</div>
        <div class="kpi-value">${esc(fmtMs(pr.ttfb_ms))}</div>
        <div class="kpi-sub">HTTP ${esc(pr.http_status ?? "-")} · 成功 ${st.success_count}/${st.iterations}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">瓶颈诊断</div>
        <div class="kpi-value" style="font-size:19px;">${esc(healthLabel)}</div>
        <div class="kpi-sub">${esc(healthSub)}</div>
      </div>
    `;
  } else if (sel) {
    const share = sel.totalMs > 0 ? ((sel.localMs / sel.totalMs) * 100).toFixed(1) : "0.0";
    grid.innerHTML = `
      <div class="kpi-card">
        <div class="kpi-label">选中请求总耗时</div>
        <div class="kpi-value">${esc(fmtMs(sel.totalMs))}</div>
        <div class="kpi-sub">${esc(sel.pipelineLabel)}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">本机路由开销</div>
        <div class="kpi-value">${esc(fmtMs(sel.localMs))}</div>
        <div class="kpi-sub">占比 ${share}%</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">网络 / 上游开销</div>
        <div class="kpi-value">${esc(fmtMs(sel.netMs))}</div>
        <div class="kpi-sub">HTTP ${esc(sel.statusCode)}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">TTFB / TTFT</div>
        <div class="kpi-value">${esc(fmtMs(sel.ttfbMs))}</div>
        <div class="kpi-sub">点击「开始延迟测试」执行主动探测</div>
      </div>
    `;
  } else {
    grid.innerHTML = `
      <div class="kpi-card"><div class="kpi-label">总延迟</div><div class="kpi-value">-</div><div class="kpi-sub">点击「开始延迟测试」采集</div></div>
      <div class="kpi-card"><div class="kpi-label">本机路由开销</div><div class="kpi-value">-</div><div class="kpi-sub">SQLite / TUN / MITM</div></div>
      <div class="kpi-card"><div class="kpi-label">网络 / 代理开销</div><div class="kpi-value">-</div><div class="kpi-sub">DNS / Proxy / TCP / TLS</div></div>
      <div class="kpi-card"><div class="kpi-label">TTFB</div><div class="kpi-value">-</div><div class="kpi-sub">首字节等待</div></div>
    `;
  }
}

function renderLatencyTable() {
  const tbody = document.getElementById("lat-table-tbody");
  const wfHeader = document.getElementById("lat-waterfall-header");
  if (!tbody) return;

  const entries = getFilteredLatencyEntries();
  if (!entries.length) {
    if (wfHeader) wfHeader.textContent = "Waterfall";
    tbody.innerHTML = `<tr><td colspan="8" class="muted" style="text-align:center;padding:24px;">暂无匹配的延迟记录。点击上方「开始延迟测试」或调整筛选条件。</td></tr>`;
    return;
  }

  const maxTotal = Math.max(10, ...entries.map((e) => Number(e.totalMs || 0)));
  if (wfHeader) {
    const t25 = maxTotal * 0.25;
    const t50 = maxTotal * 0.5;
    const t75 = maxTotal * 0.75;
    wfHeader.innerHTML = `<div class="wf-ruler">
      <span class="wf-ruler-tick" style="left:0%">0</span>
      <span class="wf-ruler-tick" style="left:25%">${esc(Math.round(t25))}</span>
      <span class="wf-ruler-tick" style="left:50%">${esc(Math.round(t50))}</span>
      <span class="wf-ruler-tick" style="left:75%">${esc(Math.round(t75))}</span>
      <span class="wf-ruler-tick" style="left:100%">${esc(Math.round(maxTotal))}ms</span>
    </div>`;
  }

  tbody.innerHTML = entries
    .map((item) => {
      const selected = item.key === state.latencySelectedKey ? "selected" : "";
      const pBadge =
        item.pipelineKind === "probe"
          ? `<span class="badge badge-purple">${esc(item.pipelineLabel)}</span>`
          : item.pipelineKind === "tun"
          ? `<span class="badge badge-teal">${esc(item.pipelineLabel)}</span>`
          : `<span class="badge badge-blue">${esc(item.pipelineLabel)}</span>`;
      const sBadge = item.statusOk
        ? `<span class="badge badge-green">${esc(item.statusCode)}</span>`
        : `<span class="badge badge-red">${esc(item.statusCode)}</span>`;

      const barSegs = (item.stages || [])
        .filter((s) => s.duration_ms > 0)
        .map((s) => {
          const left = Math.min(99.5, (Number(s.start_ms || 0) / maxTotal) * 100);
          const width = Math.max(0.8, Math.min(100 - left, (Number(s.duration_ms || 0) / maxTotal) * 100));
          const catClass = s.status === "error" ? "cat-error" : `cat-${s.category || "local"}`;
          const stClass = s.status === "warn" ? "warn" : s.status === "error" ? "error" : "";
          return `<span class="wf-seg ${catClass} ${stClass}" style="left:${left.toFixed(2)}%;width:${width.toFixed(2)}%;" title="${esc(s.label)}: ${esc(fmtMs(s.duration_ms))}"></span>`;
        })
        .join("");

      return `<tr class="${selected}" onclick="selectLatencyEntry('${esc(item.key)}')">
        <td>
          <div class="mono" style="font-size:12px;font-weight:600;word-break:break-all;">${esc(item.title)}</div>
          <div class="muted text-xs">${esc(item.subtitle)}</div>
        </td>
        <td>${pBadge}</td>
        <td>${sBadge}</td>
        <td class="mono">${esc(fmtMs(item.localMs))}</td>
        <td class="mono">${esc(fmtMs(item.netMs))}</td>
        <td class="mono">${esc(fmtMs(item.ttfbMs))}</td>
        <td class="mono"><strong>${esc(fmtMs(item.totalMs))}</strong></td>
        <td><div class="wf-track">${barSegs}</div></td>
      </tr>`;
    })
    .join("");
}

function selectLatencyEntry(key) {
  state.latencySelectedKey = key;
  renderLatencyKpis();
  renderLatencyTable();
  renderLatencyInspector();
}

function renderTimingWaterfallHtml(stages, localMs, netMs, totalMs) {
  const list = Array.isArray(stages) ? stages : [];
  const scaleMax = Math.max(
    1,
    Number(totalMs || 0),
    ...list.map((s) => Number(s.start_ms || 0) + Number(s.duration_ms || 0))
  );
  const localStages = list.filter((s) => ["local", "tun", "mitm"].includes(s.category));
  const netStages = list.filter((s) => ["dns", "proxy", "connect", "tls"].includes(s.category));
  const respStages = list.filter((s) => ["ttfb", "download"].includes(s.category));
  const otherStages = list.filter(
    (s) => !["local", "tun", "mitm", "dns", "proxy", "connect", "tls", "ttfb", "download"].includes(s.category)
  );

  const renderGroup = (title, items) => {
    if (!items.length) return "";
    return (
      `<div class="dt-timing-group">${esc(title)}</div>` +
      items
        .map((s) => {
          const left = Math.min(99, (Number(s.start_ms || 0) / scaleMax) * 100);
          const width =
            s.duration_ms > 0
              ? Math.max(0.8, Math.min(100 - left, (Number(s.duration_ms || 0) / scaleMax) * 100))
              : 0;
          const pct = scaleMax > 0 ? ((Number(s.duration_ms || 0) / scaleMax) * 100).toFixed(1) : "0.0";
          const catClass =
            s.status === "error"
              ? "cat-error"
              : s.status === "skipped"
              ? "cat-skipped"
              : `cat-${s.category || "local"}`;
          const statusTag =
            s.status === "warn"
              ? ` <span class="badge badge-amber" style="font-size:10px;padding:1px 5px;">慢</span>`
              : s.status === "error"
              ? ` <span class="badge badge-red" style="font-size:10px;padding:1px 5px;">错误</span>`
              : s.status === "skipped"
              ? ` <span class="badge badge-gray" style="font-size:10px;padding:1px 5px;">跳过</span>`
              : "";
          return `<div class="dt-timing-row">
            <div class="dt-timing-row-label">
              <div class="name"><i class="seg-dot ${catClass}"></i><span>${esc(s.label)}</span>${statusTag}</div>
              <div class="sub" title="${esc(s.detail || "")}">${esc(s.detail || "")}</div>
            </div>
            <div class="dt-timing-bar-cell">
              <div class="dt-timing-bar ${catClass}" style="left:${left.toFixed(2)}%;width:${width.toFixed(2)}%;"></div>
            </div>
            <div class="dt-timing-ms">${esc(fmtMs(s.duration_ms))}</div>
            <div class="dt-timing-pct">${pct}%</div>
          </div>`;
        })
        .join("")
    );
  };

  return `<div class="dt-timing-panel">
    ${renderGroup("Local Processing & Routing（本机处理 / TUN / MITM）", localStages)}
    ${renderGroup("Connection Setup（DNS / 本机代理链 / TCP / TLS）", netStages)}
    ${renderGroup("Response（等待首字节 TTFB / 响应体下载）", [...respStages, ...otherStages])}
    <div class="dt-timing-total-row">
      <span>总计 Total（本机开销 ${esc(fmtMs(localMs))} · 网络/上游 ${esc(fmtMs(netMs))}）</span>
      <span class="mono">${esc(fmtMs(totalMs))}</span>
    </div>
  </div>`;
}

function renderFindingsHtml(findings) {
  if (!Array.isArray(findings) || !findings.length) return "";
  const iconMap = { ok: "✅", info: "ℹ️", warn: "⚠️", bottleneck: "🔥" };
  return `<div class="findings-list">${findings
    .map(
      (f) => `<div class="finding-card ${esc(f.severity || "info")}">
        <div class="title">${iconMap[f.severity] || "•"} ${esc(f.title)}</div>
        <div>${esc(f.detail)}</div>
      </div>`
    )
    .join("")}</div>`;
}

function renderLocalHopChain(entry) {
  const stages = entry.stages || [];
  const findMs = (...ids) =>
    stages
      .filter((s) => ids.includes(s.id))
      .reduce((acc, s) => acc + Number(s.duration_ms || 0), 0);
  const hasWarn = (...ids) => stages.some((s) => ids.includes(s.id) && s.status === "warn");
  const hasErr = (...ids) => stages.some((s) => ids.includes(s.id) && s.status === "error");

  const nodes = [
    {
      title: "1. 本机客户端",
      ms: "0.00 ms",
      desc: entry.source === "probe" ? `${entry.raw.process_name}` : `${entry.raw.agent_id}`,
      cls: "",
    },
    {
      title: entry.source === "tun" ? "2. TUN 嗅探与查表" : "2. SQLite 与路由解析",
      ms:
        entry.source === "tun"
          ? fmtMs(findMs("tun_peek", "tun_proc_lookup", "tun_policy_eval"))
          : fmtMs(findMs("sqlite_config_load", "parse_attribution", "route_attr_skills", "route_skills")),
      desc:
        entry.source === "tun"
          ? "smoltcp / GetExtendedTcpTable"
          : "settings / routes / skills",
      cls: hasErr("sqlite_config_load") ? "error" : hasWarn("sqlite_config_load", "tun_proc_policy") ? "warn" : "",
    },
    {
      title: "3. TUN / MITM 层",
      ms: fmtMs(findMs("tun_proc_policy", "mitm_cert_mint", "mitm_client_tls")),
      desc: entry.source === "probe" ? (entry.raw.tun_decision || "未启用") : "HTTP/TLS 处理",
      cls: hasErr("mitm_cert_mint") ? "error" : hasWarn("mitm_cert_mint", "tun_proc_policy") ? "warn" : "",
    },
    {
      title: "4. DNS / 本机代理链",
      ms: fmtMs(findMs("dns_lookup", "proxy_tcp", "proxy_tunnel", "upstream_dial")),
      desc: entry.source === "probe" ? (entry.raw.next_hop_summary || "direct") : entry.pipelineLabel,
      cls: hasErr("dns_lookup", "proxy_tcp", "proxy_tunnel")
        ? "error"
        : hasWarn("dns_lookup", "proxy_tcp", "proxy_tunnel")
        ? "warn"
        : "",
    },
    {
      title: "5. TCP / TLS 建连",
      ms: fmtMs(findMs("tcp_connect", "tls_handshake", "upstream_tls")),
      desc: entry.source === "probe" ? `${entry.raw.host}:${entry.raw.port}` : entry.raw.provider || "-",
      cls: hasErr("tcp_connect", "tls_handshake") ? "error" : hasWarn("tcp_connect", "tls_handshake") ? "warn" : "",
    },
    {
      title: "6. 上游响应 & 下载",
      ms: fmtMs(findMs("http_ttfb", "upstream_headers", "upstream_ttfb", "waiting_ttfb", "content_download")),
      desc: `HTTP ${entry.statusCode}`,
      cls: hasErr("http_ttfb", "upstream_headers", "upstream_ttfb") ? "error" : hasWarn("http_ttfb") ? "warn" : "",
    },
  ];

  return `<div class="hop-chain">${nodes
    .map(
      (n, i) =>
        `${i > 0 ? `<div class="hop-arrow">→</div>` : ""}<div class="hop-node ${n.cls}">
          <div class="hop-title">${esc(n.title)}</div>
          <div class="hop-ms">${esc(n.ms)}</div>
          <div class="hop-desc">${esc(n.desc)}</div>
        </div>`
    )
    .join("")}</div>`;
}

function renderLatencyInspector() {
  const titleEl = document.getElementById("lat-inspector-title");
  const bodyEl = document.getElementById("lat-inspector-body");
  if (!bodyEl) return;

  const entry = getSelectedLatencyEntry();
  if (!entry) {
    if (titleEl) titleEl.textContent = "";
    bodyEl.innerHTML = `<div class="muted text-xs">点击上方「开始延迟测试」或在列表中选择任意一条请求记录查看分阶段延迟瀑布图。</div>`;
    return;
  }

  if (titleEl) titleEl.textContent = `${entry.title} · ${fmtMs(entry.totalMs)}`;

  if (state.latencyInspectorTab === "json") {
    bodyEl.innerHTML = `<div id="lat-json-tree"></div>`;
    mountJsonTree(document.getElementById("lat-json-tree"), entry.raw);
    return;
  }

  if (state.latencyInspectorTab === "path") {
    bodyEl.innerHTML = `
      <div class="muted text-xs" style="margin-bottom:8px;">可视化展示该请求在本机各软件/网络层的流经顺序与耗时，高亮节点提示可能存在的瓶颈。</div>
      ${renderLocalHopChain(entry)}
      ${entry.source === "probe" ? renderFindingsHtml(entry.raw.findings) : ""}
    `;
    return;
  }

  // Timing tab (Chrome DevTools replica)
  let extraHtml = "";
  if (entry.source === "probe") {
    const r = entry.raw;
    extraHtml += renderFindingsHtml(r.findings);
    if (Array.isArray(r.runs) && r.runs.length > 1) {
      extraHtml += `<div style="margin-top:10px;">
        <h4 style="margin:0 0 6px;font-size:13px;">🔁 多次采样明细 (共 ${r.runs.length} 次 · Min ${fmtMs(r.stats.min_ms)} / Avg ${fmtMs(r.stats.avg_ms)} / P95 ${fmtMs(r.stats.p95_ms)} / Max ${fmtMs(r.stats.max_ms)})</h4>
        <div class="table-wrap"><table class="data-table">
          <thead><tr><th>#</th><th>传输路径</th><th>解析 IP</th><th>状态</th><th>本机开销</th><th>网络/代理</th><th>TTFB</th><th>总耗时</th></tr></thead>
          <tbody>${r.runs
            .map(
              (run) => `<tr>
                <td class="mono">${run.iteration}</td>
                <td>${esc(run.transport_used)}</td>
                <td class="mono">${esc(run.resolved_ip || "-")}</td>
                <td>${run.ok ? `<span class="badge badge-green">${esc(run.http_status ?? "OK")}</span>` : `<span class="badge badge-red">ERR</span>`}</td>
                <td class="mono">${esc(fmtMs(run.local_overhead_ms))}</td>
                <td class="mono">${esc(fmtMs(run.network_overhead_ms))}</td>
                <td class="mono">${esc(fmtMs(run.ttfb_ms))}</td>
                <td class="mono"><strong>${esc(fmtMs(run.total_ms))}</strong></td>
              </tr>`
            )
            .join("")}</tbody>
        </table></div>
      </div>`;
    }
    if (r.comparison) {
      const c = r.comparison;
      extraHtml += `<div style="margin-top:14px;">
        <h4 style="margin:0 0 6px;font-size:13px;">⚖️ 代理链对照瀑布图 (${esc(c.transport_mode)} · Avg ${esc(fmtMs(c.stats.avg_ms))})</h4>
        ${renderTimingWaterfallHtml(
          c.primary_run?.stages || [],
          c.primary_run?.local_overhead_ms,
          c.primary_run?.network_overhead_ms,
          c.primary_run?.total_ms
        )}
      </div>`;
    }
  } else if (entry.synthesized) {
    extraHtml += `<div class="finding-card info"><div class="title">ℹ️ 历史记录合成视图</div><div>该记录写入于分阶段埋点启用之前，仅能根据 <code>ttft_ms</code> 与 <code>latency_ms</code> 合成展示；新产生的请求将记录完整本机各阶段耗时。</div></div>`;
  }

  bodyEl.innerHTML =
    renderTimingWaterfallHtml(entry.stages, entry.localMs, entry.netMs, entry.totalMs) + extraHtml;
}

async function openLatencyForRequest(logId) {
  closeDrawer();
  state.latencySelectedKey = `req:${logId}`;
  state.latencySourceFilter = "all";
  state.latencyInspectorTab = "timing";
  document.querySelectorAll("[data-lat-source]").forEach((b) => {
    b.classList.toggle("active", b.dataset.latSource === "all");
  });
  document.querySelectorAll("[data-lat-tab]").forEach((b) => {
    b.classList.toggle("active", b.dataset.latTab === "timing");
  });
  switchView("latency");
}

/* ==================== Antigravity Multi-Account Auto-Rotation Pool ==================== */
let agPoolCache = null;

function renderQuotaBarHtml(frac, threshold) {
  const f = Math.max(0, Math.min(1, Number(frac ?? 0)));
  const pct = (f * 100).toFixed(1);
  const cls = f <= threshold ? "low" : f <= threshold * 2 ? "warn" : "ok";
  return `<div class="quota-bar-wrap">
    <div class="quota-bar"><div class="quota-bar-fill ${cls}" style="width:${pct}%"></div></div>
    <span class="mono text-xs">${pct}%</span>
  </div>`;
}

function renderAgStatusBadge(acct) {
  if (!acct.enabled) return `<span class="badge">disabled</span>`;
  if (acct.is_active || acct.status === "active") return `<span class="badge badge-green">ACTIVE</span>`;
  if (acct.status === "rate_limited") return `<span class="badge badge-red">429 冷却中</span>`;
  if (acct.status === "cooldown") return `<span class="badge badge-red">错误冷却中</span>`;
  if (acct.status === "low_quota") return `<span class="badge badge-amber">低额度</span>`;
  return `<span class="badge badge-blue">standby</span>`;
}

function renderAgLocalStatusBanner(report, accountCount) {
  const el = document.getElementById("ag-local-status-banner");
  if (!el) return;
  if (!report) {
    el.innerHTML = "";
    return;
  }
  const sources = report.scanned_sources || [];
  const sourceRows = sources
    .map((s) => {
      const stateText = s.error
        ? `<span class="badge badge-red">读取失败</span> ${esc(s.error)}`
        : !s.exists
        ? `<span class="badge badge-gray">不存在</span>`
        : s.accounts_found > 0
        ? `<span class="badge badge-green">发现 ${s.accounts_found} 个</span>`
        : `<span class="badge badge-amber">无可用 Token</span>`;
      return `<li><span class="local-src-label">${esc(s.label)}</span> <code class="text-xs">${esc(s.path)}</code> ${stateText}</li>`;
    })
    .join("");

  const detailsHtml = sources.length
    ? `<details class="local-sources-details">
         <summary>查看已扫描的 ${sources.length} 个本地路径明细</summary>
         <ul class="local-sources-list">${sourceRows}</ul>
       </details>`
    : "";

  if (!report.manual_input_required) {
    el.innerHTML = `<div class="local-sync-banner ok">
      <div class="local-sync-banner-head">
        <div><strong>本地自动读取成功：</strong>${esc(report.message || `已同步 ${report.discovered_count} 个账号`)}</div>
        <button type="button" class="btn btn-sm btn-secondary" onclick="syncAntigravityLocalAccounts(false)">重新扫描</button>
      </div>
      ${detailsHtml}
    </div>`;
  } else {
    el.innerHTML = `<div class="local-sync-banner warn">
      <div class="local-sync-banner-head">
        <div><strong>未能自动读取本地账号：</strong>${esc(report.message || "未在默认目录找到可用 Access Token，请手动输入相关 Key。")}${accountCount > 0 ? "（当前仍保留账号池中已有账号）" : ""}</div>
        <div style="display:flex;gap:6px;flex-wrap:wrap;">
          <button type="button" class="btn btn-sm btn-secondary" onclick="syncAntigravityLocalAccounts(true)">重试扫描</button>
          <button type="button" class="btn btn-sm btn-primary" onclick="openAntigravityAccountModal(null, '未能从本地默认目录自动读取到可用 Access Token，请在此手动输入相关 Key。')">手动输入 Key</button>
        </div>
      </div>
      ${detailsHtml}
    </div>`;
  }
}

async function syncAntigravityLocalAccounts(openManualOnEmpty = true) {
  const btn = document.getElementById("ag-sync-local-btn");
  const customDir = (document.getElementById("ag-cfg-local-dir")?.value || "").trim() || null;
  if (btn) {
    btn.disabled = true;
    btn.textContent = "扫描中...";
  }
  try {
    const report = await apiFetch("/api/antigravity/local/sync", {
      method: "POST",
      body: JSON.stringify({ local_dir: customDir }),
    });
    state.agLocalSyncedOnce = true;
    state.agLastLocalReport = report;
    await loadAntigravityPool(true);
    if (!report.manual_input_required) {
      showToast(report.message || `已自动同步 ${report.discovered_count} 个本地账号`);
    } else {
      showToast(report.message || "未检测到本地可用账号，请手动输入 Key");
      if (openManualOnEmpty && (!report.accounts || report.accounts.length === 0)) {
        openAntigravityAccountModal(
          null,
          "未在本地默认目录检测到可用 Access Token，请手动输入相关 Key 完成添加。"
        );
      }
    }
  } catch (err) {
    showToast("扫描本地目录失败: " + err.message);
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = "扫描本地目录";
    }
  }
}

async function loadAntigravityPool(skipAutoSync = false) {
  let snap = await apiFetch("/api/antigravity/pool");
  let cfg = snap.config || {};

  if (!skipAutoSync && cfg.auto_load_local_accounts !== false && !state.agLocalSyncedOnce) {
    state.agLocalSyncedOnce = true;
    try {
      const report = await apiFetch("/api/antigravity/local/sync", {
        method: "POST",
        body: JSON.stringify({ local_dir: cfg.local_accounts_dir || null }),
      });
      state.agLastLocalReport = report;
      snap = await apiFetch("/api/antigravity/pool");
      cfg = snap.config || {};
    } catch (e) {
      state.agLastLocalReport = {
        scanned_sources: [],
        discovered_count: 0,
        manual_input_required: true,
        message: `自动扫描本地目录异常：${e.message}，请重试扫描或手动输入 Key。`,
      };
    }
  }

  agPoolCache = snap;
  const sum = snap.summary || {};
  const lowThresh = Number(cfg.low_quota_threshold ?? 0.15);

  document.getElementById("ag-pool-kpis").innerHTML = `
    <div class="kpi-card">
      <div class="kpi-label">轮换状态</div>
      <div class="kpi-value">${cfg.enabled ? "已启用" : "未启用"}</div>
      <div class="kpi-sub">策略: ${esc(cfg.strategy || "priority_failover")}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">当前活跃账号</div>
      <div class="kpi-value" style="font-size:17px;">${esc(snap.active_account?.name || "未选中")}</div>
      <div class="kpi-sub">${snap.active_account ? `剩余 ${(Number(snap.active_account.effective_quota) * 100).toFixed(1)}%` : "自动读取本地目录或手动输入 Key"}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">健康 / 总账号</div>
      <div class="kpi-value">${fmtNum(sum.healthy_accounts)} / ${fmtNum(sum.total_accounts)}</div>
      <div class="kpi-sub">低额度 ${fmtNum(sum.low_quota_accounts)} · 冷却 ${fmtNum(sum.cooldown_accounts)}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">平均有效额度</div>
      <div class="kpi-value">${(Number(sum.average_effective_quota || 0) * 100).toFixed(1)}%</div>
      <div class="kpi-sub">切换阈值 ${(lowThresh * 100).toFixed(0)}% · 累计切换 ${fmtNum(sum.total_switches)}</div>
    </div>
  `;

  document.getElementById("ag-cfg-enabled").checked = !!cfg.enabled;
  document.getElementById("ag-cfg-strategy").value = cfg.strategy || "priority_failover";
  document.getElementById("ag-cfg-low-threshold").value = Math.round(lowThresh * 100);
  document.getElementById("ag-cfg-cooldown").value = cfg.cooldown_seconds_on_429 ?? 300;
  document.getElementById("ag-cfg-retry-429").checked = cfg.auto_retry_on_429 !== false;
  document.getElementById("ag-cfg-max-attempts").value = cfg.max_failover_attempts ?? 3;
  document.getElementById("ag-cfg-tun-inject").checked = cfg.inject_into_tun_mitm !== false;
  document.getElementById("ag-cfg-auto-sync").checked = cfg.auto_sync_quota_from_responses !== false;
  const autoLocalEl = document.getElementById("ag-cfg-auto-local");
  if (autoLocalEl) autoLocalEl.checked = cfg.auto_load_local_accounts !== false;
  const localDirEl = document.getElementById("ag-cfg-local-dir");
  if (localDirEl) localDirEl.value = cfg.local_accounts_dir || "";

  const accounts = snap.accounts || [];
  renderAgLocalStatusBanner(state.agLastLocalReport, accounts.length);

  const tbody = document.getElementById("ag-accounts-tbody");
  if (!accounts.length) {
    const emptyHint = state.agLastLocalReport?.manual_input_required
      ? `未能从本地默认目录自动读取到可用账号，请点击右上角「手动输入 Key」手动添加。`
      : `暂无账号，点击右上角「扫描本地目录」自动读取，或「手动输入 Key」添加。`;
    tbody.innerHTML = `<tr><td colspan="9" class="muted" style="text-align:center;padding:18px;">${emptyHint}</td></tr>`;
  } else {
    tbody.innerHTML = accounts
      .map((a, i) => {
        const cdText = a.cooldown_until ? `冷却至 ${fmtTime(a.cooldown_until)}` : "";
        const errText = a.last_error || "";
        return `<tr>
          <td><span class="priority-chip">P${i + 1}</span> <span class="muted text-xs">(${a.priority})</span></td>
          <td>
            <strong>${esc(a.name)}</strong>
            ${a.email ? `<div class="muted text-xs">${esc(a.email)}</div>` : ""}
          </td>
          <td class="mono text-xs">${esc(a.token_hint || "none")}</td>
          <td>${renderQuotaBarHtml(a.quota_5h_remaining, lowThresh)}</td>
          <td>${renderQuotaBarHtml(a.quota_weekly_remaining, lowThresh)}</td>
          <td>${renderAgStatusBadge(a)}</td>
          <td class="mono text-xs">${fmtNum(a.total_requests)} / ${fmtNum(a.total_switches_in)}</td>
          <td class="text-xs muted">${esc(cdText || errText || "-")}</td>
          <td style="white-space:nowrap;">
            <button class="btn btn-sm btn-secondary" onclick="activateAntigravityAccount('${esc(a.id)}')" title="手动切换为当前活跃账号">激活</button>
            <button class="btn btn-sm btn-secondary" onclick="openAntigravityQuotaModal('${esc(a.id)}')" title="更新额度或粘贴额度响应 JSON">额度</button>
            ${(a.cooldown_until || a.consecutive_errors > 0) ? `<button class="btn btn-sm btn-secondary" onclick="resetAntigravityCooldown('${esc(a.id)}')">解冷却</button>` : ""}
            <button class="btn btn-sm btn-secondary" onclick="openAntigravityAccountModal('${esc(a.id)}')">编辑</button>
            <button class="btn btn-sm btn-danger" onclick="deleteAntigravityAccount('${esc(a.id)}','${esc(a.name)}')">删</button>
          </td>
        </tr>`;
      })
      .join("");
  }

  const swBody = document.getElementById("ag-switches-tbody");
  const switches = snap.recent_switches || [];
  if (!switches.length) {
    swBody.innerHTML = `<tr><td colspan="4" class="muted" style="text-align:center;padding:16px;">暂无切换记录</td></tr>`;
  } else {
    swBody.innerHTML = switches
      .map(
        (s) => `<tr>
          <td class="mono text-xs">${esc(fmtTime(s.created_at))}</td>
          <td class="text-xs">${esc(s.from_account_name || "(初始)")} → <strong>${esc(s.to_account_name)}</strong></td>
          <td><span class="badge ${s.reason === "rate_limited_429" ? "badge-red" : s.reason === "low_quota" ? "badge-amber" : "badge-blue"}">${esc(s.reason)}</span></td>
          <td class="mono text-xs">${s.trigger_quota_before != null ? (s.trigger_quota_before * 100).toFixed(1) + "%" : "-"} → ${s.target_quota_after != null ? (s.target_quota_after * 100).toFixed(1) + "%" : "-"}</td>
        </tr>`
      )
      .join("");
  }
}

async function saveAntigravityConfig(e) {
  e.preventDefault();
  const prev = agPoolCache?.config || {};
  const payload = {
    ...prev,
    enabled: document.getElementById("ag-cfg-enabled").checked,
    strategy: document.getElementById("ag-cfg-strategy").value,
    low_quota_threshold: Math.max(0, Math.min(0.99, (Number(document.getElementById("ag-cfg-low-threshold").value) || 0) / 100)),
    cooldown_seconds_on_429: Math.max(1, Number(document.getElementById("ag-cfg-cooldown").value) || 300),
    auto_retry_on_429: document.getElementById("ag-cfg-retry-429").checked,
    max_failover_attempts: Math.max(1, Number(document.getElementById("ag-cfg-max-attempts").value) || 3),
    inject_into_tun_mitm: document.getElementById("ag-cfg-tun-inject").checked,
    auto_sync_quota_from_responses: document.getElementById("ag-cfg-auto-sync").checked,
    auto_load_local_accounts: document.getElementById("ag-cfg-auto-local")?.checked !== false,
    local_accounts_dir: (document.getElementById("ag-cfg-local-dir")?.value || "").trim() || null,
  };
  await apiFetch("/api/antigravity/config", { method: "PUT", body: JSON.stringify(payload) });
  state.agLocalSyncedOnce = false;
  showToast("已保存 Antigravity 轮换策略");
  await loadAntigravityPool();
}

async function activateAntigravityAccount(id) {
  await apiFetch(`/api/antigravity/accounts/${encodeURIComponent(id)}/activate`, { method: "POST" });
  showToast("已切换活跃账号");
  await loadAntigravityPool();
}

async function resetAntigravityCooldown(id) {
  await apiFetch(`/api/antigravity/accounts/${encodeURIComponent(id)}/reset-cooldown`, { method: "POST" });
  showToast("已清除冷却状态");
  await loadAntigravityPool();
}

async function forceRotateAntigravityAccount() {
  const res = await apiFetch("/api/antigravity/rotate", { method: "POST", body: JSON.stringify({ reason: "manual_rotate" }) });
  showToast(res.rotated ? `已切换至 ${res.event?.to_account_name}` : "没有其他可切换的备用账号");
  await loadAntigravityPool();
}

async function deleteAntigravityAccount(id, name) {
  if (!confirm(`确认删除 Antigravity 账号「${name}」？`)) return;
  await apiFetch(`/api/antigravity/accounts/${encodeURIComponent(id)}`, { method: "DELETE" });
  showToast("账号已删除");
  await loadAntigravityPool();
}

async function clearAntigravitySwitches() {
  await apiFetch("/api/antigravity/switches", { method: "DELETE" });
  showToast("已清空切换审计记录");
  await loadAntigravityPool();
}

function openAntigravityAccountModal(id, fallbackHint = null) {
  const existing = id ? (agPoolCache?.accounts || []).find((a) => a.id === id) : null;
  document.getElementById("modal-title").textContent = existing
    ? `编辑账号: ${existing.name}`
    : "手动输入 Antigravity 账号 Key";
  const hintBanner =
    !existing && fallbackHint
      ? `<div class="local-sync-banner warn" style="margin-bottom:10px;"><div>${esc(fallbackHint)}</div></div>`
      : "";
  document.getElementById("modal-body").innerHTML = `
    ${hintBanner}
    <form id="ag-acct-modal-form" class="settings-form">
      <div class="form-row"><label><span>账号名称</span></label><input id="ag-m-name" required value="${esc(existing?.name || "")}" placeholder="例如 work-account-1" /></div>
      <div class="form-row"><label><span>Email (可选)</span></label><input id="ag-m-email" value="${esc(existing?.email || "")}" placeholder="user@gmail.com" /></div>
      <div class="form-row"><label><span>Access Token</span><small class="muted">${existing ? "留空表示保持原有 Token" : "必填，仅保存在本地 SQLite"}</small></label><input id="ag-m-token" type="password" ${existing ? "" : "required"} placeholder="ya29...." /></div>
      <div class="form-row"><label><span>优先级 (越小越优先)</span></label><input id="ag-m-priority" type="number" value="${existing?.priority ?? 10}" /></div>
      <div class="form-row"><label><span>5h 初始额度 (0~1)</span></label><input id="ag-m-q5" type="number" step="0.01" min="0" max="1" value="${existing?.quota_5h_remaining ?? 1.0}" /></div>
      <div class="form-row"><label><span>Weekly 初始额度 (0~1)</span></label><input id="ag-m-qw" type="number" step="0.01" min="0" max="1" value="${existing?.quota_weekly_remaining ?? 1.0}" /></div>
      <div class="form-row"><label><span>启用</span></label><input id="ag-m-enabled" type="checkbox" ${existing ? (existing.enabled ? "checked" : "") : "checked"} /></div>
      <div class="form-actions">
        <button type="submit" class="btn btn-primary">保存</button>
      </div>
    </form>
  `;
  document.getElementById("modal-backdrop").classList.remove("hidden");
  document.getElementById("ag-acct-modal-form").onsubmit = async (ev) => {
    ev.preventDefault();
    const token = document.getElementById("ag-m-token").value.trim();
    const body = {
      name: document.getElementById("ag-m-name").value.trim(),
      email: document.getElementById("ag-m-email").value.trim() || null,
      priority: Number(document.getElementById("ag-m-priority").value) || 100,
      quota_5h_remaining: Number(document.getElementById("ag-m-q5").value),
      quota_weekly_remaining: Number(document.getElementById("ag-m-qw").value),
      enabled: document.getElementById("ag-m-enabled").checked,
    };
    if (token) body.access_token = token;
    if (existing) {
      await apiFetch(`/api/antigravity/accounts/${encodeURIComponent(existing.id)}`, { method: "PUT", body: JSON.stringify(body) });
      showToast("账号已更新");
    } else {
      await apiFetch("/api/antigravity/accounts", { method: "POST", body: JSON.stringify(body) });
      showToast("账号已添加");
    }
    document.getElementById("modal-backdrop").classList.add("hidden");
    await loadAntigravityPool();
  };
}

function openAntigravityQuotaModal(id) {
  const acct = (agPoolCache?.accounts || []).find((a) => a.id === id);
  if (!acct) return;
  document.getElementById("modal-title").textContent = `更新额度: ${acct.name}`;
  document.getElementById("modal-body").innerHTML = `
    <form id="ag-quota-modal-form" class="settings-form">
      <div class="form-row"><label><span>5h 剩余比例 (0~1)</span></label><input id="ag-q-5h" type="number" step="0.01" min="0" max="1" value="${acct.quota_5h_remaining}" /></div>
      <div class="form-row"><label><span>Weekly 剩余比例 (0~1)</span></label><input id="ag-q-wk" type="number" step="0.01" min="0" max="1" value="${acct.quota_weekly_remaining}" /></div>
      <div class="form-row"><label><span>或粘贴原始额度 JSON</span><small class="muted">支持 retrieveUserQuotaSummary / fetchAvailableModels</small></label><textarea id="ag-q-raw" rows="4" placeholder='{"modelGroups":[{"buckets":[{"window":"5h","remainingFraction":0.08}]}]}'></textarea></div>
      <div class="form-actions"><button type="submit" class="btn btn-primary">更新并检查自动切换</button></div>
    </form>
  `;
  document.getElementById("modal-backdrop").classList.remove("hidden");
  document.getElementById("ag-quota-modal-form").onsubmit = async (ev) => {
    ev.preventDefault();
    const body = {
      quota_5h_remaining: Number(document.getElementById("ag-q-5h").value),
      quota_weekly_remaining: Number(document.getElementById("ag-q-wk").value),
    };
    const rawText = document.getElementById("ag-q-raw").value.trim();
    if (rawText) {
      try {
        body.raw_quota_response = JSON.parse(rawText);
        delete body.quota_5h_remaining;
        delete body.quota_weekly_remaining;
      } catch (_) {
        showToast("JSON 格式无效");
        return;
      }
    }
    const res = await apiFetch(`/api/antigravity/accounts/${encodeURIComponent(id)}/quota`, { method: "POST", body: JSON.stringify(body) });
    document.getElementById("modal-backdrop").classList.add("hidden");
    showToast(res.switch_event ? `额度较低，已自动切换至 ${res.switch_event.to_account_name}` : "额度已更新");
    await loadAntigravityPool();
  };
}

async function runAntigravitySimulation() {
  const reqs = Number(document.getElementById("ag-sim-reqs").value) || 10;
  const drain = Number(document.getElementById("ag-sim-drain").value) || 0.15;
  const raw429 = document.getElementById("ag-sim-429").value || "";
  const inject429 = raw429
    .split(",")
    .map((s) => Number(s.trim()))
    .filter((n) => Number.isFinite(n) && n > 0);
  const cfg = agPoolCache?.config || {};
  const report = await apiFetch("/api/antigravity/simulate", {
    method: "POST",
    body: JSON.stringify({
      request_count: reqs,
      drain_per_request: drain,
      low_quota_threshold: cfg.low_quota_threshold ?? 0.15,
      strategy: cfg.strategy || "priority_failover",
      inject_429_at_requests: inject429,
    }),
  });
  const el = document.getElementById("ag-sim-result");
  const lines = (report.steps || []).map((s) => {
    const sw = s.switched_from ? ` [切换 ${s.switched_from} -> ${s.retried_on_account || s.selected_account} (${s.switch_reason})]` : "";
    return `#${String(s.request_index).padStart(2, "0")} ${s.selected_account} (${(s.quota_before * 100).toFixed(0)}% -> ${(s.quota_after * 100).toFixed(0)}%) HTTP ${s.simulated_status}${sw}`;
  });
  el.innerHTML = `<div style="margin-bottom:6px;"><strong>模拟完成</strong> · 策略 <code>${esc(report.strategy)}</code> · 共 ${report.total_requests} 次请求 · 自动切换 <strong>${report.total_switches}</strong> 次</div><pre class="code-block" style="margin:0;max-height:240px;overflow:auto;">${esc(lines.join("\n"))}</pre>`;
}
