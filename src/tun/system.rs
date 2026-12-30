use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::Ipv4Addr;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::antigravity_pool::AntigravityPoolManager;
use crate::db::models::{TunConfig, TunRoutingRule};
use crate::db::queries;
use crate::db::Database;
use crate::error::GatewayError;
use crate::tun::capture_log::{
    ingest_tun_captured_exchange, ingest_tun_captured_exchange_with_timings,
    TunCapturedHttpExchange,
};
use crate::tun::mitm::MitmManager;
use crate::tun::packet::{
    build_ipv4_udp_packet_with_checksum, extract_http_host, extract_tls_sni_with_limit,
    parse_ipv4_packet, tls_client_hello_expected_len_with_limit, TransportProto,
};
use crate::tun::policy::{evaluate_tun_policy, ActiveOutboundTracker, PolicyAction, TunFlowContext};
use crate::tun::sandbox::{derive_flow_level, TunFlowEvent};
use crate::tun::singbox::TunRoutePlan;
use crate::tun::win_host::{
    bind_anti_loop_udp_egress, connect_anti_loop_tcp_egress, is_elevated_admin,
    resolve_process_by_local_port, HostRouteGuard,
};

#[cfg(has_embedded_wintun)]
const EMBEDDED_WINTUN_DLL: &[u8] = include_bytes!("../../assets/wintun/x86_64/wintun.dll");

/// Returns true if `wintun.dll` was embedded into this binary at compile time.
pub fn has_embedded_wintun() -> bool {
    cfg!(has_embedded_wintun)
}

/// Non-mutating readiness check for System TUN mode (Windows Wintun / OS routing).
/// Never modifies host networking, routes, or registry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemTunPreflight {
    pub os: String,
    pub is_admin: bool,
    pub wintun_embedded: bool,
    pub wintun_dll_found: bool,
    pub wintun_dll_path: Option<String>,
    pub wintun_search_paths: Vec<String>,
    pub safe_to_activate: bool,
    pub notes: Vec<String>,
}

pub fn find_wintun_dll() -> (Option<String>, Vec<String>) {
    let candidates = vec![
        "./wintun.dll".to_string(),
        "./data/wintun.dll".to_string(),
        "C:\\Windows\\System32\\wintun.dll".to_string(),
    ];
    let found = candidates.iter().find(|p| Path::new(p).exists()).cloned();
    (found, candidates)
}

/// Ensure a loadable `wintun.dll` exists on disk:
/// 1. Prefer user-placed external DLL (`./wintun.dll`, `./data/wintun.dll`, `System32\wintun.dll`).
/// 2. Otherwise, if `wintun.dll` is embedded at compile time, extract it (with SHA-256 verification)
///    to `./data/wintun.dll` (falling back to `%LOCALAPPDATA%\llm-gateway\wintun.dll`).
pub fn ensure_wintun_dll() -> Result<String, GatewayError> {
    let (external, _) = find_wintun_dll();
    if let Some(path) = external {
        return Ok(path);
    }

    #[cfg(has_embedded_wintun)]
    {
        let targets = embedded_extract_targets();
        let expected_hash = sha256_bytes(EMBEDDED_WINTUN_DLL);
        let mut last_err = String::new();

        for target in targets {
            if target.exists() {
                if let Ok(existing) = std::fs::read(&target) {
                    if existing.len() == EMBEDDED_WINTUN_DLL.len()
                        && sha256_bytes(&existing) == expected_hash
                    {
                        return Ok(target.display().to_string());
                    }
                }
            }
            if let Some(parent) = target.parent() {
                if let Err(e) = std::fs::create_dir_all(parent) {
                    last_err = e.to_string();
                    continue;
                }
            }
            match std::fs::write(&target, EMBEDDED_WINTUN_DLL) {
                Ok(()) => {
                    tracing::info!(
                        "Extracted embedded wintun.dll ({} bytes) to {}",
                        EMBEDDED_WINTUN_DLL.len(),
                        target.display()
                    );
                    return Ok(target.display().to_string());
                }
                Err(e) => {
                    last_err = e.to_string();
                }
            }
        }

        return Err(GatewayError::InternalError(format!(
            "Failed to extract embedded wintun.dll: {last_err}"
        )));
    }

    #[cfg(not(has_embedded_wintun))]
    Err(GatewayError::BadRequest(
        "未找到 wintun.dll（且当前二进制未内嵌 wintun.dll）。请将 x64 wintun.dll 放至 ./wintun.dll 或 ./data/wintun.dll。".to_string(),
    ))
}

#[cfg(has_embedded_wintun)]
fn embedded_extract_targets() -> Vec<std::path::PathBuf> {
    let mut targets = vec![std::path::PathBuf::from("./data/wintun.dll")];
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        if !local_app_data.trim().is_empty() {
            targets.push(
                std::path::PathBuf::from(local_app_data)
                    .join("llm-gateway")
                    .join("wintun.dll"),
            );
        }
    }
    targets.push(std::env::temp_dir().join("llm-gateway-wintun.dll"));
    targets
}

#[cfg(has_embedded_wintun)]
fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// Perform a strictly read-only preflight check for System TUN mode.
pub fn inspect_system_tun_preflight() -> SystemTunPreflight {
    let os = std::env::consts::OS.to_string();
    let is_admin = is_elevated_admin();
    let wintun_embedded = has_embedded_wintun();
    let (external_path, wintun_search_paths) = find_wintun_dll();
    let wintun_dll_found = external_path.is_some() || wintun_embedded;
    let wintun_dll_path = external_path.or_else(|| {
        if wintun_embedded {
            Some("embedded (自动释放至 ./data/wintun.dll)".to_string())
        } else {
            None
        }
    });

    let mut notes = vec![
        "沙箱模式 (sandbox) 专用于测试与策略模拟，绝不修改宿主机路由表。".to_string(),
        "宿主机真实 TUN 模式 (system) 将创建真实 Wintun 虚拟网卡并安装高优先级 /2 路由；停止或 Ctrl+C 退出时由 HostRouteGuard 自动回滚全部路由。".to_string(),
    ];
    if cfg!(target_os = "windows") {
        if wintun_embedded {
            notes.push("已内嵌官方签名 x64 wintun.dll：在任意 Windows 主机启动宿主机 TUN 时将自动校验并释放，无需手动下载。".to_string());
        } else if !wintun_dll_found {
            notes.push("缺少 wintun.dll：请从 https://www.wintun.net/ 下载 x64 wintun.dll 放至项目根目录或 ./data/wintun.dll。".to_string());
        }
        if !is_admin {
            notes.push("当前进程未以管理员权限运行：调用宿主机 TUN 时将自动弹出 Windows UAC 提权窗口（或点击面板「提权重启并开启 TUN」）。".to_string());
        }
    } else {
        notes.push("宿主机 Wintun 后端仅支持 Windows；非 Windows 环境请使用沙箱模式。".to_string());
    }

    SystemTunPreflight {
        os,
        is_admin,
        wintun_embedded,
        wintun_dll_found,
        wintun_dll_path,
        wintun_search_paths,
        safe_to_activate: cfg!(target_os = "windows") && wintun_dll_found && is_admin,
        notes,
    }
}

/// Callback used by the real host TUN engine to push live flow telemetry into `TunManager`.
pub type FlowRecorderFn = Arc<dyn Fn(TunFlowEvent, bool) + Send + Sync>;

/// Active handle to a running real host Wintun virtual adapter + route guard + background pump.
/// Dropping or calling `stop()` cleanly tears down the Wintun session, removes the adapter,
/// and rolls back every Windows IPv4 route via `HostRouteGuard`.
pub struct SystemTunHandle {
    shutdown: Arc<AtomicBool>,
    pump_task: Option<tokio::task::JoinHandle<()>>,
    rx_thread: Option<std::thread::JoinHandle<()>>,
    tx_thread: Option<std::thread::JoinHandle<()>>,
    #[cfg(windows)]
    session: Option<Arc<wintun::Session>>,
    #[cfg(windows)]
    _adapter: Option<Arc<wintun::Adapter>>,
    route_guard: Option<HostRouteGuard>,
}

impl SystemTunHandle {
    pub fn stop(&mut self) {
        // 1. Signal shutdown and abort async smoltcp loop so all tx_pkt_tx senders drop immediately
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(task) = self.pump_task.take() {
            task.abort();
        }
        // 2. Delete llm-gw-tun routes FIRST (in-process Win32 DeleteIpForwardEntry <1ms + netsh)
        //    while the Wintun adapter index and alias still exist.
        if let Some(mut guard) = self.route_guard.take() {
            guard.rollback();
        }
        // 3. Shut down the Wintun session (unblocks wintun-rx receive_blocking())
        #[cfg(windows)]
        if let Some(sess) = self.session.take() {
            let _ = sess.shutdown();
        }
        // 4. Join BOTH reader and writer OS threads so every Arc<wintun::Session> clone is dropped
        //    before releasing the adapter (otherwise WintunCloseAdapter never runs!).
        if let Some(jh) = self.rx_thread.take() {
            let _ = jh.join();
        }
        if let Some(jh) = self.tx_thread.take() {
            let _ = jh.join();
        }
        // 5. Destroy the Wintun adapter completely.
        #[cfg(windows)]
        {
            self._adapter = None;
        }
    }
}

impl Drop for SystemTunHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Start the REAL Windows Host Wintun virtual adapter, install priority routes (with RAII rollback),
/// and run the live `smoltcp` userspace TCP/IP stack + Selective TLS MITM / Next-Hop relay loop.
#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
pub fn start_system_tun(
    cfg: TunConfig,
    plan: TunRoutePlan,
    db: Database,
    fingerprint_salt: String,
    self_pid: u32,
    gateway_port: u16,
    outbound_tracker: Arc<ActiveOutboundTracker>,
    mitm: Arc<MitmManager>,
    antigravity_pool: AntigravityPoolManager,
    record_flow: FlowRecorderFn,
) -> Result<SystemTunHandle, GatewayError> {
    let preflight = inspect_system_tun_preflight();
    if !preflight.wintun_dll_found {
        return Err(GatewayError::BadRequest(
            "未找到 wintun.dll（请放至 ./wintun.dll、./data/wintun.dll 或 C:\\Windows\\System32\\wintun.dll）".to_string(),
        ));
    }
    if !preflight.is_admin {
        return Err(GatewayError::Forbidden(
            "启动宿主机真实 TUN 网卡需要管理员权限，请以管理员身份运行 llm-gateway 后重试。".to_string(),
        ));
    }

    // 1. Ensure persistent X.509 Root CA exists on disk for multi-runtime trust
    let (ca_cert_path, _) = mitm.ensure_persisted_ca(&cfg.mitm.ca_dir)?;
    tracing::info!("Local MITM Root CA ready at {ca_cert_path}");

    // 2. Locate external wintun.dll or auto-extract the compile-time embedded DLL
    let dll_path = ensure_wintun_dll()?;
    let wintun = unsafe { wintun::load_from_path(&dll_path) }.map_err(|e| {
        GatewayError::InternalError(format!("Failed to load wintun.dll from '{dll_path}': {e}"))
    })?;

    let adapter = match wintun::Adapter::open(&wintun, &cfg.interface_name) {
        Ok(existing) => existing,
        Err(_) => wintun::Adapter::create(&wintun, &cfg.interface_name, "LLM Gateway TUN", None)
            .map_err(|e| {
                GatewayError::InternalError(format!(
                    "Failed to create Wintun adapter '{}': {e}",
                    cfg.interface_name
                ))
            })?,
    };

    // 3. Start Wintun ring-buffer session BEFORE assigning IP/routes so the adapter link is
    //    immediately Connected and IPv4 DAD (with dadtransmits=0) resolves directly to Preferred.
    let session = Arc::new(
        adapter
            .start_session(wintun::MAX_RING_CAPACITY)
            .map_err(|e| {
                GatewayError::InternalError(format!("Failed to start Wintun session: {e}"))
            })?,
    );

    // 4. Apply IPv4 dadtransmits=0, metric=1, static address, and priority routes with automatic rollback guard
    let route_guard = match HostRouteGuard::apply(
        &cfg.interface_name,
        &cfg.tun_ipv4,
        cfg.tun_prefix_len,
        cfg.mtu,
        plan.llm_tun_metric,
        &plan,
    ) {
        Ok(g) => g,
        Err(e) => {
            let _ = session.shutdown();
            return Err(e);
        }
    };

    let shutdown = Arc::new(AtomicBool::new(false));
    let (rx_pkt_tx, rx_pkt_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (tx_pkt_tx, tx_pkt_rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(1024);

    // Reader OS thread: blocks on Wintun ring buffer and forwards raw IPv4 packets into Tokio
    let rx_thread = {
        let sess = Arc::clone(&session);
        let flag = Arc::clone(&shutdown);
        std::thread::Builder::new()
            .name("wintun-rx".to_string())
            .spawn(move || {
                while !flag.load(Ordering::Acquire) {
                    match sess.receive_blocking() {
                        Ok(packet) => {
                            let bytes = packet.bytes().to_vec();
                            if rx_pkt_tx.blocking_send(bytes).is_err() {
                                break;
                            }
                        }
                        Err(_) => {
                            if flag.load(Ordering::Acquire) {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(5));
                        }
                    }
                }
            })
            .map_err(|e| GatewayError::InternalError(format!("Failed to spawn wintun-rx: {e}")))?
    };

    // Writer OS thread: pulls outbound IPv4 packets from smoltcp with bounded timeout so it
    // ALWAYS exits promptly on shutdown and drops its Arc<wintun::Session> clone.
    let tx_thread = {
        let sess = Arc::clone(&session);
        let flag = Arc::clone(&shutdown);
        std::thread::Builder::new()
            .name("wintun-tx".to_string())
            .spawn(move || {
                while !flag.load(Ordering::Acquire) {
                    match tx_pkt_rx.recv_timeout(Duration::from_millis(20)) {
                        Ok(bytes) => {
                            if let Ok(mut pkt) = sess.allocate_send_packet(bytes.len() as u16) {
                                pkt.bytes_mut().copy_from_slice(&bytes);
                                sess.send_packet(pkt);
                            }
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
            })
            .map_err(|e| GatewayError::InternalError(format!("Failed to spawn wintun-tx: {e}")))?
    };

    // Spawn async smoltcp userspace TCP/IP stack + policy/MITM dispatcher
    let pump_shutdown = Arc::clone(&shutdown);
    let pump_task = tokio::spawn(async move {
        run_smoltcp_tun_loop(
            pump_shutdown,
            rx_pkt_rx,
            tx_pkt_tx,
            cfg,
            plan,
            db,
            fingerprint_salt,
            self_pid,
            gateway_port,
            outbound_tracker,
            mitm,
            antigravity_pool,
            record_flow,
        )
        .await;
    });

    Ok(SystemTunHandle {
        shutdown,
        pump_task: Some(pump_task),
        rx_thread: Some(rx_thread),
        tx_thread: Some(tx_thread),
        session: Some(session),
        _adapter: Some(adapter),
        route_guard: Some(route_guard),
    })
}

#[cfg(not(windows))]
#[allow(clippy::too_many_arguments)]
pub fn start_system_tun(
    _cfg: TunConfig,
    _plan: TunRoutePlan,
    _db: Database,
    _fingerprint_salt: String,
    _self_pid: u32,
    _gateway_port: u16,
    _outbound_tracker: Arc<ActiveOutboundTracker>,
    _mitm: Arc<MitmManager>,
    _antigravity_pool: AntigravityPoolManager,
    _record_flow: FlowRecorderFn,
) -> Result<SystemTunHandle, GatewayError> {
    Err(GatewayError::BadRequest(
        "Host Wintun System TUN is only supported on Windows; use `mode: \"sandbox\"` on this OS.".to_string(),
    ))
}

// ---------------------------------------------------------------------------
// smoltcp Userspace IPv4/TCP Virtual Device + Async Connection Dispatcher
// ---------------------------------------------------------------------------

struct ChannelTunDevice {
    rx_queue: VecDeque<Vec<u8>>,
    tx_sender: std::sync::mpsc::SyncSender<Vec<u8>>,
    mtu: usize,
}

struct VecRxToken(Vec<u8>);
struct ChannelTxToken(std::sync::mpsc::SyncSender<Vec<u8>>);

impl smoltcp::phy::RxToken for VecRxToken {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        f(&mut self.0)
    }
}

impl smoltcp::phy::TxToken for ChannelTxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        let _ = self.0.try_send(buf);
        res
    }
}

impl smoltcp::phy::Device for ChannelTunDevice {
    type RxToken<'a> = VecRxToken where Self: 'a;
    type TxToken<'a> = ChannelTxToken where Self: 'a;

    fn receive(
        &mut self,
        _timestamp: smoltcp::time::Instant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((VecRxToken(pkt), ChannelTxToken(self.tx_sender.clone())))
    }

    fn transmit(&mut self, _timestamp: smoltcp::time::Instant) -> Option<Self::TxToken<'_>> {
        Some(ChannelTxToken(self.tx_sender.clone()))
    }

    fn capabilities(&self) -> smoltcp::phy::DeviceCapabilities {
        let mut caps = smoltcp::phy::DeviceCapabilities::default();
        caps.medium = smoltcp::phy::Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct ActiveTcpBridge {
    flow_key: (Ipv4Addr, u16, Ipv4Addr, u16),
    handle: smoltcp::iface::SocketHandle,
    to_handler: mpsc::UnboundedSender<Vec<u8>>,
    from_handler: mpsc::UnboundedReceiver<Vec<u8>>,
    pending_tx: Vec<u8>,
    handler_closed: bool,
    eof_sent: bool,
}

/// Async stream bridging a `smoltcp` TCP socket to Tokio async I/O (`tokio-rustls` / `copy_bidirectional`).
struct SmoltcpAsyncStream {
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
    tx: mpsc::UnboundedSender<Vec<u8>>,
    read_buf: Vec<u8>,
    read_pos: usize,
}

impl AsyncRead for SmoltcpAsyncStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_pos < self.read_buf.len() {
            let avail = &self.read_buf[self.read_pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            self.read_pos += n;
            if self.read_pos >= self.read_buf.len() {
                self.read_buf.clear();
                self.read_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }

        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => {
                if chunk.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    self.read_buf = chunk;
                    self.read_pos = n;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())), // EOF
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for SmoltcpAsyncStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.tx.send(buf.to_vec()) {
            Ok(()) => Poll::Ready(Ok(buf.len())),
            Err(_) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "tun socket closed",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Stream wrapper that replays already-peeked initial bytes (e.g. TLS ClientHello) before reading the inner stream.
struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let avail = &self.prefix[self.pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_smoltcp_tun_loop(
    shutdown: Arc<AtomicBool>,
    mut rx_pkt_rx: mpsc::Receiver<Vec<u8>>,
    tx_pkt_tx: std::sync::mpsc::SyncSender<Vec<u8>>,
    cfg: TunConfig,
    plan: TunRoutePlan,
    db: Database,
    fingerprint_salt: String,
    self_pid: u32,
    gateway_port: u16,
    outbound_tracker: Arc<ActiveOutboundTracker>,
    mitm: Arc<MitmManager>,
    antigravity_pool: AntigravityPoolManager,
    record_flow: FlowRecorderFn,
) {
    let udp_tx_pkt = tx_pkt_tx.clone();
    let mut device = ChannelTunDevice {
        rx_queue: VecDeque::new(),
        tx_sender: tx_pkt_tx,
        mtu: cfg.mtu as usize,
    };

    let tun_ip: Ipv4Addr = cfg.tun_ipv4.parse().unwrap_or(Ipv4Addr::new(172, 29, 0, 1));
    let peer_ip = {
        let [a, b, c, d] = tun_ip.octets();
        let peer_d = if d < 254 { d + 1 } else { d.saturating_sub(1) };
        Ipv4Addr::new(a, b, c, peer_d)
    };
    let mut iface_cfg = smoltcp::iface::Config::new(smoltcp::wire::HardwareAddress::Ip);
    iface_cfg.random_seed = 0x4c4c_4d47_5701;

    let mut iface = smoltcp::iface::Interface::new(
        iface_cfg,
        &mut device,
        smoltcp::time::Instant::now(),
    );
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(smoltcp::wire::IpCidr::new(
            smoltcp::wire::IpAddress::Ipv4(peer_ip.into()),
            cfg.tun_prefix_len,
        ));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(peer_ip.into());

    let mut sockets = smoltcp::iface::SocketSet::new(vec![]);
    let mut bridges: Vec<ActiveTcpBridge> = Vec::new();
    let mut seen_flows = std::collections::HashSet::<(Ipv4Addr, u16, Ipv4Addr, u16)>::new();
    let mut cached_rules: Vec<TunRoutingRule> = db
        .run(|conn| queries::list_tun_routing_rules(conn))
        .await
        .unwrap_or_default();
    let mut last_rule_refresh = Instant::now();

    let mut tick = tokio::time::interval(Duration::from_millis(1));

    while !shutdown.load(Ordering::Relaxed) {
        // Periodically refresh routing rules from SQLite so Dashboard changes apply live
        if last_rule_refresh.elapsed() >= Duration::from_secs(2) {
            if let Ok(fresh) = db.run(|conn| queries::list_tun_routing_rules(conn)).await {
                cached_rules = fresh;
            }
            last_rule_refresh = Instant::now();
        }

        tokio::select! {
            maybe_pkt = rx_pkt_rx.recv() => {
                let Some(pkt) = maybe_pkt else { break };
                if let Some(parsed) = parse_ipv4_packet(&pkt) {
                    // Handle UDP packets (QUIC blocking for captured rules + DNS/UDP relay)
                    if parsed.proto == TransportProto::Udp {
                        if parsed.dst_ip.is_multicast()
                            || parsed.dst_ip.is_broadcast()
                            || parsed.dst_ip.is_loopback()
                        {
                            continue;
                        }
                        let proc_info = resolve_process_by_local_port(parsed.src_port, "udp");
                        let flow = TunFlowContext {
                            pid: proc_info.as_ref().map(|(p, _, _)| *p),
                            process_name: proc_info.as_ref().map(|(_, n, _)| n.clone()).unwrap_or_else(|| "unknown.exe".to_string()),
                            exe_path: proc_info.as_ref().map(|(_, _, e)| e.clone()),
                            protocol: "udp".to_string(),
                            src_ip: parsed.src_ip,
                            src_port: parsed.src_port,
                            dst_ip: parsed.dst_ip,
                            dst_port: parsed.dst_port,
                            domain: None,
                            via_base_url: false,
                        };
                        let decision = evaluate_tun_policy(
                            &flow,
                            &cached_rules,
                            &cfg,
                            self_pid,
                            &outbound_tracker,
                            &mitm,
                            gateway_port,
                        );
                        if decision.action == PolicyAction::BlockQuic || decision.action == PolicyAction::Block {
                            record_flow(build_live_event(&flow, &decision, &plan, None, None), false);
                            continue; // Drop QUIC -> forces client downgrade to TCP/443
                        }

                        // HTTP proxy_chain cannot carry UDP/443 (QUIC). Drop it cleanly so Chromium/Electron/Go
                        // OAuth immediately falls back to TCP/443 routed through the local proxy chain.
                        // BypassPhysical (e.g. sing-box Hysteria2/TUIC) and DNS UDP/53 are untouched.
                        if decision.action != PolicyAction::BypassPhysical
                            && parsed.dst_port == 443
                            && plan.next_hop_for_direct.kind == "proxy_chain"
                        {
                            record_flow(
                                build_live_event(
                                    &flow,
                                    &decision,
                                    &plan,
                                    None,
                                    Some((
                                        "debug",
                                        format!(
                                            "Dropped QUIC UDP/443 under HTTP proxy_chain ({}) to force fast TCP/443 fallback for OAuth/HTTPS",
                                            plan.next_hop_for_direct.target
                                        ),
                                    )),
                                ),
                                false,
                            );
                            continue;
                        }

                        // Relay unicast UDP (e.g. DNS UDP/53) via source-IP + IP_UNICAST_IF to avoid loop
                        let udp_payload = pkt[parsed.payload_offset..].to_vec();
                        if !udp_payload.is_empty() {
                            let (udp_if, udp_src_ip) = if decision.action == PolicyAction::BypassPhysical {
                                (
                                    plan.next_hop_for_anti_loop.if_index,
                                    plan.next_hop_for_anti_loop
                                        .source_ipv4
                                        .as_deref()
                                        .and_then(|s| s.parse::<Ipv4Addr>().ok()),
                                )
                            } else {
                                (
                                    plan.next_hop_for_direct.if_index,
                                    plan.next_hop_for_direct
                                        .source_ipv4
                                        .as_deref()
                                        .and_then(|s| s.parse::<Ipv4Addr>().ok()),
                                )
                            };
                            let tx_back = udp_tx_pkt.clone();
                            tokio::spawn(async move {
                                relay_udp_packet(
                                    parsed.src_ip,
                                    parsed.src_port,
                                    parsed.dst_ip,
                                    parsed.dst_port,
                                    udp_payload,
                                    udp_if,
                                    udp_src_ip,
                                    tx_back,
                                )
                                .await;
                            });
                        }
                        continue;
                    }

                    // For new TCP SYN packets, allocate a smoltcp listening socket + async bridge
                    if parsed.proto == TransportProto::Tcp {
                        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
                        let key = (parsed.src_ip, parsed.src_port, parsed.dst_ip, parsed.dst_port);
                        let is_syn = pkt.len() > ihl + 13
                            && (pkt[ihl + 13] & 0x02) != 0
                            && (pkt[ihl + 13] & 0x10) == 0;
                        if is_syn && !seen_flows.contains(&key) {
                            seen_flows.insert(key);
                            let rx_buf = smoltcp::socket::tcp::SocketBuffer::new(vec![0u8; 131_072]);
                            let tx_buf = smoltcp::socket::tcp::SocketBuffer::new(vec![0u8; 131_072]);
                            let mut tcp_sock = smoltcp::socket::tcp::Socket::new(rx_buf, tx_buf);
                            let listen_ep = smoltcp::wire::IpListenEndpoint {
                                addr: Some(smoltcp::wire::IpAddress::Ipv4(parsed.dst_ip.into())),
                                port: parsed.dst_port,
                            };
                            if tcp_sock.listen(listen_ep).is_ok() {
                                tracing::debug!(
                                    "TUN TCP SYN: {}:{} -> {}:{}",
                                    parsed.src_ip,
                                    parsed.src_port,
                                    parsed.dst_ip,
                                    parsed.dst_port
                                );
                                let handle = sockets.add(tcp_sock);
                                let (to_handler, handler_rx) = mpsc::unbounded_channel::<Vec<u8>>();
                                let (handler_tx, from_handler) = mpsc::unbounded_channel::<Vec<u8>>();
                                bridges.push(ActiveTcpBridge {
                                    flow_key: key,
                                    handle,
                                    to_handler,
                                    from_handler,
                                    pending_tx: Vec::new(),
                                    handler_closed: false,
                                    eof_sent: false,
                                });

                                let stream = SmoltcpAsyncStream {
                                    rx: handler_rx,
                                    tx: handler_tx,
                                    read_buf: Vec::new(),
                                    read_pos: 0,
                                };

                                let rules_clone = cached_rules.clone();
                                let cfg_clone = cfg.clone();
                                let plan_clone = plan.clone();
                                let db_clone = db.clone();
                                let salt_clone = fingerprint_salt.clone();
                                let tracker_clone = Arc::clone(&outbound_tracker);
                                let mitm_clone = Arc::clone(&mitm);
                                let ag_pool_clone = antigravity_pool.clone();
                                let rec_clone = Arc::clone(&record_flow);

                                tokio::spawn(async move {
                                    handle_live_tun_tcp(
                                        stream,
                                        parsed.src_ip,
                                        parsed.src_port,
                                        parsed.dst_ip,
                                        parsed.dst_port,
                                        rules_clone,
                                        cfg_clone,
                                        plan_clone,
                                        db_clone,
                                        salt_clone,
                                        self_pid,
                                        gateway_port,
                                        tracker_clone,
                                        mitm_clone,
                                        ag_pool_clone,
                                        rec_clone,
                                    )
                                    .await;
                                });
                            }
                        }
                    }
                }
                device.rx_queue.push_back(pkt);
            }
            _ = tick.tick() => {}
        }

        // Poll smoltcp state machine and pump bytes between smoltcp sockets & Tokio handlers
        let now = smoltcp::time::Instant::now();
        iface.poll(now, &mut device, &mut sockets);

        let mut i = 0;
        while i < bridges.len() {
            let mut remove = false;
            {
                let b = &mut bridges[i];
                let sock = sockets.get_mut::<smoltcp::socket::tcp::Socket>(b.handle);

                if sock.can_recv() {
                    let _ = sock.recv(|data| {
                        if !data.is_empty() {
                            let _ = b.to_handler.send(data.to_vec());
                        }
                        (data.len(), ())
                    });
                }
                if !b.eof_sent
                    && !sock.can_recv()
                    && matches!(
                        sock.state(),
                        smoltcp::socket::tcp::State::CloseWait
                            | smoltcp::socket::tcp::State::LastAck
                            | smoltcp::socket::tcp::State::Closing
                            | smoltcp::socket::tcp::State::TimeWait
                            | smoltcp::socket::tcp::State::Closed
                    )
                {
                    b.eof_sent = true;
                    let _ = b.to_handler.send(Vec::new());
                }

                // Drain handler -> smoltcp writes
                if b.pending_tx.is_empty() && !b.handler_closed {
                    match b.from_handler.try_recv() {
                        Ok(chunk) => b.pending_tx = chunk,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            b.handler_closed = true;
                        }
                        Err(mpsc::error::TryRecvError::Empty) => {}
                    }
                }
                if !b.pending_tx.is_empty() && sock.can_send() {
                    if let Ok(sent) = sock.send_slice(&b.pending_tx) {
                        b.pending_tx.drain(..sent);
                    }
                }
                if b.handler_closed && b.pending_tx.is_empty() && sock.is_open() {
                    sock.close();
                }

                if sock.state() == smoltcp::socket::tcp::State::Closed {
                    remove = true;
                }
            }
            if remove {
                let removed = bridges.swap_remove(i);
                seen_flows.remove(&removed.flow_key);
                sockets.remove(removed.handle);
            } else {
                i += 1;
            }
        }
    }
}

#[derive(Debug)]
enum PeekError {
    EofBeforeData,
    Timeout,
    Io(io::Error),
}

/// Peek the initial client payload, reassembling multi-segment / multi-record TLS ClientHello
/// packets (e.g. Post-Quantum X25519MLKEM768, ML-KEM-1024, or ECH handshakes across multiple
/// TCP segments / TLS records up to `max_tls_bytes.clamp(4_096, 262_144)`) or multi-segment
/// HTTP/1.1 request headers so SNI / Host is never truncated on any host MTU.
async fn peek_client_initial_payload(
    client: &mut SmoltcpAsyncStream,
    max_tls_bytes: usize,
) -> Result<Vec<u8>, PeekError> {
    let cap = max_tls_bytes.clamp(4_096, 262_144);
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 8192];

    let n = match tokio::time::timeout(Duration::from_secs(5), client.read(&mut tmp)).await {
        Ok(Ok(n)) if n > 0 => n,
        Ok(Ok(_)) => return Err(PeekError::EofBeforeData),
        Ok(Err(e)) => return Err(PeekError::Io(e)),
        Err(_) => return Err(PeekError::Timeout),
    };
    buf.extend_from_slice(&tmp[..n]);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    if buf[0] == 0x16 {
        // TLS Handshake: keep reading until full ClientHello is buffered or SNI is extracted
        while buf.len() < cap && extract_tls_sni_with_limit(&buf, cap).is_none() {
            let need_more = if buf.len() < 5 {
                true
            } else {
                tls_client_hello_expected_len_with_limit(&buf, cap)
                    .map(|needed| buf.len() < needed)
                    .unwrap_or(false)
            };
            if !need_more {
                break;
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            let wait = (deadline - now).min(Duration::from_millis(1500));
            match tokio::time::timeout(wait, client.read(&mut tmp)).await {
                Ok(Ok(m)) if m > 0 => buf.extend_from_slice(&tmp[..m]),
                _ => break,
            }
        }
    } else if looks_like_http_prefix(&buf) {
        while buf.len() < 8_192
            && extract_http_host(&buf).is_none()
            && find_header_end(&buf).is_none()
        {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            let wait = (deadline - now).min(Duration::from_millis(1500));
            match tokio::time::timeout(wait, client.read(&mut tmp)).await {
                Ok(Ok(m)) if m > 0 => buf.extend_from_slice(&tmp[..m]),
                _ => break,
            }
        }
    }

    Ok(buf)
}

fn looks_like_http_prefix(buf: &[u8]) -> bool {
    const PREFIXES: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"PATCH ",
        b"HEAD ",
        b"OPTIONS ",
        b"CONNECT ",
    ];
    PREFIXES.iter().any(|p| buf.starts_with(p) || (buf.len() < p.len() && p.starts_with(buf)))
}

#[allow(clippy::too_many_arguments)]
async fn handle_live_tun_tcp(
    mut client: SmoltcpAsyncStream,
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    rules: Vec<TunRoutingRule>,
    cfg: TunConfig,
    plan: TunRoutePlan,
    db: Database,
    fingerprint_salt: String,
    self_pid: u32,
    gateway_port: u16,
    outbound_tracker: Arc<ActiveOutboundTracker>,
    mitm: Arc<MitmManager>,
    antigravity_pool: AntigravityPoolManager,
    record_flow: FlowRecorderFn,
) {
    // 1. Peek initial TLS ClientHello / HTTP headers (with multi-segment / multi-record reassembly for PQ TLS)
    let max_tls_peek = cfg.mitm.max_tls_handshake_peek_bytes.clamp(4_096, 262_144);
    let t_peek = Instant::now();
    let peek_buf = match peek_client_initial_payload(&mut client, max_tls_peek).await {
        Ok(b) => b,
        Err(PeekError::EofBeforeData) => {
            tracing::warn!("TUN TCP EOF before peek ({src_ip}:{src_port} -> {dst_ip}:{dst_port})");
            return;
        }
        Err(PeekError::Io(e)) => {
            tracing::warn!("TUN TCP peek error ({src_ip}:{src_port} -> {dst_ip}:{dst_port}): {e}");
            return;
        }
        Err(PeekError::Timeout) => {
            tracing::warn!("TUN TCP peek timeout ({src_ip}:{src_port} -> {dst_ip}:{dst_port})");
            return;
        }
    };
    let peek_ms = t_peek.elapsed().as_secs_f64() * 1000.0;

    let domain = extract_tls_sni_with_limit(&peek_buf, max_tls_peek)
        .or_else(|| extract_http_host(&peek_buf));
    let t_proc = Instant::now();
    let proc_info = resolve_process_by_local_port(src_port, "tcp");
    let proc_lookup_ms = t_proc.elapsed().as_secs_f64() * 1000.0;
    tracing::debug!(
        "TUN TCP flow peeked: proc={:?} domain={:?} {}:{} -> {}:{} ({} bytes)",
        proc_info.as_ref().map(|(pid, name, _)| (*pid, name.as_str())),
        domain,
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        peek_buf.len()
    );

    let flow = TunFlowContext {
        pid: proc_info.as_ref().map(|(p, _, _)| *p),
        process_name: proc_info
            .as_ref()
            .map(|(_, n, _)| n.clone())
            .unwrap_or_else(|| "unknown.exe".to_string()),
        exe_path: proc_info.as_ref().map(|(_, _, e)| e.clone()),
        protocol: "tcp".to_string(),
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        domain: domain.clone(),
        via_base_url: false,
    };

    let t_policy = Instant::now();
    let decision = evaluate_tun_policy(
        &flow,
        &rules,
        &cfg,
        self_pid,
        &outbound_tracker,
        &mitm,
        gateway_port,
    );
    let policy_eval_ms = t_policy.elapsed().as_secs_f64() * 1000.0;

    match decision.action {
        PolicyAction::Block | PolicyAction::BlockQuic => {
            record_flow(build_live_event(&flow, &decision, &plan, None, None), false);
        }
        PolicyAction::DirectNextHop | PolicyAction::BypassPhysical => {
            let (bind_if, bind_src_ip, proxy_url) = if decision.action == PolicyAction::BypassPhysical {
                (
                    plan.next_hop_for_anti_loop.if_index,
                    plan.next_hop_for_anti_loop
                        .source_ipv4
                        .as_deref()
                        .and_then(|s| s.parse::<Ipv4Addr>().ok()),
                    None,
                )
            } else {
                let p = if plan.next_hop_for_direct.kind == "proxy_chain" {
                    Some(plan.next_hop_for_direct.target.as_str())
                } else {
                    None
                };
                (
                    plan.next_hop_for_direct.if_index,
                    plan.next_hop_for_direct
                        .source_ipv4
                        .as_deref()
                        .and_then(|s| s.parse::<Ipv4Addr>().ok()),
                    p,
                )
            };

            tracing::debug!(
                "TUN {:?}: dialing {}:{} (domain={:?}) via bind_if={:?}, src_ip={:?}, proxy={:?}",
                decision.action,
                dst_ip,
                dst_port,
                flow.domain,
                bind_if,
                bind_src_ip,
                proxy_url
            );
            let dial_started = Instant::now();
            match connect_anti_loop_tcp_egress(
                dst_ip,
                dst_port,
                flow.domain.as_deref(),
                bind_if,
                bind_src_ip,
                proxy_url,
            )
            .await
            {
                Ok(mut upstream) => {
                    let dial_ms = dial_started.elapsed().as_millis() as i64;
                    tracing::debug!(
                        "TUN {:?}: connected upstream {}:{} (local={:?})",
                        decision.action,
                        dst_ip,
                        dst_port,
                        upstream.local_addr()
                    );

                    let mut logged_id: Option<String> = None;
                    if decision.pinning_fallback_triggered
                        && cfg.mitm.log_captured_to_sqlite
                    {
                        if let Some(agent_id_str) = decision.attributed_agent_id.as_deref() {
                            let sni_label = flow
                                .domain
                                .clone()
                                .unwrap_or_else(|| format!("{dst_ip}:{dst_port}"));
                            let summary_body = serde_json::json!({
                                "capture_mode": "tun_l4_passthrough",
                                "sni": sni_label,
                                "dst": format!("{dst_ip}:{dst_port}"),
                                "process_name": flow.process_name,
                                "pid": flow.pid,
                                "reason": decision.reason,
                            })
                            .to_string();
                            if let Ok(receipt) = ingest_tun_captured_exchange(
                                &db,
                                &fingerprint_salt,
                                TunCapturedHttpExchange {
                                    agent_id: agent_id_str.to_string(),
                                    process_name: flow.process_name.clone(),
                                    pid: flow.pid,
                                    capture_mode: "tun_l4_passthrough".to_string(),
                                    matched_rule_name: decision.matched_rule_name.clone(),
                                    sni_or_host: sni_label,
                                    method: "TLS".to_string(),
                                    path: "/[l4-passthrough]".to_string(),
                                    status_code: 200,
                                    request_headers: BTreeMap::new(),
                                    request_body: Some(summary_body),
                                    response_body: None,
                                    latency_ms: dial_ms,
                                    ttft_ms: None,
                                    client_ip: Some(flow.src_ip.to_string()),
                                },
                            )
                            .await
                            {
                                logged_id = Some(receipt.request_id);
                            }
                        }
                    }

                    let was_logged = logged_id.is_some();
                    record_flow(
                        build_live_event(&flow, &decision, &plan, logged_id, None),
                        was_logged,
                    );
                    let local_p = upstream.local_addr().map(|a| a.port()).unwrap_or(0);
                    if local_p != 0 {
                        outbound_tracker.register(local_p, dst_ip, dst_port);
                    }
                    let _ = upstream.write_all(&peek_buf).await;
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    if local_p != 0 {
                        outbound_tracker.unregister(local_p, dst_ip, dst_port);
                    }
                }
                Err(e) => {
                    tracing::warn!("TUN {:?}: dial failed {}:{}: {e}", decision.action, dst_ip, dst_port);
                    record_flow(
                        build_live_event(
                            &flow,
                            &decision,
                            &plan,
                            None,
                            Some(("error", format!("Next-hop dial failed ({dst_ip}:{dst_port}): {e}"))),
                        ),
                        false,
                    );
                }
            }
        }
        PolicyAction::Capture => {
            let sni = domain.unwrap_or_else(|| dst_ip.to_string());
            let agent_id = decision
                .attributed_agent_id
                .clone()
                .unwrap_or_else(|| flow.process_name.clone());

            let proxy_url = if plan.next_hop_for_direct.kind == "proxy_chain" {
                Some(plan.next_hop_for_direct.target.as_str())
            } else {
                None
            };

            let prefixed = PrefixedStream {
                prefix: peek_buf,
                pos: 0,
                inner: client,
            };

            if decision.mitm_decrypt {
                let t_cert = Instant::now();
                let Ok(acceptor) = mitm.get_or_mint_tls_acceptor(&sni) else {
                    record_flow(
                        build_live_event(
                            &flow,
                            &decision,
                            &plan,
                            None,
                            Some(("error", format!("Failed to mint leaf TLS cert for SNI '{sni}'"))),
                        ),
                        false,
                    );
                    return;
                };
                let mitm_cert_ms = t_cert.elapsed().as_secs_f64() * 1000.0;
                let t_mitm_tls = Instant::now();
                match acceptor.accept(prefixed).await {
                    Ok(mut tls_stream) => {
                        let mitm_client_tls_ms = t_mitm_tls.elapsed().as_secs_f64() * 1000.0;
                        let setup_timings = TunConnSetupTimings {
                            peek_ms,
                            proc_lookup_ms,
                            policy_eval_ms,
                            mitm_cert_ms,
                            mitm_client_tls_ms,
                        };
                        match proxy_http1_and_log(
                            &mut tls_stream,
                            "https",
                            &sni,
                            dst_ip,
                            dst_port,
                            &agent_id,
                            &flow,
                            &decision,
                            &plan,
                            plan.next_hop_for_direct.if_index,
                            proxy_url,
                            &outbound_tracker,
                            &db,
                            &fingerprint_salt,
                            &antigravity_pool,
                            cfg.mitm.log_captured_to_sqlite,
                            cfg.mitm.exclude_non_chat_metadata,
                            &record_flow,
                            Some(setup_timings),
                        )
                        .await
                        {
                            ProxyOutcome::Completed => {}
                            ProxyOutcome::ClientTlsRejectedBeforeHttp(err_s) => {
                                if cfg.mitm.auto_pinning_fallback {
                                    mitm.record_pinning_fallback(
                                        &flow.process_name,
                                        &sni,
                                        None,
                                        &err_s,
                                        cfg.mitm.pinning_bypass_ttl_secs,
                                    );
                                }
                                tracing::warn!(
                                    "MITM TLS 1.3 post-handshake rejection for ({}, {}): {}; added to temporary L4 bypass",
                                    flow.process_name,
                                    sni,
                                    err_s
                                );
                                record_flow(
                                    build_live_event(
                                        &flow,
                                        &decision,
                                        &plan,
                                        None,
                                        Some((
                                            "warn",
                                            format!(
                                                "客户端在 TLS 1.3 握手后拒绝/关闭连接 ({err_s})，已将 ({}, {}) 加入临时 L4 透传降级表以保证 Agent 不断网",
                                                flow.process_name, sni
                                            ),
                                        )),
                                    ),
                                    false,
                                );
                            }
                            ProxyOutcome::Http2OrGrpcUnsupported => {
                                // Client (e.g. Antigravity language_server.exe) uses HTTP/2 gRPC:
                                // record temporary L4 bypass so immediate reconnect succeeds cleanly!
                                if cfg.mitm.auto_pinning_fallback {
                                    mitm.record_pinning_fallback(
                                        &flow.process_name,
                                        &sni,
                                        None,
                                        "HTTP/2 or gRPC binary protocol detected; auto-downgraded to L4 passthrough",
                                        cfg.mitm.pinning_bypass_ttl_secs,
                                    );
                                }
                                record_flow(
                                    build_live_event(
                                        &flow,
                                        &decision,
                                        &plan,
                                        None,
                                        Some((
                                            "warn",
                                            format!(
                                                "Detected HTTP/2/gRPC on ({}, {}); auto-downgraded to L4 passthrough so Agent reconnects cleanly",
                                                flow.process_name, sni
                                            ),
                                        )),
                                    ),
                                    false,
                                );
                            }
                            ProxyOutcome::Error(err_msg) => {
                                record_flow(
                                    build_live_event(
                                        &flow,
                                        &decision,
                                        &plan,
                                        None,
                                        Some(("error", err_msg)),
                                    ),
                                    false,
                                );
                            }
                        }
                    }
                    Err(e) => {
                        let err_s = e.to_string();
                        // Any TLS handshake rejection by the client during MITM (untrusted CA, pinning,
                        // Go TLS alert, unexpected EOF) triggers temporary L4 bypass so the Agent never breaks!
                        if cfg.mitm.auto_pinning_fallback {
                            mitm.record_pinning_fallback(
                                &flow.process_name,
                                &sni,
                                None,
                                &format!("MITM TLS handshake failed: {err_s}"),
                                cfg.mitm.pinning_bypass_ttl_secs,
                            );
                        }
                        tracing::warn!(
                            "MITM TLS handshake failed for ({}, {}): {}; added to temporary L4 bypass",
                            flow.process_name,
                            sni,
                            err_s
                        );
                        record_flow(
                            build_live_event(
                                &flow,
                                &decision,
                                &plan,
                                None,
                                Some((
                                    "warn",
                                    format!(
                                        "MITM TLS 握手失败 ({err_s})，已将 ({}, {}) 加入临时 L4 透传降级表以保证 Agent 不断网",
                                        flow.process_name, sni
                                    ),
                                )),
                            ),
                            false,
                        );
                    }
                }
            } else {
                let mut plain_stream = prefixed;
                let setup_timings = TunConnSetupTimings {
                    peek_ms,
                    proc_lookup_ms,
                    policy_eval_ms,
                    mitm_cert_ms: 0.0,
                    mitm_client_tls_ms: 0.0,
                };
                match proxy_http1_and_log(
                    &mut plain_stream,
                    "http",
                    &sni,
                    dst_ip,
                    dst_port,
                    &agent_id,
                    &flow,
                    &decision,
                    &plan,
                    plan.next_hop_for_direct.if_index,
                    proxy_url,
                    &outbound_tracker,
                    &db,
                    &fingerprint_salt,
                    &antigravity_pool,
                    cfg.mitm.log_captured_to_sqlite,
                    cfg.mitm.exclude_non_chat_metadata,
                    &record_flow,
                    Some(setup_timings),
                )
                .await
                {
                    ProxyOutcome::Completed => {}
                    ProxyOutcome::ClientTlsRejectedBeforeHttp(err_s) => {
                        record_flow(
                            build_live_event(
                                &flow,
                                &decision,
                                &plan,
                                None,
                                Some(("warn", err_s)),
                            ),
                            false,
                        );
                    }
                    ProxyOutcome::Http2OrGrpcUnsupported => {
                        record_flow(
                            build_live_event(
                                &flow,
                                &decision,
                                &plan,
                                None,
                                Some(("warn", "Non-HTTP/1.1 stream on plaintext capture port".to_string())),
                            ),
                            false,
                        );
                    }
                    ProxyOutcome::Error(err_msg) => {
                        record_flow(
                            build_live_event(
                                &flow,
                                &decision,
                                &plan,
                                None,
                                Some(("error", err_msg)),
                            ),
                            false,
                        );
                    }
                }
            }
        }
    }
}

/// Relay a single IPv4 UDP packet (such as DNS UDP/53) via a source-IP + `IP_UNICAST_IF`-bound socket
/// and inject the checksummed reply back into Wintun so host name resolution keeps working.
async fn relay_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: Vec<u8>,
    bind_if_index: Option<u32>,
    bind_source_ip: Option<Ipv4Addr>,
    tx_back: std::sync::mpsc::SyncSender<Vec<u8>>,
) {
    // Refuse to relay unbound UDP to avoid infinite self-loop back into llm-gw-tun (WSAENOBUFS 10055).
    if bind_if_index.is_none() && bind_source_ip.is_none() {
        tracing::debug!("UDP relay skipped for {dst_ip}:{dst_port}: no egress interface/source IP");
        return;
    }
    let sock = match bind_anti_loop_udp_egress(bind_if_index, bind_source_ip) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(
                "UDP relay bind failed (if_index={bind_if_index:?}, src_ip={bind_source_ip:?}): {e}"
            );
            return;
        }
    };
    let dst = std::net::SocketAddrV4::new(dst_ip, dst_port);
    if let Err(e) = sock.send_to(&payload, dst).await {
        tracing::warn!(
            "UDP relay send_to {dst} failed (if_index={bind_if_index:?}, src_ip={bind_source_ip:?}): {e}"
        );
        return;
    }
    let mut buf = vec![0u8; 4096];
    if let Ok(Ok((n, _from))) =
        tokio::time::timeout(Duration::from_secs(4), sock.recv_from(&mut buf)).await
    {
        if n > 0 {
            let reply_pkt = build_ipv4_udp_packet_with_checksum(
                dst_ip,
                dst_port,
                src_ip,
                src_port,
                &buf[..n],
            );
            let _ = tx_back.try_send(reply_pkt);
        }
    }
}

enum ProxyOutcome {
    Completed,
    ClientTlsRejectedBeforeHttp(String),
    Http2OrGrpcUnsupported,
    Error(String),
}

enum UpstreamIo {
    Plain(tokio::net::TcpStream),
    Tls(tokio_native_tls::TlsStream<tokio::net::TcpStream>),
}

impl AsyncRead for UpstreamIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Read one or more HTTP/1.1 Keep-Alive requests from the decrypted MITM stream (or plaintext HTTP stream),
/// forward each upstream via `connect_anti_loop_tcp` (+ `tokio_native_tls` for HTTPS) so traffic
#[derive(Debug, Clone, Default)]
struct TunConnSetupTimings {
    peek_ms: f64,
    proc_lookup_ms: f64,
    policy_eval_ms: f64,
    mitm_cert_ms: f64,
    mitm_client_tls_ms: f64,
}

fn build_tun_routing_timings(
    pipeline: &str,
    setup: Option<&TunConnSetupTimings>,
    upstream_dial_ms: f64,
    upstream_tls_ms: f64,
    upstream_ttfb_ms: f64,
    content_download_ms: f64,
    status_ok: bool,
) -> serde_json::Value {
    use crate::diagnostics::round2;
    let mut cursor = 0.0_f64;
    let mut stages = Vec::new();
    let mut local_sum = 0.0_f64;
    let mut net_sum = 0.0_f64;
    let mut push = |id: &str, label: &str, cat: &str, dur: f64, st: &str, detail: &str| {
        let d = round2(dur.max(0.0));
        let start = round2(cursor);
        cursor += d;
        if matches!(cat, "local" | "tun" | "mitm") {
            local_sum += d;
        } else {
            net_sum += d;
        }
        stages.push(serde_json::json!({
            "id": id,
            "label": label,
            "category": cat,
            "start_ms": start,
            "duration_ms": d,
            "status": st,
            "detail": detail,
        }));
    };

    if let Some(s) = setup {
        push("tun_peek", "TUN 首包 ClientHello/Host 嗅探", "tun", s.peek_ms, "ok", "smoltcp peek");
        push("tun_proc_lookup", "Windows 进程 PID 反查", "tun", s.proc_lookup_ms, "ok", "GetExtendedTcpTable");
        push("tun_policy_eval", "TUN 路由策略评估", "tun", s.policy_eval_ms, "ok", "rule match & anti-loop");
        if s.mitm_cert_ms > 0.0 || s.mitm_client_tls_ms > 0.0 {
            push("mitm_cert_mint", "MITM 叶子证书签发/缓存", "mitm", s.mitm_cert_ms, "ok", "leaf TLS cert");
            push("mitm_client_tls", "MITM 客户端 TLS 握手", "mitm", s.mitm_client_tls_ms, "ok", "tokio-rustls accept");
        }
    }
    push("upstream_dial", "上游防回环建连 (Proxy/NIC)", "proxy", upstream_dial_ms, "ok", "connect_anti_loop_tcp");
    if upstream_tls_ms > 0.0 {
        push("upstream_tls", "上游 TLS 握手", "tls", upstream_tls_ms, "ok", "native-tls connect");
    }
    push(
        "upstream_ttfb",
        "等待上游首字节 (TTFB)",
        "ttfb",
        upstream_ttfb_ms,
        if status_ok { "ok" } else { "error" },
        "write req + read resp headers",
    );
    push("content_download", "响应体转发与接收", "download", content_download_ms, "ok", "streaming body");

    serde_json::json!({
        "pipeline": pipeline,
        "local_overhead_ms": round2(local_sum),
        "network_overhead_ms": round2(net_sum),
        "total_ms": round2(local_sum + net_sum),
        "stages": stages,
    })
}

/// chains cleanly through `singbox_tun` without looping, stream response chunks incrementally back
/// to the Agent (recording real `ttft_ms`), and log each full exchange to SQLite!
#[allow(clippy::too_many_arguments)]
async fn proxy_http1_and_log<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    scheme: &str,
    host: &str,
    dst_ip: Ipv4Addr,
    port: u16,
    agent_id: &str,
    flow: &TunFlowContext,
    decision: &crate::tun::policy::PolicyDecision,
    plan: &TunRoutePlan,
    bind_if_index: Option<u32>,
    proxy_url: Option<&str>,
    outbound_tracker: &ActiveOutboundTracker,
    db: &Database,
    fingerprint_salt: &str,
    antigravity_pool: &AntigravityPoolManager,
    log_to_sqlite: bool,
    exclude_non_chat_metadata: bool,
    record_flow: &FlowRecorderFn,
    mut setup_timings: Option<TunConnSetupTimings>,
) -> ProxyOutcome {
    const MAX_LOG_ACCUM_BYTES: usize = 2 * 1024 * 1024;
    let mut handled_count: usize = 0;
    let mut leftover: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 8192];

    loop {
        let mut raw = std::mem::take(&mut leftover);
        let header_end;
        loop {
            if raw.starts_with(b"PRI * HTTP/2.0") {
                return if handled_count == 0 {
                    ProxyOutcome::Http2OrGrpcUnsupported
                } else {
                    ProxyOutcome::Completed
                };
            }
            if let Some(pos) = find_header_end(&raw) {
                header_end = pos;
                break;
            }
            if raw.len() > 65536 {
                return ProxyOutcome::Error("HTTP headers exceeded 64KB limit".to_string());
            }
            let read_timeout = if handled_count == 0 {
                Duration::from_secs(15)
            } else {
                Duration::from_secs(60)
            };
            let n = match tokio::time::timeout(read_timeout, stream.read(&mut tmp)).await {
                Ok(Ok(n)) if n > 0 => n,
                Ok(Ok(_)) => {
                    return if handled_count == 0 && raw.is_empty() && scheme == "https" {
                        ProxyOutcome::ClientTlsRejectedBeforeHttp(
                            "Client closed TLS stream before HTTP headers (likely untrusted CA or cert pinning)"
                                .to_string(),
                        )
                    } else if handled_count == 0 {
                        ProxyOutcome::Error(
                            "Client closed connection before HTTP headers".to_string(),
                        )
                    } else {
                        ProxyOutcome::Completed
                    };
                }
                Ok(Err(e)) => {
                    return if handled_count == 0 && raw.is_empty() && scheme == "https" {
                        ProxyOutcome::ClientTlsRejectedBeforeHttp(format!(
                            "Client TLS read error before HTTP headers: {e}"
                        ))
                    } else if handled_count == 0 {
                        ProxyOutcome::Error(format!("Read error from client stream: {e}"))
                    } else {
                        ProxyOutcome::Completed
                    };
                }
                Err(_) => {
                    return if handled_count == 0 {
                        ProxyOutcome::Error("Timeout reading HTTP headers from client".to_string())
                    } else {
                        ProxyOutcome::Completed
                    };
                }
            };
            raw.extend_from_slice(&tmp[..n]);
        }

        let head_str = String::from_utf8_lossy(&raw[..header_end]).to_string();
        let mut lines = head_str.split("\r\n");
        let Some(req_line) = lines.next() else {
            return ProxyOutcome::Error("Empty HTTP request line".to_string());
        };
        let mut parts = req_line.split_whitespace();
        let (Some(method_s), Some(path_s)) = (parts.next(), parts.next()) else {
            return ProxyOutcome::Error(format!("Malformed HTTP request line: {req_line}"));
        };
        let http_version = parts.next().unwrap_or("HTTP/1.1");
        let method = method_s.to_string();
        let path = path_s.to_string();

        let mut req_headers = BTreeMap::new();
        let mut ordered_headers: Vec<(String, String)> = Vec::new();
        let mut content_length: usize = 0;
        let mut is_chunked = false;
        let mut client_wants_close = http_version.eq_ignore_ascii_case("HTTP/1.0");
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let k_orig = k.trim().to_string();
                let kl = k_orig.to_ascii_lowercase();
                let val = v.trim().to_string();
                if kl == "content-length" {
                    content_length = val.parse().unwrap_or(0);
                } else if kl == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                    is_chunked = true;
                } else if kl == "connection" {
                    let vlc = val.to_ascii_lowercase();
                    if vlc.contains("close") {
                        client_wants_close = true;
                    } else if vlc.contains("keep-alive") {
                        client_wants_close = false;
                    }
                }
                req_headers.insert(kl, val.clone());
                ordered_headers.push((k_orig, val));
            }
        }

        let mut body_bytes = raw[header_end + 4..].to_vec();
        if is_chunked {
            while !chunked_body_finished(&body_bytes) && body_bytes.len() < 4 * 1024 * 1024 {
                let n = match tokio::time::timeout(Duration::from_secs(10), stream.read(&mut tmp)).await {
                    Ok(Ok(n)) if n > 0 => n,
                    _ => break,
                };
                body_bytes.extend_from_slice(&tmp[..n]);
            }
            if let Some(consumed) = chunked_consumed_len(&body_bytes) {
                if consumed < body_bytes.len() {
                    leftover = body_bytes.split_off(consumed);
                }
            }
            body_bytes = decode_chunked_body(&body_bytes);
        } else {
            while body_bytes.len() < content_length {
                let n = match tokio::time::timeout(Duration::from_secs(30), stream.read(&mut tmp)).await {
                    Ok(Ok(n)) if n > 0 => n,
                    _ => break,
                };
                body_bytes.extend_from_slice(&tmp[..n]);
            }
            if body_bytes.len() > content_length {
                leftover = body_bytes.split_off(content_length);
            }
        }

        // Determine whether this TUN MITM request should participate in the Antigravity multi-account pool
        let host_lc = host.to_ascii_lowercase();
        let is_ag_tun = agent_id.eq_ignore_ascii_case("antigravity")
            || host_lc.contains("cloudcode")
            || host_lc.contains("generativelanguage");
        let ag_rot_cfg = if is_ag_tun {
            db.run(|conn| queries::get_antigravity_rotation_config(conn))
                .await
                .ok()
        } else {
            None
        };
        let use_ag_pool = ag_rot_cfg
            .as_ref()
            .map(|c| c.enabled && c.inject_into_tun_mitm)
            .unwrap_or(false);
        let max_ag_attempts = if use_ag_pool {
            ag_rot_cfg
                .as_ref()
                .filter(|c| c.auto_retry_on_429)
                .map(|c| c.max_failover_attempts.clamp(1, 10))
                .unwrap_or(1)
        } else {
            1
        };
        let req_model: Option<String> = serde_json::from_slice::<serde_json::Value>(&body_bytes)
            .ok()
            .and_then(|v| {
                v.get("model")
                    .or_else(|| v.pointer("/request/model"))
                    .and_then(|m| m.as_str())
                    .map(str::to_string)
            });

        let started = Instant::now();
        let mut tried_ag_ids: Vec<String> = Vec::new();
        let mut active_ag_sel: Option<crate::antigravity_pool::SelectedAntigravityAccount> = None;
        let mut ag_reported_for_attempt;
        let mut pre_buffered_resp_body: Option<Vec<u8>> = None;

        let (
            mut upstream,
            local_p,
            upstream_dial_ms,
            upstream_tls_ms,
            upstream_ttfb_ms,
            resp_raw,
            resp_header_end,
            status_code,
            reason_phrase,
            resp_headers,
            resp_content_length,
            resp_is_chunked,
            hq_remaining,
        ) = 'ag_retry: {
            let mut attempt = 0usize;
            loop {
                ag_reported_for_attempt = false;
                if use_ag_pool {
                    match antigravity_pool
                        .select_account(db, req_model.as_deref(), None, &tried_ag_ids)
                        .await
                    {
                        Ok(Some(sel)) => {
                            req_headers.insert(
                                "x-gateway-antigravity-account-id".to_string(),
                                sel.account_id.clone(),
                            );
                            req_headers.insert(
                                "x-gateway-antigravity-account-name".to_string(),
                                sel.account_name.clone(),
                            );
                            req_headers.insert(
                                "x-gateway-antigravity-rotated".to_string(),
                                if sel.rotated || attempt > 0 {
                                    "true".to_string()
                                } else {
                                    "false".to_string()
                                },
                            );
                            active_ag_sel = Some(sel);
                        }
                        Ok(None) => {
                            active_ag_sel = None;
                        }
                        Err(e) => {
                            tracing::warn!("TUN Antigravity pool selection error: {e}");
                            active_ag_sel = None;
                        }
                    }
                }

                // Connect upstream via anti-loop TCP (proxy chain or source-IP + IP_UNICAST_IF -> upstream TUN / physical NIC)
                let bind_src_ip = plan
                    .next_hop_for_direct
                    .source_ipv4
                    .as_deref()
                    .and_then(|s| s.parse::<Ipv4Addr>().ok());
                let t_dial = Instant::now();
                let tcp_stream = match connect_anti_loop_tcp_egress(
                    dst_ip,
                    port,
                    Some(host),
                    bind_if_index,
                    bind_src_ip,
                    proxy_url,
                )
                .await
                {
                    Ok(s) => s,
                    Err(e) => {
                        return ProxyOutcome::Error(format!(
                            "Upstream anti-loop dial to {host} ({dst_ip}:{port}) failed: {e}"
                        ));
                    }
                };
                let upstream_dial_ms = t_dial.elapsed().as_secs_f64() * 1000.0;
                let local_p = tcp_stream.local_addr().map(|a| a.port()).unwrap_or(0);
                if local_p != 0 {
                    outbound_tracker.register(local_p, dst_ip, port);
                }

                let t_up_tls = Instant::now();
                let mut upstream = if scheme == "https" {
                    let Ok(connector) = native_tls::TlsConnector::new() else {
                        if local_p != 0 {
                            outbound_tracker.unregister(local_p, dst_ip, port);
                        }
                        return ProxyOutcome::Error(
                            "Failed to initialize native_tls connector".to_string(),
                        );
                    };
                    let tokio_conn = tokio_native_tls::TlsConnector::from(connector);
                    match tokio_conn.connect(host, tcp_stream).await {
                        Ok(tls) => UpstreamIo::Tls(tls),
                        Err(e) => {
                            if local_p != 0 {
                                outbound_tracker.unregister(local_p, dst_ip, port);
                            }
                            return ProxyOutcome::Error(format!(
                                "Upstream TLS handshake with {host} ({dst_ip}:{port}) failed: {e}"
                            ));
                        }
                    }
                } else {
                    UpstreamIo::Plain(tcp_stream)
                };
                let upstream_tls_ms = if scheme == "https" {
                    t_up_tls.elapsed().as_secs_f64() * 1000.0
                } else {
                    0.0
                };
                let t_up_ttfb = Instant::now();

                // Send HTTP/1.1 request to upstream (Connection: close on upstream keeps per-request framing clean;
                // Accept-Encoding: identity ensures readable body for logging & token counting)
                let host_header =
                    if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) {
                        host.to_string()
                    } else {
                        format!("{host}:{port}")
                    };
                let mut wire_req = format!("{method} {path} HTTP/1.1\r\nHost: {host_header}\r\n");
                for (k, v) in &ordered_headers {
                    let kl = k.to_ascii_lowercase();
                    if kl == "host"
                        || kl == "content-length"
                        || kl == "transfer-encoding"
                        || kl == "connection"
                        || kl == "accept-encoding"
                        || (active_ag_sel.is_some() && kl == "authorization")
                    {
                        continue;
                    }
                    wire_req.push_str(&format!("{k}: {v}\r\n"));
                }
                if let Some(ref sel) = active_ag_sel {
                    wire_req.push_str(&format!("Authorization: Bearer {}\r\n", sel.access_token));
                }
                wire_req.push_str("Accept-Encoding: identity\r\nConnection: close\r\n");
                if !body_bytes.is_empty() || matches!(method.as_str(), "POST" | "PUT" | "PATCH") {
                    wire_req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
                }
                wire_req.push_str("\r\n");

                if let Err(e) = upstream.write_all(wire_req.as_bytes()).await {
                    if local_p != 0 {
                        outbound_tracker.unregister(local_p, dst_ip, port);
                    }
                    return ProxyOutcome::Error(format!(
                        "Failed writing upstream HTTP headers: {e}"
                    ));
                }
                if !body_bytes.is_empty() {
                    if let Err(e) = upstream.write_all(&body_bytes).await {
                        if local_p != 0 {
                            outbound_tracker.unregister(local_p, dst_ip, port);
                        }
                        return ProxyOutcome::Error(format!(
                            "Failed writing upstream HTTP body: {e}"
                        ));
                    }
                }
                let _ = upstream.flush().await;

                // Read upstream HTTP/1.1 response headers
                let mut resp_raw = Vec::with_capacity(8192);
                let resp_header_end;
                loop {
                    let n = match tokio::time::timeout(
                        Duration::from_secs(60),
                        upstream.read(&mut tmp),
                    )
                    .await
                    {
                        Ok(Ok(n)) if n > 0 => n,
                        Ok(Ok(_)) => {
                            if local_p != 0 {
                                outbound_tracker.unregister(local_p, dst_ip, port);
                            }
                            return ProxyOutcome::Error(
                                "Upstream closed before sending HTTP headers".to_string(),
                            );
                        }
                        Ok(Err(e)) => {
                            if local_p != 0 {
                                outbound_tracker.unregister(local_p, dst_ip, port);
                            }
                            return ProxyOutcome::Error(format!("Upstream read error: {e}"));
                        }
                        Err(_) => {
                            if local_p != 0 {
                                outbound_tracker.unregister(local_p, dst_ip, port);
                            }
                            return ProxyOutcome::Error(
                                "Upstream HTTP response timeout".to_string(),
                            );
                        }
                    };
                    resp_raw.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = find_header_end(&resp_raw) {
                        resp_header_end = pos;
                        break;
                    }
                    if resp_raw.len() > 131_072 {
                        if local_p != 0 {
                            outbound_tracker.unregister(local_p, dst_ip, port);
                        }
                        return ProxyOutcome::Error(
                            "Upstream HTTP headers exceeded 128KB".to_string(),
                        );
                    }
                }

                let upstream_ttfb_ms = t_up_ttfb.elapsed().as_secs_f64() * 1000.0;
                let resp_head_str = String::from_utf8_lossy(&resp_raw[..resp_header_end]).to_string();
                let mut resp_lines = resp_head_str.split("\r\n");
                let status_line = resp_lines.next().unwrap_or("HTTP/1.1 502 Bad Gateway");
                let status_code: u16 = status_line
                    .split_whitespace()
                    .nth(1)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(502);
                let reason_phrase = status_line.splitn(3, ' ').nth(2).unwrap_or("OK").to_string();

                let mut resp_headers: Vec<(String, String)> = Vec::new();
                let mut resp_content_length: Option<usize> = None;
                let mut resp_is_chunked = false;
                let mut hq_remaining: Option<f64> = None;
                for line in resp_lines {
                    if let Some((k, v)) = line.split_once(':') {
                        let k_orig = k.trim().to_string();
                        let kl = k_orig.to_ascii_lowercase();
                        let val = v.trim().to_string();
                        if kl == "content-length" {
                            resp_content_length = val.parse().ok();
                        } else if kl == "transfer-encoding"
                            && val.to_ascii_lowercase().contains("chunked")
                        {
                            resp_is_chunked = true;
                        } else if matches!(
                            kl.as_str(),
                            "x-antigravity-quota-remaining"
                                | "x-quota-remaining"
                                | "x-ratelimit-remaining-fraction"
                        ) {
                            hq_remaining = val.parse::<f64>().ok().map(|f| f.clamp(0.0, 1.0));
                        }
                        resp_headers.push((k_orig, val));
                    }
                }

                // Auto-failover on HTTP 429 before sending headers to the client
                if let Some(ref sel) = active_ag_sel {
                    if status_code == 429 {
                        let mut err_buf = resp_raw[resp_header_end + 4..].to_vec();
                        while err_buf.len() < 131_072 {
                            let n = match tokio::time::timeout(
                                Duration::from_secs(5),
                                upstream.read(&mut tmp),
                            )
                            .await
                            {
                                Ok(Ok(n)) if n > 0 => n,
                                _ => break,
                            };
                            err_buf.extend_from_slice(&tmp[..n]);
                        }
                        let decoded_err = if resp_is_chunked {
                            decode_chunked_body(&err_buf)
                        } else {
                            err_buf.clone()
                        };
                        let outcome = antigravity_pool
                            .report_request_outcome(
                                db,
                                &sel.account_id,
                                status_code,
                                hq_remaining,
                                Some(&decoded_err),
                                req_model.as_deref(),
                                None,
                            )
                            .await;
                        ag_reported_for_attempt = true;
                        if local_p != 0 {
                            outbound_tracker.unregister(local_p, dst_ip, port);
                        }
                        if let Ok(dec) = outcome {
                            if dec.should_retry_with_next && attempt + 1 < max_ag_attempts {
                                tried_ag_ids.push(sel.account_id.clone());
                                attempt += 1;
                                continue;
                            }
                        }
                        pre_buffered_resp_body = Some(err_buf);
                    }
                }

                break 'ag_retry (
                    upstream,
                    local_p,
                    upstream_dial_ms,
                    upstream_tls_ms,
                    upstream_ttfb_ms,
                    resp_raw,
                    resp_header_end,
                    status_code,
                    reason_phrase,
                    resp_headers,
                    resp_content_length,
                    resp_is_chunked,
                    hq_remaining,
                );
            }
        };

        let t_dl_start = Instant::now();
        let must_close_client =
            client_wants_close || (!resp_is_chunked && resp_content_length.is_none());
        let conn_hdr = if must_close_client { "close" } else { "keep-alive" };
        let mut wire_resp = format!(
            "HTTP/1.1 {} {}\r\nConnection: {}\r\n",
            status_code, reason_phrase, conn_hdr
        );
        for (k, v) in &resp_headers {
            let kn = k.to_ascii_lowercase();
            if kn == "connection" {
                continue;
            }
            wire_resp.push_str(&format!("{k}: {v}\r\n"));
        }
        wire_resp.push_str("\r\n");

        let mut client_write_err = stream.write_all(wire_resp.as_bytes()).await.is_err();

        // Stream response body incrementally to client while keeping a capped copy for SQLite logging
        let mut resp_body_log: Vec<u8>;
        let mut ttft_ms: Option<i64> = None;

        if let Some(buffered) = pre_buffered_resp_body.take() {
            ttft_ms = Some(started.elapsed().as_millis() as i64);
            let keep = buffered.len().min(MAX_LOG_ACCUM_BYTES);
            resp_body_log = buffered[..keep].to_vec();
            if !client_write_err && !buffered.is_empty() {
                if stream.write_all(&buffered).await.is_err() {
                    client_write_err = true;
                }
                let _ = stream.flush().await;
            }
        } else {
            let initial_body = &resp_raw[resp_header_end + 4..];
            resp_body_log = Vec::with_capacity(initial_body.len().min(MAX_LOG_ACCUM_BYTES));

            if !initial_body.is_empty() {
                ttft_ms = Some(started.elapsed().as_millis() as i64);
                let keep = initial_body.len().min(MAX_LOG_ACCUM_BYTES);
                resp_body_log.extend_from_slice(&initial_body[..keep]);
                if !client_write_err {
                    if let Some(cl) = resp_content_length {
                        let send_n = initial_body.len().min(cl);
                        if stream.write_all(&initial_body[..send_n]).await.is_err() {
                            client_write_err = true;
                        }
                    } else if stream.write_all(initial_body).await.is_err() {
                        client_write_err = true;
                    }
                    let _ = stream.flush().await;
                }
            }

            let mut total_forwarded = initial_body.len();
            if resp_is_chunked {
                let mut chunk_tail = initial_body.to_vec();
                while !chunked_body_finished(&chunk_tail) {
                    let n = match tokio::time::timeout(
                        Duration::from_secs(60),
                        upstream.read(&mut tmp),
                    )
                    .await
                    {
                        Ok(Ok(n)) if n > 0 => n,
                        _ => break,
                    };
                    if ttft_ms.is_none() {
                        ttft_ms = Some(started.elapsed().as_millis() as i64);
                    }
                    let chunk = &tmp[..n];
                    if resp_body_log.len() < MAX_LOG_ACCUM_BYTES {
                        let avail = MAX_LOG_ACCUM_BYTES - resp_body_log.len();
                        resp_body_log.extend_from_slice(&chunk[..n.min(avail)]);
                    }
                    chunk_tail.extend_from_slice(chunk);
                    if chunk_tail.len() > 64 * 1024 && !chunked_body_finished(&chunk_tail) {
                        let keep_tail = chunk_tail.len().saturating_sub(32);
                        chunk_tail.drain(..keep_tail);
                    }
                    if !client_write_err {
                        if stream.write_all(chunk).await.is_err() {
                            client_write_err = true;
                        } else {
                            let _ = stream.flush().await;
                        }
                    }
                }
            } else if let Some(cl) = resp_content_length {
                while total_forwarded < cl {
                    let n = match tokio::time::timeout(
                        Duration::from_secs(60),
                        upstream.read(&mut tmp),
                    )
                    .await
                    {
                        Ok(Ok(n)) if n > 0 => n,
                        _ => break,
                    };
                    if ttft_ms.is_none() {
                        ttft_ms = Some(started.elapsed().as_millis() as i64);
                    }
                    let need = (cl - total_forwarded).min(n);
                    let chunk = &tmp[..need];
                    total_forwarded += need;
                    if resp_body_log.len() < MAX_LOG_ACCUM_BYTES {
                        let avail = MAX_LOG_ACCUM_BYTES - resp_body_log.len();
                        resp_body_log.extend_from_slice(&chunk[..need.min(avail)]);
                    }
                    if !client_write_err {
                        if stream.write_all(chunk).await.is_err() {
                            client_write_err = true;
                        } else {
                            let _ = stream.flush().await;
                        }
                    }
                }
            } else {
                loop {
                    let n = match tokio::time::timeout(
                        Duration::from_secs(60),
                        upstream.read(&mut tmp),
                    )
                    .await
                    {
                        Ok(Ok(n)) if n > 0 => n,
                        _ => break,
                    };
                    if ttft_ms.is_none() {
                        ttft_ms = Some(started.elapsed().as_millis() as i64);
                    }
                    let chunk = &tmp[..n];
                    if resp_body_log.len() < MAX_LOG_ACCUM_BYTES {
                        let avail = MAX_LOG_ACCUM_BYTES - resp_body_log.len();
                        resp_body_log.extend_from_slice(&chunk[..n.min(avail)]);
                    }
                    if !client_write_err {
                        if stream.write_all(chunk).await.is_err() {
                            client_write_err = true;
                        } else {
                            let _ = stream.flush().await;
                        }
                    }
                }
            }
        }

        if local_p != 0 {
            outbound_tracker.unregister(local_p, dst_ip, port);
        }

        let latency_ms = started.elapsed().as_millis() as i64;
        let content_download_ms = t_dl_start.elapsed().as_secs_f64() * 1000.0;
        let conn_setup = setup_timings.take();
        let decoded_resp_body = if resp_is_chunked {
            decode_chunked_body(&resp_body_log)
        } else {
            resp_body_log
        };

        // Passively report request outcome & sync quota from Antigravity responses
        if let Some(ref sel) = active_ag_sel {
            if !ag_reported_for_attempt {
                let _ = antigravity_pool
                    .report_request_outcome(
                        db,
                        &sel.account_id,
                        status_code,
                        hq_remaining,
                        Some(&decoded_resp_body),
                        req_model.as_deref(),
                        None,
                    )
                    .await;
            }
        } else if is_ag_tun {
            if let Some(ref cfg) = ag_rot_cfg {
                if cfg.auto_sync_quota_from_responses && cfg.active_account_id.is_some() {
                    if let Some(aid) = cfg.active_account_id.as_deref() {
                        if crate::antigravity_pool::AntigravityPoolManager::parse_antigravity_quota_payload(
                            &decoded_resp_body,
                        )
                        .is_some()
                        {
                            let _ = antigravity_pool
                                .report_request_outcome(
                                    db,
                                    aid,
                                    status_code,
                                    hq_remaining,
                                    Some(&decoded_resp_body),
                                    req_model.as_deref(),
                                    None,
                                )
                                .await;
                        }
                    }
                }
            }
        }

        let should_skip_non_chat = exclude_non_chat_metadata
            && crate::attribution::is_background_control_endpoint(&path, &method);

        if !log_to_sqlite || should_skip_non_chat {
            let note = if should_skip_non_chat {
                Some((
                    "debug",
                    format!(
                        "Excluded non-chat metadata/telemetry endpoint ({method} {path} on {host}); forwarded cleanly without SQLite logging"
                    ),
                ))
            } else {
                None
            };
            record_flow(build_live_event(flow, decision, plan, None, note), false);
        } else {
            let pipeline_name = if decision.mitm_decrypt {
                "tun_mitm"
            } else {
                "tun_plain"
            };
            let rt_json = build_tun_routing_timings(
                pipeline_name,
                conn_setup.as_ref(),
                upstream_dial_ms,
                upstream_tls_ms,
                upstream_ttfb_ms,
                content_download_ms,
                (200..400).contains(&status_code),
            );
            match ingest_tun_captured_exchange_with_timings(
                db,
                fingerprint_salt,
                TunCapturedHttpExchange {
                    agent_id: agent_id.to_string(),
                    process_name: flow.process_name.clone(),
                    pid: flow.pid,
                    capture_mode: decision.capture_mode.clone(),
                    matched_rule_name: decision.matched_rule_name.clone(),
                    sni_or_host: host.to_string(),
                    method,
                    path,
                    status_code,
                    request_headers: req_headers,
                    request_body: String::from_utf8(body_bytes).ok(),
                    response_body: String::from_utf8(decoded_resp_body).ok(),
                    latency_ms,
                    ttft_ms,
                    client_ip: Some(flow.src_ip.to_string()),
                },
                Some(rt_json),
            )
            .await
            {
                Ok(receipt) => {
                    record_flow(
                        build_live_event(flow, decision, plan, Some(receipt.request_id), None),
                        true,
                    );
                }
                Err(e) => {
                    record_flow(
                        build_live_event(
                            flow,
                            decision,
                            plan,
                            None,
                            Some(("error", format!("SQLite log ingestion failed: {e}"))),
                        ),
                        false,
                    );
                }
            }
        }

        handled_count += 1;
        if must_close_client || client_write_err {
            return ProxyOutcome::Completed;
        }
    }
}

fn chunked_consumed_len(raw: &[u8]) -> Option<usize> {
    let mut pos = 0usize;
    while pos < raw.len() {
        let rel_crlf = raw[pos..].windows(2).position(|w| w == b"\r\n")?;
        let size_str = String::from_utf8_lossy(&raw[pos..pos + rel_crlf]);
        let hex_part = size_str.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16).ok()?;
        pos += rel_crlf + 2;
        if chunk_len == 0 {
            // Skip optional trailers until empty \r\n line
            while pos < raw.len() {
                if raw[pos..].starts_with(b"\r\n") {
                    return Some(pos + 2);
                }
                let tr_end = raw[pos..].windows(2).position(|w| w == b"\r\n")?;
                pos += tr_end + 2;
            }
            return None;
        }
        if pos + chunk_len + 2 > raw.len() {
            return None;
        }
        pos += chunk_len + 2;
    }
    None
}

fn chunked_body_finished(raw: &[u8]) -> bool {
    chunked_consumed_len(raw).is_some()
        || raw == b"0\r\n\r\n"
        || raw.ends_with(b"\r\n0\r\n\r\n")
}

fn decode_chunked_body(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < raw.len() {
        let Some(rel_crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_str = String::from_utf8_lossy(&raw[pos..pos + rel_crlf]);
        let hex_part = size_str.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(hex_part, 16) else {
            break;
        };
        pos += rel_crlf + 2;
        if chunk_len == 0 || pos + chunk_len > raw.len() {
            break;
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len + 2; // skip trailing \r\n
    }
    if out.is_empty() {
        raw.to_vec()
    } else {
        out
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn build_live_event(
    flow: &TunFlowContext,
    decision: &crate::tun::policy::PolicyDecision,
    plan: &TunRoutePlan,
    logged_request_id: Option<String>,
    override_level_reason: Option<(&str, String)>,
) -> TunFlowEvent {
    let next_hop = match decision.action {
        PolicyAction::BypassPhysical => plan.next_hop_for_anti_loop.target.clone(),
        PolicyAction::BlockQuic => "DROP (QUIC -> TCP/443)".to_string(),
        PolicyAction::Block => "BLOCKED".to_string(),
        _ => plan.next_hop_for_direct.target.clone(),
    };
    let (level, reason) = match override_level_reason {
        Some((lvl, msg)) => (lvl.to_string(), msg),
        None => (derive_flow_level(decision, false), decision.reason.clone()),
    };
    TunFlowEvent {
        id: Uuid::new_v4().to_string(),
        timestamp: Utc::now().to_rfc3339(),
        level,
        mode: "system".to_string(),
        pid: flow.pid,
        process_name: flow.process_name.clone(),
        protocol: flow.protocol.clone(),
        src: format!("{}:{}", flow.src_ip, flow.src_port),
        dst: format!("{}:{}", flow.dst_ip, flow.dst_port),
        domain: flow.domain.clone(),
        l3_winning_interface: format!("{} (metric={})", plan.llm_tun_name, plan.llm_tun_metric),
        action: decision.action,
        capture_mode: decision.capture_mode.clone(),
        mitm_decrypt: decision.mitm_decrypt,
        attributed_agent_id: decision.attributed_agent_id.clone(),
        matched_rule_name: decision.matched_rule_name.clone(),
        loop_guard_triggered: decision.loop_guard_triggered,
        pinning_fallback_triggered: decision.pinning_fallback_triggered,
        quic_downgrade_triggered: decision.quic_downgrade_triggered,
        next_hop,
        hop_path: vec![
            format!("Host App ({})", flow.process_name),
            format!("{} (Wintun Live)", plan.llm_tun_name),
            format!("{:?}", decision.action),
        ],
        reason,
        logged_request_id,
    }
}
