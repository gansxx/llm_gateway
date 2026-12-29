use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

use crate::error::GatewayError;
use crate::routing::pattern_matches;
use crate::tun::singbox::{InterfaceKind, NetworkInterfaceInfo, TunRoutePlan, VirtualRouteEntry};

/// Create a `std::process::Command` detached from the parent console's Ctrl+C signal group
/// (`CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP` on Windows) so child `netsh`/`powershell`
/// rollback commands can never be aborted by a second Ctrl+C press during shutdown.
pub fn new_detached_command(program: &str) -> Command {
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
    }
    cmd
}

#[cfg(windows)]
extern "system" {
    fn SetConsoleCtrlHandler(
        handler: Option<unsafe extern "system" fn(u32) -> i32>,
        add: i32,
    ) -> i32;
}

#[cfg(windows)]
type WinCtrlCallback = Arc<dyn Fn(u32, bool) + Send + Sync + 'static>;

#[cfg(windows)]
static WIN_CTRL_CALLBACK: OnceLock<WinCtrlCallback> = OnceLock::new();
#[cfg(windows)]
static WIN_CTRL_DISPATCHED: AtomicBool = AtomicBool::new(false);

#[cfg(windows)]
unsafe extern "system" fn windows_console_ctrl_handler(ctrl_type: u32) -> i32 {
    // CTRL_C_EVENT = 0, CTRL_BREAK_EVENT = 1, CTRL_CLOSE_EVENT = 2,
    // CTRL_LOGOFF_EVENT = 5, CTRL_SHUTDOWN_EVENT = 6
    let is_force_close = matches!(ctrl_type, 2 | 5 | 6);
    if !WIN_CTRL_DISPATCHED.swap(true, Ordering::SeqCst) {
        if let Some(cb) = WIN_CTRL_CALLBACK.get() {
            cb(ctrl_type, is_force_close);
        }
    }
    // Always return TRUE (1) for Ctrl+C / Ctrl+Break so repeated Ctrl+C presses during
    // route/forwarding rollback never kill the gateway mid-restore.
    1
}

/// Install a persistent Windows console control handler covering `CTRL_C_EVENT`, `CTRL_BREAK_EVENT`,
/// `CTRL_CLOSE_EVENT`, `CTRL_LOGOFF_EVENT`, and `CTRL_SHUTDOWN_EVENT`.
/// The callback receives `(ctrl_type, is_force_close)`.
#[cfg(windows)]
pub fn install_windows_ctrl_handler(
    on_signal: Arc<dyn Fn(u32, bool) + Send + Sync + 'static>,
) -> bool {
    let _ = WIN_CTRL_CALLBACK.set(on_signal);
    unsafe { SetConsoleCtrlHandler(Some(windows_console_ctrl_handler), 1) != 0 }
}

#[cfg(not(windows))]
pub fn install_windows_ctrl_handler(
    _on_signal: Arc<dyn Fn(u32, bool) + Send + Sync + 'static>,
) -> bool {
    false
}

/// Check whether the current process is running with Administrator / elevated privileges.
#[cfg(windows)]
pub fn is_elevated_admin() -> bool {
    use std::mem::{size_of, zeroed};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation: TOKEN_ELEVATION = zeroed();
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut _,
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

#[cfg(not(windows))]
pub fn is_elevated_admin() -> bool {
    false
}

/// Relaunch the current executable with Windows UAC elevation (`runas`).
/// Returns:
/// - `Ok(true)` if the user accepted the UAC prompt and the elevated process started.
/// - `Ok(false)` if the user cancelled/denied the UAC prompt.
/// - `Err(...)` if launching failed for another reason.
#[cfg(windows)]
pub fn relaunch_elevated_for_tun(auto_start_tun: bool) -> Result<bool, String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    fn to_wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    let exe_path = std::env::current_exe()
        .map_err(|e| format!("Failed to locate current executable: {e}"))?;
    let cwd = std::env::current_dir().ok();

    let verb_w = to_wide(OsStr::new("runas"));
    let exe_w = to_wide(exe_path.as_os_str());
    let params_str = if auto_start_tun { "--auto-start-tun" } else { "" };
    let params_w = to_wide(OsStr::new(params_str));
    let cwd_w = cwd.as_ref().map(|p| to_wide(p.as_os_str()));

    let res = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb_w.as_ptr(),
            exe_w.as_ptr(),
            if params_str.is_empty() {
                std::ptr::null()
            } else {
                params_w.as_ptr()
            },
            cwd_w
                .as_ref()
                .map(|v| v.as_ptr())
                .unwrap_or(std::ptr::null()),
            SW_SHOWNORMAL,
        )
    } as isize;

    if res > 32 {
        return Ok(true);
    }

    let last_err = unsafe { GetLastError() };
    // ERROR_CANCELLED = 1223, SE_ERR_ACCESSDENIED = 5
    if last_err == 1223 || res == 5 {
        return Ok(false);
    }

    Err(format!(
        "ShellExecuteW(runas) failed (code={res}, win32_err={last_err})"
    ))
}

#[cfg(not(windows))]
pub fn relaunch_elevated_for_tun(_auto_start_tun: bool) -> Result<bool, String> {
    Err("Windows UAC elevation is only supported on Windows".to_string())
}

/// Resolve `(pid, process_name, full_exe_path)` owning a local IPv4 TCP or UDP port on Windows
/// using `GetExtendedTcpTable` / `GetExtendedUdpTable` + `QueryFullProcessImageNameW`.
#[cfg(windows)]
pub fn resolve_process_by_local_port(local_port: u16, proto: &str) -> Option<(u32, String, String)> {
    let pid = if proto.eq_ignore_ascii_case("udp") {
        find_udp_pid_by_local_port(local_port)?
    } else {
        find_tcp_pid_by_local_port(local_port)?
    };
    let exe_path = query_process_image_path(pid).unwrap_or_else(|| format!("pid-{pid}"));
    let process_name = std::path::Path::new(&exe_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&exe_path)
        .to_string();
    Some((pid, process_name, exe_path))
}

#[cfg(not(windows))]
pub fn resolve_process_by_local_port(_local_port: u16, _proto: &str) -> Option<(u32, String, String)> {
    None
}

#[cfg(windows)]
fn find_tcp_pid_by_local_port(local_port: u16) -> Option<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    unsafe {
        let mut size: u32 = 0;
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let res = GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut _,
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if res != 0 {
            return None;
        }
        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let count = table.dwNumEntries as usize;
        let rows_ptr = table.table.as_ptr();
        for i in 0..count {
            let row: &MIB_TCPROW_OWNER_PID = &*rows_ptr.add(i);
            let port = u16::from_be((row.dwLocalPort & 0xffff) as u16);
            if port == local_port {
                return Some(row.dwOwningPid);
            }
        }
    }
    None
}

#[cfg(windows)]
fn find_udp_pid_by_local_port(local_port: u16) -> Option<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedUdpTable, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    unsafe {
        let mut size: u32 = 0;
        GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let res = GetExtendedUdpTable(
            buf.as_mut_ptr() as *mut _,
            &mut size,
            0,
            AF_INET as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if res != 0 {
            return None;
        }
        let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
        let count = table.dwNumEntries as usize;
        let rows_ptr = table.table.as_ptr();
        for i in 0..count {
            let row: &MIB_UDPROW_OWNER_PID = &*rows_ptr.add(i);
            let port = u16::from_be((row.dwLocalPort & 0xffff) as u16);
            if port == local_port {
                return Some(row.dwOwningPid);
            }
        }
    }
    None
}

#[cfg(windows)]
fn query_process_image_path(pid: u32) -> Option<String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(handle);
        if ok != 0 && len > 0 {
            Some(String::from_utf16_lossy(&buf[..len as usize]))
        } else {
            None
        }
    }
}

/// Probe whether a configured local proxy URL (e.g. `http://127.0.0.1:7890`) is actually listening.
/// Used once at System TUN startup so unreachable ports do not stall every connection.
pub fn probe_proxy_reachable(proxy_url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(proxy_url.trim()) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let default_port = if parsed.scheme().starts_with("socks") {
        1080
    } else {
        7890
    };
    let port = parsed.port().unwrap_or(default_port);
    let Ok(addrs) = (host, port).to_socket_addrs() else {
        return false;
    };
    for addr in addrs {
        if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok() {
            return true;
        }
    }
    false
}

/// Parse Windows registry `ProxyServer` string into a normalized proxy URL.
/// Handles formats such as:
/// - `"127.0.0.1:10808"`
/// - `"http://127.0.0.1:10808"`
/// - `"socks5://127.0.0.1:10808"`
/// - `"http=127.0.0.1:7890;https=127.0.0.1:7890"`
/// - `"https=127.0.0.1:10808;socks=127.0.0.1:10808"`
/// - `"socks=127.0.0.1:1080"`
pub fn parse_windows_proxy_server(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let normalize_endpoint = |scheme: &str, addr: &str| -> Option<String> {
        let a = addr.trim();
        if a.is_empty() {
            return None;
        }
        let candidate = if a.contains("://") {
            a.to_string()
        } else {
            format!("{scheme}://{a}")
        };
        let parsed = url::Url::parse(&candidate).ok()?;
        let host = parsed.host_str()?;
        if host.is_empty() || parsed.port_or_known_default().is_none() {
            return None;
        }
        Some(candidate.trim_end_matches('/').to_string())
    };

    if trimmed.contains('=') {
        let mut https_ep: Option<String> = None;
        let mut http_ep: Option<String> = None;
        let mut socks_ep: Option<String> = None;

        for part in trimmed.split(';') {
            let p = part.trim();
            if let Some((proto, addr)) = p.split_once('=') {
                let proto_lc = proto.trim().to_ascii_lowercase();
                match proto_lc.as_str() {
                    "https" => {
                        if https_ep.is_none() {
                            https_ep = normalize_endpoint("http", addr);
                        }
                    }
                    "http" => {
                        if http_ep.is_none() {
                            http_ep = normalize_endpoint("http", addr);
                        }
                    }
                    "socks" | "socks5" | "socks4" => {
                        if socks_ep.is_none() {
                            socks_ep = normalize_endpoint("socks5", addr);
                        }
                    }
                    _ => {}
                }
            }
        }
        return https_ep.or(http_ep).or(socks_ep);
    }

    normalize_endpoint("http", trimmed)
}

/// Detect the active Windows system proxy configured in `HKCU\...\Internet Settings`.
#[cfg(windows)]
pub fn detect_windows_system_proxy() -> Option<String> {
    let ps_cmd = r#"
$p = Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
if ($p -and $p.ProxyEnable -eq 1 -and $p.ProxyServer) {
    Write-Output $p.ProxyServer
}
"#;
    let output = new_detached_command("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", ps_cmd])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    parse_windows_proxy_server(&text)
}

#[cfg(not(windows))]
pub fn detect_windows_system_proxy() -> Option<String> {
    None
}

/// Resolve a reachable local upstream proxy URL.
/// 1. If `configured` is non-empty and reachable, return it directly.
/// 2. If `allow_auto_discover` is true, check Windows System Proxy and common loopback proxy ports.
pub fn resolve_reachable_host_proxy(
    configured: Option<&str>,
    allow_auto_discover: bool,
) -> Option<String> {
    if let Some(cfg_url) = configured.map(str::trim).filter(|s| !s.is_empty()) {
        if probe_proxy_reachable(cfg_url) {
            return Some(cfg_url.to_string());
        }
    }

    if !allow_auto_discover {
        return None;
    }

    if let Some(sys_proxy) = detect_windows_system_proxy() {
        if probe_proxy_reachable(&sys_proxy) {
            return Some(sys_proxy);
        }
    }

    const COMMON_LOOPBACK_PROXIES: &[&str] = &[
        "http://127.0.0.1:10808",
        "http://127.0.0.1:10809",
        "http://127.0.0.1:7890",
        "http://127.0.0.1:7897",
        "socks5://127.0.0.1:10808",
        "socks5://127.0.0.1:2080",
    ];
    for candidate in COMMON_LOOPBACK_PROXIES {
        if probe_proxy_reachable(candidate) {
            return Some((*candidate).to_string());
        }
    }

    None
}

/// Dial an outbound TCP stream while preventing routing loops (IP fallback variant).
pub async fn connect_anti_loop_tcp(
    dst_ip: Ipv4Addr,
    dst_port: u16,
    bind_if_index: Option<u32>,
    proxy_url: Option<&str>,
) -> std::io::Result<TcpStream> {
    connect_anti_loop_tcp_with_domain(dst_ip, dst_port, None, bind_if_index, proxy_url).await
}

/// Dial an outbound TCP stream while preventing routing loops.
/// When dialing through an HTTP `CONNECT` or SOCKS5 proxy, prefers the extracted TLS SNI / HTTP
/// `domain` over the raw `dst_ip` so ISP DNS-poisoned IPs never break OAuth / upstream handshakes.
pub async fn connect_anti_loop_tcp_with_domain(
    dst_ip: Ipv4Addr,
    dst_port: u16,
    domain: Option<&str>,
    bind_if_index: Option<u32>,
    proxy_url: Option<&str>,
) -> std::io::Result<TcpStream> {
    // Never bind public traffic to Loopback interface index 1 (causes WSAENETUNREACH / 10051)
    let safe_if_index = bind_if_index.filter(|&idx| idx > 1);
    let domain_clean = domain
        .map(str::trim)
        .filter(|d| !d.is_empty() && !d.contains(char::is_whitespace));

    // Strategy 1: Loopback proxy chain into sing-box / v2rayN mixed/HTTP/SOCKS5 inbound
    if let Some(raw_proxy) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(parsed) = url::Url::parse(raw_proxy) {
            if let Some(host) = parsed.host_str() {
                let is_socks5 = parsed.scheme().eq_ignore_ascii_case("socks5")
                    || parsed.scheme().eq_ignore_ascii_case("socks5h");
                let port = parsed
                    .port()
                    .unwrap_or(if is_socks5 { 1080 } else { 7890 });

                if let Ok(Ok(mut stream)) =
                    tokio::time::timeout(Duration::from_secs(2), TcpStream::connect((host, port)))
                        .await
                {
                    if is_socks5 {
                        if socks5_connect_target(&mut stream, dst_ip, dst_port, domain_clean)
                            .await
                            .is_ok()
                        {
                            return Ok(stream);
                        }
                    } else {
                        let target = domain_clean
                            .map(|d| format!("{d}:{dst_port}"))
                            .unwrap_or_else(|| format!("{dst_ip}:{dst_port}"));
                        let connect_req = format!(
                            "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Connection: Keep-Alive\r\n\r\n"
                        );
                        if stream.write_all(connect_req.as_bytes()).await.is_ok() {
                            let mut reader = BufReader::new(&mut stream);
                            let mut status_line = String::new();
                            if reader.read_line(&mut status_line).await.is_ok()
                                && status_line.contains(" 200")
                            {
                                loop {
                                    let mut line = String::new();
                                    match reader.read_line(&mut line).await {
                                        Ok(0) | Err(_) => break,
                                        Ok(_) if line == "\r\n" || line == "\n" => break,
                                        Ok(_) => {}
                                    }
                                }
                                return Ok(stream);
                            }
                        }
                    }
                }
                tracing::warn!(
                    "Upstream proxy {} unavailable for {} ({}:{}); falling back to IP_UNICAST_IF (if_index={:?})",
                    raw_proxy,
                    domain_clean.unwrap_or("-"),
                    dst_ip,
                    dst_port,
                    safe_if_index
                );
            }
        }
    }

    // Strategy 2: Async TcpSocket bound to specific interface index via IP_UNICAST_IF (Windows)
    let dst = SocketAddr::V4(SocketAddrV4::new(dst_ip, dst_port));
    #[cfg(windows)]
    if let Some(if_idx) = safe_if_index {
        let sock = TcpSocket::new_v4()?;
        set_socket_unicast_if(&sock, if_idx)?;
        return tokio::time::timeout(Duration::from_secs(10), sock.connect(dst))
            .await
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("Timed out connecting to {dst} via if_index={if_idx}"),
                )
            })?;
    }

    tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(dst))
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("Timed out connecting to {dst}"),
            )
        })?
}

async fn socks5_connect_target(
    stream: &mut TcpStream,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    domain: Option<&str>,
) -> std::io::Result<()> {
    // Greeting: VER=5, NMETHODS=1, METHOD=0 (No Auth)
    stream.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut method_resp = [0u8; 2];
    stream.read_exact(&mut method_resp).await?;
    if method_resp[0] != 0x05 || method_resp[1] != 0x00 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "SOCKS5 rejected no-auth greeting",
        ));
    }

    // CONNECT request: prefer ATYP=0x03 (domain name) when available and <= 255 bytes
    let mut req = Vec::with_capacity(262);
    if let Some(d) = domain.filter(|d| !d.is_empty() && d.len() <= 255) {
        req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, d.len() as u8]);
        req.extend_from_slice(d.as_bytes());
    } else {
        req.extend_from_slice(&[0x05, 0x01, 0x00, 0x01]);
        req.extend_from_slice(&dst_ip.octets());
    }
    req.extend_from_slice(&dst_port.to_be_bytes());
    stream.write_all(&req).await?;

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[1] != 0x00 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            format!("SOCKS5 CONNECT failed with code {}", hdr[1]),
        ));
    }
    let addr_len = match hdr[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await?;
            l[0] as usize + 2
        }
        _ => 0,
    };
    if addr_len > 0 {
        let mut discard = vec![0u8; addr_len];
        stream.read_exact(&mut discard).await?;
    }
    Ok(())
}

/// Bind an ephemeral UDP socket pinned via `IP_UNICAST_IF` (never Loopback 1) for DNS/UDP relay.
pub fn bind_anti_loop_udp(bind_if_index: Option<u32>) -> std::io::Result<UdpSocket> {
    let std_sock = std::net::UdpSocket::bind("0.0.0.0:0")?;
    let safe_if = bind_if_index.filter(|&idx| idx > 1);
    #[cfg(windows)]
    if let Some(if_idx) = safe_if {
        set_socket_unicast_if(&std_sock, if_idx)?;
    }
    let _ = safe_if;
    std_sock.set_nonblocking(true)?;
    UdpSocket::from_std(std_sock)
}

#[cfg(windows)]
fn set_socket_unicast_if<S: std::os::windows::io::AsRawSocket>(
    sock: &S,
    if_index: u32,
) -> std::io::Result<()> {
    use std::mem::size_of;
    use windows_sys::Win32::Networking::WinSock::{setsockopt, IPPROTO_IP, IP_UNICAST_IF, SOCKET};

    let raw = sock.as_raw_socket() as SOCKET;
    let if_be = if_index.to_be();
    let res = unsafe {
        setsockopt(
            raw,
            IPPROTO_IP,
            IP_UNICAST_IF,
            &if_be as *const u32 as *const u8,
            size_of::<u32>() as i32,
        )
    };
    if res != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Strictly read-only discovery of real Windows host IPv4 network interfaces & default routes.
/// Used ONLY when activating `mode == "system"` so `IP_UNICAST_IF` binds to real host `if_index`
/// values (Connected physical NIC and/or live `singbox_tun`) instead of disconnected or virtual NICs!
#[cfg(windows)]
pub fn discover_windows_host_interfaces(
    sing_box_patterns: &[String],
    llm_tun_name: &str,
) -> Vec<NetworkInterfaceInfo> {
    let ps_cmd = r#"
$addrs = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '169.254.*' }
$ifaces = Get-NetIPInterface -AddressFamily IPv4 -ErrorAction SilentlyContinue
$routes = Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/0','0.0.0.0/1','128.0.0.0/1','127.0.0.0/8') }
$out = foreach ($a in $addrs) {
    $ifObj = $ifaces | Where-Object { $_.ifIndex -eq $a.InterfaceIndex } | Select-Object -First 1
    if (-not $ifObj -or $ifObj.ConnectionState -ne 'Connected') { continue }
    $ifMetric = if ($null -ne $ifObj.InterfaceMetric) { [int]$ifObj.InterfaceMetric } else { 0 }
    $rtList = @($routes | Where-Object { $_.ifIndex -eq $a.InterfaceIndex } | ForEach-Object {
        @{ destination_cidr = $_.DestinationPrefix; gateway = $_.NextHop; metric = ($ifMetric + [int]$_.RouteMetric) }
    })
    [PSCustomObject]@{
        name = $a.InterfaceAlias
        if_index = [int]$a.InterfaceIndex
        ipv4 = $a.IPAddress
        prefix_len = [int]$a.PrefixLength
        metric = $ifMetric
        routes = $rtList
    }
}
$out | ConvertTo-Json -Depth 4 -Compress
"#;

    let Ok(output) = new_detached_command("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", ps_cmd])
        .output()
    else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if text.is_empty() {
        return Vec::new();
    }
    let parsed: serde_json::Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    let items = match parsed {
        serde_json::Value::Array(arr) => arr,
        obj @ serde_json::Value::Object(_) => vec![obj],
        _ => return Vec::new(),
    };

    let virtual_skip_prefixes = [
        "vethernet",
        "hyper-v",
        "wsl",
        "tailscale",
        "zerotier",
        "wireguard",
        "vmware",
        "virtualbox",
    ];

    let mut result = Vec::new();
    for item in items {
        let name = item["name"].as_str().unwrap_or("").to_string();
        if name.is_empty() || name.eq_ignore_ascii_case(llm_tun_name) {
            continue;
        }
        let if_index = item["if_index"].as_u64().unwrap_or(0) as u32;
        let ipv4 = item["ipv4"].as_str().unwrap_or("0.0.0.0").to_string();
        let prefix_len = item["prefix_len"].as_u64().unwrap_or(24) as u8;
        let metric = item["metric"].as_u64().unwrap_or(10) as u32;
        let name_lc = name.to_ascii_lowercase();

        let kind = if ipv4.starts_with("127.") || name_lc.contains("loopback") {
            InterfaceKind::Loopback
        } else if sing_box_patterns.iter().any(|p| pattern_matches(p, &name)) {
            InterfaceKind::SingBoxTun
        } else if virtual_skip_prefixes.iter().any(|p| name_lc.contains(p)) {
            // Skip unrelated virtual/VPN adapters so they are never mistaken for PhysicalNic
            continue;
        } else {
            InterfaceKind::PhysicalNic
        };

        let mut routes = Vec::new();
        if let Some(rt_arr) = item["routes"].as_array() {
            for rt in rt_arr {
                let cidr = rt["destination_cidr"].as_str().unwrap_or("").to_string();
                let plen = cidr
                    .split_once('/')
                    .and_then(|(_, p)| p.parse::<u8>().ok())
                    .unwrap_or(0);
                routes.push(VirtualRouteEntry {
                    destination_cidr: cidr,
                    prefix_len: plen,
                    gateway: rt["gateway"].as_str().unwrap_or("0.0.0.0").to_string(),
                    interface_name: name.clone(),
                    if_index,
                    metric: rt["metric"].as_u64().unwrap_or(metric as u64) as u32,
                });
            }
        }

        result.push(NetworkInterfaceInfo {
            name,
            if_index,
            kind,
            ipv4,
            prefix_len,
            metric,
            routes,
        });
    }

    result
}

#[cfg(not(windows))]
pub fn discover_windows_host_interfaces(
    _sing_box_patterns: &[String],
    _llm_tun_name: &str,
) -> Vec<NetworkInterfaceInfo> {
    Vec::new()
}

/// Crash-safe rollback journal persisted before mutating host TUN routes or `singbox_tun` state.
/// Ensures that even if a previous run died or was poisoned by an older binary, the next startup
/// or manual rollback can recover the true pre-gateway `Forwarding` and `RouteMetric` values.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TunRollbackJournal {
    pub interface_name: String,
    pub installed_routes: Vec<(String, String)>,
    pub sing_box_if_index: Option<u32>,
    pub sing_box_interface_name: Option<String>,
    pub sing_box_gateway: Option<String>,
    pub original_singbox_forwarding_enabled: Option<bool>,
    pub original_singbox_route_metric: Option<u32>,
    pub applied_at: String,
}

pub fn default_rollback_journal_path() -> PathBuf {
    PathBuf::from("./data/tun_rollback_state.json")
}

pub fn save_rollback_journal(path: &Path, journal: &TunRollbackJournal) -> Result<(), GatewayError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    let json = serde_json::to_string_pretty(journal).map_err(|e| {
        GatewayError::InternalError(format!("Failed to serialize TUN rollback journal: {e}"))
    })?;
    std::fs::write(path, json).map_err(|e| {
        GatewayError::InternalError(format!(
            "Failed to write TUN rollback journal '{}': {e}",
            path.display()
        ))
    })
}

pub fn load_rollback_journal(path: &Path) -> Option<TunRollbackJournal> {
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str::<TunRollbackJournal>(&raw).ok()
}

pub fn remove_rollback_journal(path: &Path) {
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
}

/// Reconcile the true pre-gateway `(forwarding_enabled, route_metric)` for `singbox_tun`.
/// Protects against the "poisoned-state trap" where an interrupted prior run left
/// `Forwarding=Disabled` or `RouteMetric=10` behind on the host.
pub fn reconcile_original_singbox_state(
    live_forwarding: bool,
    live_metric: Option<u32>,
    prev_journal: Option<&TunRollbackJournal>,
    sb_if_index: u32,
    sb_name: Option<&str>,
) -> (bool, u32) {
    let matching_prev = prev_journal.filter(|j| {
        j.sing_box_if_index == Some(sb_if_index)
            || match (sb_name, j.sing_box_interface_name.as_deref()) {
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                _ => false,
            }
    });

    let orig_forwarding = if live_forwarding {
        true
    } else if matching_prev
        .and_then(|j| j.original_singbox_forwarding_enabled)
        == Some(true)
    {
        true
    } else {
        false
    };

    let orig_metric = if let Some(m) = matching_prev.and_then(|j| j.original_singbox_route_metric) {
        m
    } else if live_metric == Some(10) {
        // Known metric written by llm-gateway's equal-prefix coexistence mode when a legacy run
        // failed to roll back cleanly.
        0
    } else {
        live_metric.unwrap_or(0)
    };

    (orig_forwarding, orig_metric)
}

/// Parse `Forwarding : enabled/disabled` from `netsh interface ipv4 show interface <idx>`.
pub fn parse_netsh_forwarding_enabled(output: &str) -> Option<bool> {
    for line in output.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            if key == "forwarding" || key == "转发" {
                let val = v.trim().to_ascii_lowercase();
                if val == "enabled" || val == "已启用" {
                    return Some(true);
                }
                if val == "disabled" || val == "已禁用" {
                    return Some(false);
                }
            }
        }
    }
    None
}

/// Parse the `Met` (RouteMetric) column from `netsh interface ipv4 show route` matching `if_index` and `prefix`.
pub fn parse_netsh_route_metric(output: &str, if_index: u32, prefix: &str) -> Option<u32> {
    for line in output.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        // Format: Publish Type Met Prefix Idx Gateway/Interface Name
        if cols.len() >= 6 && cols[3] == prefix {
            if let Ok(idx) = cols[4].parse::<u32>() {
                if idx == if_index {
                    return cols[2].parse::<u32>().ok();
                }
            }
        }
    }
    None
}

/// Parse the gateway column from `netsh interface ipv4 show route` matching `if_index` and `prefix`.
pub fn parse_netsh_route_gateway(output: &str, if_index: u32, prefix: &str) -> Option<String> {
    for line in output.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 6 && cols[3] == prefix {
            if let Ok(idx) = cols[4].parse::<u32>() {
                if idx == if_index && cols[5].parse::<Ipv4Addr>().is_ok() {
                    return Some(cols[5].to_string());
                }
            }
        }
    }
    None
}

/// RAII Guard that installs Windows IPv4 address, metric, and priority routes on `llm-gw-tun`
/// and ALWAYS rolls them back on `rollback()` or `Drop` so host networking and `singbox_tun`
/// are never left broken.
pub struct HostRouteGuard {
    interface_name: String,
    installed_routes: Vec<(String, String)>,
    /// Optional `(sing_box_if_index, original_route_metric)` temporarily raised for equal-prefix `0.0.0.0/0` stacking.
    elevated_singbox_route: Option<(u32, u32)>,
    sing_box_gateway: Option<String>,
    /// Optional `sing_box_if_index` whose IPv4 `Forwarding` was temporarily disabled so `IP_UNICAST_IF` does not loop back into `llm-gw-tun`.
    disabled_singbox_forwarding: Option<u32>,
    journal_path: PathBuf,
    llm_routes_rolled_back: bool,
    rolled_back: bool,
}

impl HostRouteGuard {
    /// Apply IPv4 address, MTU/metric, and priority routes for the real host Wintun adapter.
    /// Automatically rolls back any partially applied routes if an error occurs.
    pub fn apply(
        interface_name: &str,
        tun_ipv4: &str,
        prefix_len: u8,
        mtu: u16,
        metric: u32,
        plan: &TunRoutePlan,
    ) -> Result<Self, GatewayError> {
        let mask = prefix_len_to_netmask(prefix_len);

        // 1. Configure metric, disable IPv4 DAD (`dadtransmits=0`) and set MTU BEFORE assigning IP
        //    so Windows immediately marks the static TUN IPv4 `Preferred` instead of `Tentative`.
        run_netsh(&[
            "interface",
            "ipv4",
            "set",
            "interface",
            interface_name,
            &format!("metric={metric}"),
            "dadtransmits=0",
            "store=active",
        ])?;
        let _ = run_netsh(&[
            "interface",
            "ipv4",
            "set",
            "subinterface",
            interface_name,
            &format!("mtu={mtu}"),
            "store=active",
        ]);

        // 2. Configure static IPv4 on the Wintun adapter
        run_netsh(&[
            "interface",
            "ipv4",
            "set",
            "address",
            &format!("name={interface_name}"),
            "source=static",
            &format!("address={tun_ipv4}"),
            &format!("mask={mask}"),
            "store=active",
        ])?;

        let journal_path = default_rollback_journal_path();
        let prev_journal = load_rollback_journal(&journal_path);

        let mut guard = Self {
            interface_name: interface_name.to_string(),
            installed_routes: Vec::new(),
            elevated_singbox_route: None,
            sing_box_gateway: None,
            disabled_singbox_forwarding: None,
            journal_path: journal_path.clone(),
            llm_routes_rolled_back: false,
            rolled_back: false,
        };

        // 3. When using equal-prefix 0.0.0.0/0 stacking with singbox_tun:
        //    - Reconcile the TRUE pre-gateway Forwarding/RouteMetric using live state + any prior journal
        //      so a previously interrupted Ctrl+C never traps singbox_tun in a poisoned state.
        //    - Apply temporary overrides ONLY to `store=active` (never poisoning PersistentStore!).
        let uses_default_zero = plan
            .installed_routes
            .iter()
            .any(|r| r.destination_cidr == "0.0.0.0/0");
        let mut orig_sb_fwd_for_journal: Option<bool> = None;
        let mut orig_sb_metric_for_journal: Option<u32> = None;

        if let Some(sb_idx) = plan.sing_box_if_index {
            let live_fwd = query_interface_forwarding_enabled(sb_idx);
            let live_metric = query_route_metric(sb_idx, "0.0.0.0/0");
            let sb_gw = query_route_gateway(sb_idx, "0.0.0.0/0")
                .or_else(|| prev_journal.as_ref().and_then(|j| j.sing_box_gateway.clone()));
            guard.sing_box_gateway = sb_gw;

            let (orig_forwarding, orig_metric) = reconcile_original_singbox_state(
                live_fwd,
                live_metric,
                prev_journal.as_ref(),
                sb_idx,
                plan.sing_box_interface.as_deref(),
            );
            orig_sb_fwd_for_journal = Some(orig_forwarding);
            orig_sb_metric_for_journal = Some(orig_metric);

            if orig_forwarding {
                guard.disabled_singbox_forwarding = Some(sb_idx);
                if live_fwd {
                    if let Err(e) = set_interface_forwarding(sb_idx, false) {
                        tracing::warn!(
                            "Failed to temporarily disable IPv4 Forwarding on singbox_tun (ifIndex={sb_idx}): {e}"
                        );
                    } else {
                        tracing::info!(
                            "Temporarily disabled IPv4 Forwarding (ActiveStore) on singbox_tun (ifIndex={sb_idx}) to prevent IP_UNICAST_IF loop"
                        );
                    }
                } else {
                    tracing::warn!(
                        "Detected singbox_tun (ifIndex={sb_idx}) already had Forwarding=Disabled (likely from an interrupted prior run); armed rollback to restore Enabled on exit"
                    );
                }
            }
            if uses_default_zero {
                guard.elevated_singbox_route = Some((sb_idx, orig_metric));
                if let Err(e) =
                    set_net_route_metric(sb_idx, "0.0.0.0/0", guard.sing_box_gateway.as_deref(), 10)
                {
                    tracing::warn!(
                        "Failed to raise singbox_tun (ifIndex={sb_idx}) 0.0.0.0/0 RouteMetric -> 10: {e}"
                    );
                } else {
                    tracing::info!(
                        "Temporarily raised singbox_tun (ifIndex={sb_idx}) 0.0.0.0/0 RouteMetric {orig_metric} -> 10 (ActiveStore) for equal-prefix coexistence"
                    );
                }
            }
        }

        // Persist journal BEFORE installing llm-gw-tun routes so crash recovery always has originals
        let mut journal = TunRollbackJournal {
            interface_name: interface_name.to_string(),
            installed_routes: Vec::new(),
            sing_box_if_index: plan.sing_box_if_index,
            sing_box_interface_name: plan.sing_box_interface.clone(),
            sing_box_gateway: guard.sing_box_gateway.clone(),
            original_singbox_forwarding_enabled: orig_sb_fwd_for_journal,
            original_singbox_route_metric: orig_sb_metric_for_journal,
            applied_at: Utc::now().to_rfc3339(),
        };
        if let Err(e) = save_rollback_journal(&journal_path, &journal) {
            tracing::warn!("Could not persist TUN rollback journal: {e}");
        }

        // 4. Install priority routes
        for route in &plan.installed_routes {
            let route_metric = if route.destination_cidr == "0.0.0.0/0"
                && guard.elevated_singbox_route.is_some()
            {
                0
            } else {
                route.metric
            };
            if let Err(e) = run_netsh(&[
                "interface",
                "ipv4",
                "add",
                "route",
                &route.destination_cidr,
                interface_name,
                &route.gateway,
                &format!("metric={route_metric}"),
                "store=active",
            ]) {
                guard.rollback();
                return Err(e);
            }
            guard
                .installed_routes
                .push((route.destination_cidr.clone(), route.gateway.clone()));
            journal
                .installed_routes
                .push((route.destination_cidr.clone(), route.gateway.clone()));
        }
        let _ = save_rollback_journal(&journal_path, &journal);

        tracing::info!(
            "HostRouteGuard applied {} routes on '{}' ({}/{}, metric={})",
            guard.installed_routes.len(),
            interface_name,
            tun_ipv4,
            prefix_len,
            metric
        );
        Ok(guard)
    }

    /// Remove all routes installed on `llm-gw-tun`. Should be called BEFORE destroying the Wintun
    /// adapter so Windows resolves the interface alias reliably.
    pub fn rollback_llm_routes(&mut self) {
        if self.llm_routes_rolled_back {
            return;
        }
        self.llm_routes_rolled_back = true;
        for (cidr, gw) in self.installed_routes.drain(..) {
            let ok_gw = run_netsh(&[
                "interface",
                "ipv4",
                "delete",
                "route",
                &cidr,
                &self.interface_name,
                &gw,
                "store=active",
            ])
            .is_ok();
            let ok_no_gw = ok_gw
                || run_netsh(&[
                    "interface",
                    "ipv4",
                    "delete",
                    "route",
                    &cidr,
                    &self.interface_name,
                    "store=active",
                ])
                .is_ok();
            let ok_any = ok_no_gw
                || run_netsh(&[
                    "interface",
                    "ipv4",
                    "delete",
                    "route",
                    &cidr,
                    &self.interface_name,
                ])
                .is_ok();
            if !ok_any {
                tracing::warn!(
                    "HostRouteGuard could not delete route {} (gw={}) on '{}'",
                    cidr,
                    gw,
                    self.interface_name
                );
            }
        }
    }

    pub fn rollback(&mut self) {
        if self.rolled_back {
            return;
        }
        self.rolled_back = true;
        self.rollback_llm_routes();

        let mut all_ok = true;

        if let Some((sb_idx, orig_metric)) = self.elevated_singbox_route.take() {
            let gw = self.sing_box_gateway.as_deref();
            let mut restored = set_net_route_metric(sb_idx, "0.0.0.0/0", gw, orig_metric);
            if restored.is_err() {
                restored = set_net_route_metric(sb_idx, "0.0.0.0/0", None, orig_metric);
            }
            match restored {
                Ok(()) => {
                    let verified = query_route_metric(sb_idx, "0.0.0.0/0");
                    if verified == Some(orig_metric) {
                        tracing::info!(
                            "HostRouteGuard restored & verified singbox_tun (ifIndex={sb_idx}) 0.0.0.0/0 RouteMetric -> {orig_metric}"
                        );
                    } else {
                        all_ok = false;
                        tracing::warn!(
                            "HostRouteGuard set singbox_tun (ifIndex={sb_idx}) RouteMetric -> {orig_metric}, but live query returned {verified:?}"
                        );
                    }
                }
                Err(e) => {
                    all_ok = false;
                    tracing::error!(
                        "HostRouteGuard FAILED to restore singbox_tun (ifIndex={sb_idx}) 0.0.0.0/0 RouteMetric -> {orig_metric}: {e}"
                    );
                }
            }
        }

        if let Some(sb_idx) = self.disabled_singbox_forwarding.take() {
            let mut restored = set_interface_forwarding(sb_idx, true);
            if restored.is_err() {
                restored = set_interface_forwarding(sb_idx, true);
            }
            match restored {
                Ok(()) => {
                    let verified = query_interface_forwarding_enabled(sb_idx);
                    if verified {
                        tracing::info!(
                            "HostRouteGuard restored & verified singbox_tun (ifIndex={sb_idx}) IPv4 Forwarding -> Enabled"
                        );
                    } else {
                        all_ok = false;
                        tracing::warn!(
                            "HostRouteGuard set singbox_tun (ifIndex={sb_idx}) Forwarding -> Enabled, but live query still reports Disabled"
                        );
                    }
                }
                Err(e) => {
                    all_ok = false;
                    tracing::error!(
                        "HostRouteGuard FAILED to restore singbox_tun (ifIndex={sb_idx}) IPv4 Forwarding -> Enabled: {e}"
                    );
                }
            }
        }

        if all_ok {
            remove_rollback_journal(&self.journal_path);
            tracing::info!(
                "HostRouteGuard rolled back all active routes and restored VPN TUN state for '{}'",
                self.interface_name
            );
        } else {
            tracing::warn!(
                "HostRouteGuard completed with warnings; kept rollback journal '{}' for recovery",
                self.journal_path.display()
            );
        }
    }
}

fn query_interface_forwarding_enabled(if_index: u32) -> bool {
    // Fast path: detached netsh (~20ms)
    if let Ok(out) = new_detached_command("netsh")
        .args(["interface", "ipv4", "show", "interface", &if_index.to_string()])
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some(enabled) = parse_netsh_forwarding_enabled(&text) {
                return enabled;
            }
        }
    }

    // Fallback: detached PowerShell querying ActiveStore explicitly
    let cmd = format!(
        "(Get-NetIPInterface -InterfaceIndex {if_index} -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Select-Object -First 1).Forwarding"
    );
    let Ok(out) = new_detached_command("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &cmd])
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .eq_ignore_ascii_case("Enabled")
}

fn set_interface_forwarding(if_index: u32, enabled: bool) -> Result<(), GatewayError> {
    let netsh_state = if enabled { "enabled" } else { "disabled" };
    let idx_s = if_index.to_string();

    // Primary fast path: `netsh ... store=active` (never poisons PersistentStore)
    let active_res = run_netsh(&[
        "interface",
        "ipv4",
        "set",
        "interface",
        &idx_s,
        &format!("forwarding={netsh_state}"),
        "store=active",
    ]);

    let final_res = if active_res.is_ok() {
        Ok(())
    } else {
        // Fallback: detached PowerShell with explicit -PolicyStore ActiveStore
        let ps_state = if enabled { "Enabled" } else { "Disabled" };
        let cmd = format!(
            "Set-NetIPInterface -InterfaceIndex {if_index} -AddressFamily IPv4 -Forwarding {ps_state} -PolicyStore ActiveStore -ErrorAction Stop"
        );
        let out = new_detached_command("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &cmd])
            .output()
            .map_err(|e| {
                GatewayError::InternalError(format!("Failed to invoke Set-NetIPInterface: {e}"))
            })?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            Err(GatewayError::InternalError(format!(
                "Set-NetIPInterface Forwarding={ps_state} (ActiveStore) failed for ifIndex={if_index}: {}",
                err.trim()
            )))
        } else {
            Ok(())
        }
    };

    // When restoring Forwarding=Enabled, also best-effort heal PersistentStore so any poisoning
    // left behind by older llm-gateway versions (which omitted -PolicyStore ActiveStore) is cleaned up.
    if enabled && final_res.is_ok() {
        let _ = run_netsh(&[
            "interface",
            "ipv4",
            "set",
            "interface",
            &idx_s,
            "forwarding=enabled",
            "store=persistent",
        ]);
    }

    final_res
}

fn query_route_metric(if_index: u32, prefix: &str) -> Option<u32> {
    if let Ok(out) = new_detached_command("netsh")
        .args(["interface", "ipv4", "show", "route"])
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some(m) = parse_netsh_route_metric(&text, if_index, prefix) {
                return Some(m);
            }
        }
    }

    let cmd = format!(
        "(Get-NetRoute -InterfaceIndex {if_index} -DestinationPrefix '{prefix}' -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Select-Object -First 1).RouteMetric"
    );
    let out = new_detached_command("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &cmd])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout).trim().parse::<u32>().ok()
}

fn query_route_gateway(if_index: u32, prefix: &str) -> Option<String> {
    if let Ok(out) = new_detached_command("netsh")
        .args(["interface", "ipv4", "show", "route"])
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some(gw) = parse_netsh_route_gateway(&text, if_index, prefix) {
                return Some(gw);
            }
        }
    }

    let cmd = format!(
        "(Get-NetRoute -InterfaceIndex {if_index} -DestinationPrefix '{prefix}' -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Select-Object -First 1).NextHop"
    );
    let out = new_detached_command("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &cmd])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    text.parse::<Ipv4Addr>().ok().map(|ip| ip.to_string())
}

fn set_net_route_metric(
    if_index: u32,
    prefix: &str,
    gateway: Option<&str>,
    metric: u32,
) -> Result<(), GatewayError> {
    // Primary fast path: detached `netsh interface ipv4 set route ... store=active`
    if let Some(gw) = gateway.map(str::trim).filter(|s| !s.is_empty()) {
        if run_netsh(&[
            "interface",
            "ipv4",
            "set",
            "route",
            prefix,
            &if_index.to_string(),
            gw,
            &format!("metric={metric}"),
            "store=active",
        ])
        .is_ok()
        {
            return Ok(());
        }
    }

    // Fallback: detached PowerShell with explicit -PolicyStore ActiveStore
    let cmd = format!(
        "Set-NetRoute -InterfaceIndex {if_index} -DestinationPrefix '{prefix}' -RouteMetric {metric} -PolicyStore ActiveStore -Confirm:$false -ErrorAction Stop"
    );
    let out = new_detached_command("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &cmd])
        .output()
        .map_err(|e| GatewayError::InternalError(format!("Failed to invoke Set-NetRoute: {e}")))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(GatewayError::InternalError(format!(
            "Set-NetRoute (ActiveStore) failed for ifIndex={if_index}: {}",
            err.trim()
        )));
    }
    Ok(())
}

impl Drop for HostRouteGuard {
    fn drop(&mut self) {
        self.rollback();
    }
}

fn run_netsh(args: &[&str]) -> Result<(), GatewayError> {
    let output = new_detached_command("netsh")
        .args(args)
        .output()
        .map_err(|e| GatewayError::InternalError(format!("Failed to invoke netsh: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(GatewayError::InternalError(format!(
            "netsh {} failed: {} {}",
            args.join(" "),
            stdout.trim(),
            stderr.trim()
        )));
    }
    Ok(())
}

fn prefix_len_to_netmask(prefix_len: u8) -> String {
    let bits = prefix_len.min(32) as u32;
    let mask = if bits == 0 { 0 } else { !0u32 << (32 - bits) };
    Ipv4Addr::from(mask).to_string()
}
