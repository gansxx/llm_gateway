use std::future::IntoFuture;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Notify;
use tracing_subscriber::EnvFilter;

use llm_gateway::config::GatewayEnvConfig;
use llm_gateway::db::{queries, Database};
use llm_gateway::tun::win_host::{
    install_windows_ctrl_handler, is_elevated_admin, relaunch_elevated_for_tun,
};
use llm_gateway::tun::TunStartRequest;
use llm_gateway::{build_router, AppState};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli_auto_start_tun = std::env::args().any(|a| a == "--auto-start-tun");
    let env_config = GatewayEnvConfig::from_env();
    let db = Database::open(&env_config.db_path)?;
    let salt = db.resolve_fingerprint_salt(env_config.fingerprint_salt.as_deref())?;

    let settings = db.run(|conn| queries::get_settings(conn)).await?;
    let tun_cfg = db.run(|conn| queries::get_tun_config(conn)).await?;

    let should_auto_start_tun = cli_auto_start_tun || settings.auto_start_tun;
    let auto_tun_mode = if cli_auto_start_tun {
        "system".to_string()
    } else {
        settings.auto_start_tun_mode.clone()
    };

    if should_auto_start_tun
        && auto_tun_mode.eq_ignore_ascii_case("system")
        && cfg!(windows)
        && !is_elevated_admin()
    {
        println!("[TUN Auto-Start] 当前进程未具备管理员权限，正在触发 Windows UAC 提权窗口...");
        match relaunch_elevated_for_tun(true) {
            Ok(true) => {
                println!(
                    "[TUN Auto-Start] UAC 提权已授权，管理员权限网关实例正在启动并自动开启宿主机 TUN；当前非特权进程退出。"
                );
                return Ok(());
            }
            Ok(false) => {
                tracing::warn!(
                    "用户取消了 Windows UAC 提权窗口，网关将继续以非管理员普通模式运行（宿主机 TUN 未开启）。"
                );
            }
            Err(e) => {
                tracing::warn!(
                    "触发 Windows UAC 提权失败: {e}；网关将继续以非管理员普通模式运行（宿主机 TUN 未开启）。"
                );
            }
        }
    }

    let bind_addr = format!("{}:{}", env_config.host, env_config.port);
    let state = AppState::new(db.clone(), env_config.clone(), salt.clone())?;
    let tun_for_shutdown = state.tun.clone();
    let tun_for_ctrl = state.tun.clone();
    let tun_for_exit = state.tun.clone();
    let app = build_router(state.clone());

    let shutdown_notify = Arc::new(Notify::new());
    let shutdown_done = Arc::new(Notify::new());

    let notify_for_ctrl = Arc::clone(&shutdown_notify);
    let win_ctrl_installed = install_windows_ctrl_handler(Arc::new(move |ctrl_type, is_force_close| {
        if is_force_close {
            tracing::warn!(
                "Windows console close/logoff/shutdown signal ({ctrl_type}) received; rolling back llm-gw-tun routes synchronously..."
            );
        } else {
            tracing::info!(
                "Windows console signal ({ctrl_type}) received; rolling back llm-gw-tun routes synchronously and initiating graceful shutdown..."
            );
        }
        // Rollback is now in-process Win32 + detached netsh (no PowerShell, zero foreign interface edits),
        // completing in ~50-250ms so we run it synchronously on ALL console signals before OS teardown.
        let _ = tun_for_ctrl.stop();
        notify_for_ctrl.notify_one();
    }));

    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;

    // Auto-discover Antigravity accounts from local default directories on startup
    if let Ok(ag_cfg) = db.run(|conn| queries::get_antigravity_rotation_config(conn)).await {
        if ag_cfg.auto_load_local_accounts {
            match state
                .antigravity_pool
                .sync_local_accounts(&state.db, None, false)
                .await
            {
                Ok(report) => {
                    if report.discovered_count > 0 {
                        tracing::info!(
                            "Antigravity local auto-load succeeded: discovered={}, imported={}, updated={}",
                            report.discovered_count,
                            report.imported_count,
                            report.updated_count
                        );
                    } else {
                        tracing::info!(
                            "Antigravity local auto-load found no usable access token (skipped={}); manual key input available in Dashboard.",
                            report.skipped_without_access_token
                        );
                    }
                }
                Err(e) => {
                    tracing::warn!("Antigravity local auto-load skipped due to error: {e}");
                }
            }
        }
    }

    if should_auto_start_tun && (!auto_tun_mode.eq_ignore_ascii_case("system") || is_elevated_admin()) {
        let req = TunStartRequest {
            mode: Some(auto_tun_mode.clone()),
            confirm_host_route_change: true,
        };
        match state.tun.start(&req, &tun_cfg, db.clone(), salt.clone()) {
            Ok(st) => tracing::info!("TUN auto-start succeeded on gateway startup (state={st:?})"),
            Err(e) => tracing::warn!("TUN auto-start failed on gateway startup: {e}"),
        }
    }

    println!("==============================================================");
    println!("  Rust LLM Gateway (LiteLLM-style Passthrough & Tracing)");
    println!("==============================================================");
    println!("  Dashboard UI      : http://{bind_addr}/");
    println!("  OpenAI Proxy      : http://{bind_addr}/v1");
    println!("  Agent Scoped URL  : http://{bind_addr}/a/<agent_id>/v1");
    println!("  Session Scoped    : http://{bind_addr}/a/<agent_id>/s/<session_id>/v1");
    println!("  Passthrough URL   : http://{bind_addr}/passthrough/<provider>/v1/...");
    println!("  SQLite DB         : {}", env_config.db_path.display());
    println!("==============================================================");

    let notify_for_done = Arc::clone(&shutdown_done);
    let server = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal(
        tun_for_shutdown,
        shutdown_notify,
        notify_for_done,
        win_ctrl_installed,
    ))
    .into_future();

    tokio::pin!(server);
    let mut serve_result: Option<std::io::Result<()>> = None;
    tokio::select! {
        res = &mut server => {
            serve_result = Some(res);
        }
        _ = shutdown_done.notified() => {
            // Allow active requests up to 1.5s to drain; do NOT let idle HTTP/1.1 keep-alive
            // connections from the Dashboard hang shutdown indefinitely.
            match tokio::time::timeout(Duration::from_millis(1500), &mut server).await {
                Ok(res) => serve_result = Some(res),
                Err(_) => {
                    tracing::info!(
                        "Open HTTP keep-alive connections remained after 1.5s shutdown grace period; forcing clean exit after TUN rollback."
                    );
                }
            }
        }
    }

    // Ensure idempotent final rollback before exiting
    let _ = tun_for_exit.stop();

    if let Some(res) = serve_result {
        res?;
    } else {
        std::process::exit(0);
    }

    Ok(())
}

async fn shutdown_signal(
    tun: llm_gateway::tun::TunManager,
    shutdown_notify: Arc<Notify>,
    shutdown_done: Arc<Notify>,
    win_ctrl_installed: bool,
) {
    if win_ctrl_installed {
        shutdown_notify.notified().await;
    } else {
        let _ = tokio::signal::ctrl_c().await;
    }

    let started = Instant::now();
    tracing::info!(
        "Shutdown signal received, rolling back any active host TUN routes and restoring VPN TUN state..."
    );
    let _ = tokio::task::spawn_blocking(move || {
        let _ = tun.stop();
    })
    .await;
    tracing::info!(
        "TUN rollback finished in {:.1} ms; closing HTTP server...",
        started.elapsed().as_secs_f64() * 1000.0
    );
    shutdown_done.notify_waiters();
}
