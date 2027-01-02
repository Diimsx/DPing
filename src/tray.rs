use std::error::Error;
use std::fs;
use std::io;
use std::mem::size_of;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, GlobalFree, HANDLE, HGLOBAL, HINSTANCE, HWND, LPARAM, LRESULT, WPARAM,
};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Memory::{
    GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock,
};
use windows::Win32::System::Threading::{
    CreateMutexW, OpenMutexW, SYNCHRONIZATION_SYNCHRONIZE,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, FindWindowW, PM_REMOVE,
    PeekMessageW, PostQuitMessage, RegisterClassW, SW_RESTORE, SetForegroundWindow, ShowWindow,
    TranslateMessage, WINDOW_EX_STYLE, WM_ENDSESSION, WM_QUERYENDSESSION, WM_QUIT, WNDCLASSW,
    WS_OVERLAPPEDWINDOW,
};

use crate::config::{AppConfig, resolve_service_base_url};
use crate::engine::{DpingEngine, EngineMode, EngineStatusSnapshot, TrayIndicator};
use crate::integrations::{
    consult_ai_readonly_with_pii, consult_proxy_chat, format_copyable_ai_prompt,
    submit_admin_ticket, submit_proxy_report,
};
use crate::ipc::{DPING_PIPE_NAME, IpcRequest, IpcResponse, start_pipe_server};
use crate::storage::{DataPaths, format_session_logs_for_ai, write_atomic};
use crate::win::adapter::collect_local_pii_context;
use crate::win::{
    OwnedHandle, PrivilegeManager, WinAdapterAuditor, WinEtwTrafficSource, WinNetworkProber,
    WinPrivilegeManager, WinProcessEnumerator, WinSystemMutator, to_wide_null,
};

const ICON_SIZE: usize = 32;
const DAEMON_MUTEX_NAME: &str = r"Local\DPingDaemonMutex";
const HIDDEN_WINDOW_CLASS: &str = "DPingDaemonHiddenWindow";
const UI_WINDOW_TITLE: &str = "DPing — Pendamping Latensi Game";
const CF_UNICODETEXT_ID: u32 = 13;

static SESSION_ENDING: AtomicBool = AtomicBool::new(false);

/// Returns a 32x32 RGBA pixel buffer representing the tray icon dot for `indicator`.
pub fn tray_icon_rgba(indicator: TrayIndicator) -> Vec<u8> {
    let (r, g, b) = match indicator {
        TrayIndicator::IdleGray => (140u8, 148u8, 160u8),
        TrayIndicator::GuardingGreen => (46u8, 204u8, 113u8),
        TrayIndicator::MitigatedYellow => (241u8, 196u8, 15u8),
        TrayIndicator::ExternalOrActionRed => (231u8, 76u8, 60u8),
    };

    let mut rgba = vec![0u8; ICON_SIZE * ICON_SIZE * 4];
    let center = (ICON_SIZE as f32 - 1.0) / 2.0;

    for y in 0..ICON_SIZE {
        for x in 0..ICON_SIZE {
            let dx = x as f32 - center;
            let dy = y as f32 - center;
            let dist = (dx * dx + dy * dy).sqrt();
            let idx = (y * ICON_SIZE + x) * 4;

            if dist <= 11.5 {
                // Inner status circle (solid center pixel guarantees exact RGB identity).
                rgba[idx] = r;
                rgba[idx + 1] = g;
                rgba[idx + 2] = b;
                rgba[idx + 3] = 255;
            } else if dist <= 14.0 {
                // Dark crisp outer ring so dot stays legible on light and dark taskbars.
                rgba[idx] = 22;
                rgba[idx + 1] = 26;
                rgba[idx + 2] = 34;
                rgba[idx + 3] = 255;
            } else if dist <= 15.0 {
                let alpha = ((15.0 - dist).clamp(0.0, 1.0) * 255.0) as u8;
                rgba[idx] = 22;
                rgba[idx + 1] = 26;
                rgba[idx + 2] = 34;
                rgba[idx + 3] = alpha;
            }
        }
    }

    rgba
}

/// Returns a concise Indonesian tooltip describing the current daemon state.
pub fn tray_tooltip(indicator: TrayIndicator) -> &'static str {
    match indicator {
        TrayIndicator::IdleGray => "DPing — Siaga menunggu game aktif",
        TrayIndicator::GuardingGreen => "DPing — Game aktif & koneksi stabil",
        TrayIndicator::MitigatedYellow => "DPing — Gangguan lokal sedang diredam",
        TrayIndicator::ExternalOrActionRed => "DPing — Gangguan rute ISP atau perlu tindakan",
    }
}

/// Loads `AppConfig` from disk or returns `AppConfig::default()` if absent or unreadable.
pub fn load_or_default_config(path: &Path) -> AppConfig {
    match fs::read_to_string(path) {
        Ok(text) => serde_json::from_str::<AppConfig>(&text).unwrap_or_default(),
        Err(_) => AppConfig::default(),
    }
}

/// Atomically writes `AppConfig` as pretty JSON to `path`.
pub fn save_config_atomic(path: &Path, cfg: &AppConfig) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(cfg)
        .map_err(|e| io::Error::other(format!("gagal serialisasi config.json: {e}")))?;
    write_atomic(path, &bytes)
}

struct GlobalMemGuard(Option<HGLOBAL>);

impl GlobalMemGuard {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for GlobalMemGuard {
    fn drop(&mut self) {
        if let Some(hmem) = self.0.take() {
            // SAFETY: Memory was not handed off to the clipboard (or failed before `SetClipboardData`).
            unsafe {
                let _ = GlobalFree(Some(hmem));
            }
        }
    }
}

/// Copies UTF-16 text directly to the Windows clipboard without spawning external tools.
pub fn copy_text_to_clipboard(text: &str) -> Result<(), String> {
    let utf16 = to_wide_null(text);
    let byte_len = utf16.len() * size_of::<u16>();

    // SAFETY: Opening clipboard for current process without an owner window.
    unsafe { OpenClipboard(None) }.map_err(|e| format!("OpenClipboard gagal: {e}"))?;

    let result = (|| {
        // SAFETY: Clipboard is open and owned by this call until `CloseClipboard` runs below.
        unsafe { EmptyClipboard() }.map_err(|e| format!("EmptyClipboard gagal: {e}"))?;
        // SAFETY: Allocates moveable global memory guarded until `SetClipboardData` succeeds.
        let hmem: HGLOBAL = unsafe { GlobalAlloc(GMEM_MOVEABLE, byte_len) }
            .map_err(|e| format!("GlobalAlloc gagal: {e}"))?;
        let mut guard = GlobalMemGuard(Some(hmem));
        let ptr = unsafe { GlobalLock(hmem) };
        if ptr.is_null() {
            return Err("GlobalLock gagal".to_string());
        }
        // SAFETY: `ptr` is valid for `byte_len` bytes from `GlobalAlloc`.
        unsafe {
            std::ptr::copy_nonoverlapping(utf16.as_ptr().cast::<u8>(), ptr.cast::<u8>(), byte_len);
            let _ = GlobalUnlock(hmem);
        }
        // SAFETY: Ownership of `hmem` transfers to Windows ONLY upon success.
        unsafe { SetClipboardData(CF_UNICODETEXT_ID, Some(HANDLE(hmem.0))) }
            .map_err(|e| format!("SetClipboardData gagal: {e}"))?;
        guard.disarm();
        Ok(())
    })();

    // SAFETY: Always paired with the successful `OpenClipboard` above.
    unsafe {
        let _ = CloseClipboard();
    }
    result
}

/// Returns `true` if the DPing tray daemon currently holds its single-instance mutex.
pub fn is_daemon_running() -> bool {
    let name_wide = to_wide_null(DAEMON_MUTEX_NAME);
    // SAFETY: Read-only probe for existing per-session daemon mutex.
    match unsafe { OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, false, PCWSTR(name_wide.as_ptr())) } {
        Ok(handle) => {
            drop(OwnedHandle(handle));
            true
        }
        Err(_) => false,
    }
}

/// Brings an existing `dping.exe --ui` window forward, or spawns a new isolated `--ui` process.
pub fn spawn_or_focus_ui() {
    let title_wide = to_wide_null(UI_WINDOW_TITLE);
    // SAFETY: Looks up existing DPing UI window by exact title.
    if let Ok(hwnd) = unsafe { FindWindowW(PCWSTR::null(), PCWSTR(title_wide.as_ptr())) } {
        if !hwnd.0.is_null() {
            // SAFETY: Valid window handle returned by `FindWindowW`.
            unsafe {
                let _ = ShowWindow(hwnd, SW_RESTORE);
                let _ = SetForegroundWindow(hwnd);
            }
            return;
        }
    }

    if let Ok(exe) = std::env::current_exe() {
        let _ = Command::new(exe).arg("--ui").spawn();
    }
}

fn acquire_single_instance_mutex() -> Result<Option<OwnedHandle>, String> {
    let name_wide = to_wide_null(DAEMON_MUTEX_NAME);
    // SAFETY: Creates or opens a per-session named mutex for single-instance enforcement.
    let handle = unsafe { CreateMutexW(None, false, PCWSTR(name_wide.as_ptr())) }
        .map_err(|e| format!("CreateMutexW gagal: {e}"))?;
    let last_err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
    if last_err == ERROR_ALREADY_EXISTS.0 {
        drop(OwnedHandle(handle));
        return Ok(None);
    }
    Ok(Some(OwnedHandle(handle)))
}

unsafe extern "system" fn daemon_wndproc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_QUERYENDSESSION => {
            SESSION_ENDING.store(true, Ordering::SeqCst);
            LRESULT(1)
        }
        WM_ENDSESSION => {
            if wparam.0 != 0 {
                SESSION_ENDING.store(true, Ordering::SeqCst);
                // SAFETY: Signals daemon message loop to exit after rolling back cleanly.
                unsafe {
                    PostQuitMessage(0);
                }
            }
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

struct HiddenWindowGuard(HWND);

impl Drop for HiddenWindowGuard {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            // SAFETY: Destroys hidden message window created by this daemon.
            unsafe {
                let _ = DestroyWindow(self.0);
            }
        }
    }
}

fn create_hidden_shutdown_window() -> Result<HiddenWindowGuard, String> {
    let class_wide = to_wide_null(HIDDEN_WINDOW_CLASS);
    let hinstance = unsafe { GetModuleHandleW(PCWSTR::null()) }
        .map(|m| HINSTANCE(m.0))
        .unwrap_or_default();

    let wc = WNDCLASSW {
        lpfnWndProc: Some(daemon_wndproc),
        hInstance: hinstance,
        lpszClassName: PCWSTR(class_wide.as_ptr()),
        ..WNDCLASSW::default()
    };

    // SAFETY: Registers a private window class for receiving `WM_QUERYENDSESSION`/`WM_ENDSESSION`.
    unsafe {
        let _ = RegisterClassW(&wc);
    }

    // Use a hidden top-level overlapped window (NOT `HWND_MESSAGE`) so Windows broadcasts
    // `WM_QUERYENDSESSION` and `WM_ENDSESSION` reliably during shutdown/logoff.
    let hwnd = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            PCWSTR(class_wide.as_ptr()),
            PCWSTR(class_wide.as_ptr()),
            WS_OVERLAPPEDWINDOW,
            0,
            0,
            0,
            0,
            None,
            None,
            Some(hinstance),
            None,
        )
    }
    .map_err(|e| format!("CreateWindowExW gagal: {e}"))?;

    Ok(HiddenWindowGuard(hwnd))
}

fn build_tray_icon(indicator: TrayIndicator) -> Result<Icon, Box<dyn Error>> {
    let rgba = tray_icon_rgba(indicator);
    Ok(Icon::from_rgba(rgba, ICON_SIZE as u32, ICON_SIZE as u32)?)
}

enum EngineControlCmd {
    DisableVpns,
    RestoreVpns,
    ApplyDns(Vec<String>),
    RestoreDns,
}

type EngineCmdRequest = (EngineControlCmd, mpsc::Sender<Result<String, String>>);

fn initial_status(cfg_elevated: bool) -> EngineStatusSnapshot {
    EngineStatusSnapshot {
        mode: if cfg_elevated {
            EngineMode::FullAdmin
        } else {
            EngineMode::LimitedUserMode
        },
        tray: TrayIndicator::IdleGray,
        active_game: None,
        current_ping_ms: None,
        current_jitter_ms: 0.0,
        current_loss_pct: 0.0,
        rollback_clean: true,
        wifi_scan_paused: false,
        focus_mode_active: false,
        status_headline: tray_tooltip(TrayIndicator::IdleGray).to_string(),
        recommended_actions: Vec::new(),
        vpn_disabled_names: Vec::new(),
        active_dns_override: Vec::new(),
        active_dns_interface: None,
        top_bandwidth_apps: Vec::new(),
        latest_report: None,
    }
}

/// Runs the silent Win32 tray daemon, DPing engine loop, and local Named Pipe IPC server.
pub fn run_tray_daemon(data_paths: DataPaths) -> Result<(), Box<dyn Error>> {
    SESSION_ENDING.store(false, Ordering::SeqCst);

    let Some(_mutex_guard) = acquire_single_instance_mutex()? else {
        // Another daemon instance is already running; open or focus the UI window instead.
        spawn_or_focus_ui();
        return Ok(());
    };

    let _hidden_window = create_hidden_shutdown_window()?;
    let initial_cfg = load_or_default_config(&data_paths.config_path);
    let priv_mgr = WinPrivilegeManager;
    let elevated = priv_mgr.is_elevated();

    let shared_cfg = Arc::new(Mutex::new(initial_cfg.clone()));
    let pending_cfg: Arc<Mutex<Option<AppConfig>>> = Arc::new(Mutex::new(None));
    let shared_status = Arc::new(Mutex::new(initial_status(elevated)));
    let shutdown_flag = Arc::new(AtomicBool::new(false));
    let (ctrl_tx, ctrl_rx) = mpsc::channel::<EngineCmdRequest>();
    let ipc_ctrl_tx = Arc::new(Mutex::new(ctrl_tx));

    // Spawn engine worker thread (zero GUI/GPU overhead).
    let engine_cfg = initial_cfg;
    let engine_paths = data_paths.clone();
    let engine_logs_dir = data_paths.logs_dir.clone();
    let ipc_logs_dir = data_paths.logs_dir.clone();
    let engine_status_out = Arc::clone(&shared_status);
    let engine_pending_cfg = Arc::clone(&pending_cfg);
    let engine_shared_cfg = Arc::clone(&shared_cfg);
    let engine_shutdown = Arc::clone(&shutdown_flag);
    let engine_thread = thread::Builder::new()
        .name("dping-engine-loop".to_string())
        .spawn(move || {
            let mut engine = DpingEngine::new(
                engine_cfg,
                engine_paths,
                WinProcessEnumerator,
                WinNetworkProber,
                WinAdapterAuditor,
                WinEtwTrafficSource::new(),
                WinSystemMutator,
                WinPrivilegeManager,
            )
            .with_pii_context(collect_local_pii_context());
            let _ = engine.startup_recover();
            if let Ok(mut guard) = engine_status_out.lock() {
                *guard = engine.status_snapshot();
            }

            let mut idle_ticks = 0u32;
            let _ = &engine_logs_dir;
            let mut last_auto_reported_sig: Option<String> = None;
            while !engine_shutdown.load(Ordering::SeqCst) && !SESSION_ENDING.load(Ordering::SeqCst) {
                if let Ok(mut slot) = engine_pending_cfg.lock() {
                    if let Some(updated) = slot.take() {
                        engine.update_config(updated);
                    }
                }

                let _ = engine.poll_tick();
                let snap = engine.status_snapshot();
                let is_idle = snap.active_game.is_none();

                // Opt-in automatic sanitized ticket reporting (zero webhook URL needed by users
                // when the developer Cloudflare Worker proxy URL is configured).
                if let Some(ticket) = snap
                    .latest_report
                    .as_ref()
                    .and_then(|r| r.unknown_issue_ticket.clone())
                {
                    if last_auto_reported_sig.as_deref() != Some(ticket.issue_signature.as_str()) {
                        let cfg_snap = engine_shared_cfg.lock().ok().map(|c| c.clone());
                        if let Some(c) = cfg_snap {
                            if c.admin_log.opt_in_auto_send {
                                let proxy_url =
                                    resolve_service_base_url(&c.service_base_url).to_string();
                                let legacy_url = c.admin_log.endpoint_url.trim().to_string();
                                if !proxy_url.is_empty() || !legacy_url.is_empty() {
                                    last_auto_reported_sig = Some(ticket.issue_signature.clone());
                                    thread::spawn(move || {
                                        if !proxy_url.is_empty() {
                                            let _ = submit_proxy_report(&proxy_url, &ticket);
                                        } else {
                                            let _ = submit_admin_ticket(&legacy_url, &ticket);
                                        }
                                    });
                                }
                            }
                        }
                    }
                }

                if let Ok(mut guard) = engine_status_out.lock() {
                    *guard = snap;
                }

                // Periodically refresh local MAC/BSSID/SSID PII tokens while idle (zero network I/O).
                if is_idle {
                    idle_ticks = idle_ticks.wrapping_add(1);
                    if idle_ticks % 20 == 0 {
                        engine.update_pii_context(collect_local_pii_context());
                    }
                }

                let sleep_ms = if is_idle { 1_500 } else { 1_000 };
                let mut waited = 0u64;
                while waited < sleep_ms {
                    if engine_shutdown.load(Ordering::SeqCst) || SESSION_ENDING.load(Ordering::SeqCst) {
                        break;
                    }
                    while let Ok((cmd, reply_tx)) = ctrl_rx.try_recv() {
                        let result = match cmd {
                            EngineControlCmd::DisableVpns => {
                                engine.disable_detected_vpn_tunnels()
                            }
                            EngineControlCmd::RestoreVpns => {
                                engine.restore_disabled_vpn_tunnels()
                            }
                            EngineControlCmd::ApplyDns(servers) => {
                                engine.apply_dns_override(&servers)
                            }
                            EngineControlCmd::RestoreDns => engine.restore_dns_override(),
                        };
                        if let Ok(mut guard) = engine_status_out.lock() {
                            *guard = engine.status_snapshot();
                        }
                        let _ = reply_tx.send(result);
                    }
                    thread::sleep(Duration::from_millis(50));
                    waited += 50;
                }
            }

            let _ = engine.shutdown_rollback();
            if let Ok(mut guard) = engine_status_out.lock() {
                *guard = engine.status_snapshot();
            }
        })?;

    // Start restricted Named Pipe IPC server for lazy `--ui` child process.
    let ipc_status = Arc::clone(&shared_status);
    let ipc_cfg = Arc::clone(&shared_cfg);
    let ipc_pending = Arc::clone(&pending_cfg);
    let ipc_config_path = data_paths.config_path.clone();
    let ipc_shutdown = Arc::clone(&shutdown_flag);
    let ipc_server = start_pipe_server(DPING_PIPE_NAME, ipc_shutdown, move |req| match req {
        IpcRequest::GetStatus => match ipc_status.lock() {
            Ok(s) => IpcResponse::Status(s.clone()),
            Err(_) => IpcResponse::Error("status engine tidak dapat dibaca".to_string()),
        },
        IpcRequest::UpdateConfig(new_cfg) => {
            if let Err(err) = save_config_atomic(&ipc_config_path, &new_cfg) {
                return IpcResponse::Error(format!("gagal menyimpan konfigurasi: {err}"));
            }
            if let Ok(mut guard) = ipc_cfg.lock() {
                *guard = new_cfg.clone();
            }
            if let Ok(mut slot) = ipc_pending.lock() {
                *slot = Some(new_cfg);
            }
            IpcResponse::ConfigUpdated
        }
        IpcRequest::SubmitAdminTicket => {
            let (proxy_url, legacy_url) = ipc_cfg
                .lock()
                .map(|c| {
                    (
                        resolve_service_base_url(&c.service_base_url).to_string(),
                        c.admin_log.endpoint_url.trim().to_string(),
                    )
                })
                .unwrap_or_default();
            if proxy_url.is_empty() && legacy_url.is_empty() {
                return IpcResponse::Error(
                    "Layanan laporan otomatis belum dikonfigurasi.".to_string(),
                );
            }
            let ticket = ipc_status
                .lock()
                .ok()
                .and_then(|s| s.latest_report.as_ref().and_then(|r| r.unknown_issue_ticket.clone()));
            let Some(ticket) = ticket else {
                return IpcResponse::Error(
                    "Belum ada tiket masalah berulang yang siap dikirim.".to_string(),
                );
            };
            let res = if !proxy_url.is_empty() {
                submit_proxy_report(&proxy_url, &ticket)
            } else {
                submit_admin_ticket(&legacy_url, &ticket)
            };
            match res {
                Ok(()) => IpcResponse::TicketSubmitted,
                Err(err) => IpcResponse::Error(err.to_string()),
            }
        }
        IpcRequest::SendChatMessage { history, message } => {
            let cfg_snap = match ipc_cfg.lock() {
                Ok(c) => c.clone(),
                Err(_) => return IpcResponse::Error("gagal membaca konfigurasi AI".to_string()),
            };
            let bundle = ipc_status
                .lock()
                .ok()
                .and_then(|s| s.latest_report.as_ref().and_then(|r| r.latest_bundle.clone()));
            let log_digest = format_session_logs_for_ai(&ipc_logs_dir, 5);
            let enriched_bundle = if !log_digest.is_empty() {
                let mut b = bundle.unwrap_or_default();
                b.sanitized_logs.push(log_digest);
                Some(b)
            } else {
                bundle
            };
            let live_pii = collect_local_pii_context();

            let proxy_url = resolve_service_base_url(&cfg_snap.service_base_url);
            if !proxy_url.is_empty() {
                return match consult_proxy_chat(
                    proxy_url,
                    enriched_bundle.as_ref(),
                    &history,
                    &message,
                    &live_pii,
                ) {
                    Ok(reply) => IpcResponse::ChatReply(reply),
                    Err(err) => IpcResponse::Error(err.to_string()),
                };
            }

            if cfg_snap.ai.enabled {
                if let Some(enc_key) = cfg_snap.ai.encrypted_api_key_b64.as_deref() {
                    if let Ok(api_key) = WinPrivilegeManager.dpapi_decrypt(enc_key) {
                        let safe_bundle = enriched_bundle.unwrap_or_default();
                        return match consult_ai_readonly_with_pii(
                            &cfg_snap.ai,
                            &api_key,
                            &safe_bundle,
                            Some(&message),
                            &live_pii,
                        ) {
                            Ok(reply) => IpcResponse::ChatReply(reply),
                            Err(err) => IpcResponse::Error(err.to_string()),
                        };
                    }
                }
            }

            IpcResponse::Error(
                "Asisten AI belum dihubungkan ke server proxy gratis (service_base_url kosong). Deploy worker Cloudflare di folder worker/ atau isi API key pribadi di Detail Teknis."
                    .to_string(),
            )
        }
        IpcRequest::RequestAiConsult { prompt_note } => {
            let ai_cfg = match ipc_cfg.lock() {
                Ok(c) => c.ai.clone(),
                Err(_) => return IpcResponse::Error("gagal membaca konfigurasi AI".to_string()),
            };
            if !ai_cfg.enabled {
                return IpcResponse::Error("Konsultasi AI belum diaktifkan di Pengaturan.".to_string());
            }
            let Some(enc_key) = ai_cfg.encrypted_api_key_b64.as_deref() else {
                return IpcResponse::Error("API key AI belum disimpan.".to_string());
            };
            let api_key = match WinPrivilegeManager.dpapi_decrypt(enc_key) {
                Ok(k) => k,
                Err(_) => {
                    return IpcResponse::Error(
                        "Gagal membuka API key AI terenkripsi (DPAPI).".to_string(),
                    );
                }
            };
            let bundle = ipc_status
                .lock()
                .ok()
                .and_then(|s| s.latest_report.as_ref().and_then(|r| r.latest_bundle.clone()));
            let Some(bundle) = bundle else {
                return IpcResponse::Error(
                    "Belum ada data diagnosa sesi untuk dikonsultasikan.".to_string(),
                );
            };
            let live_pii = collect_local_pii_context();
            match consult_ai_readonly_with_pii(
                &ai_cfg,
                &api_key,
                &bundle,
                prompt_note.as_deref(),
                &live_pii,
            ) {
                Ok(reply) => IpcResponse::AiReply(reply),
                Err(err) => IpcResponse::Error(err.to_string()),
            }
        }
        IpcRequest::ToggleAutostart(enable) => {
            let pm = WinPrivilegeManager;
            let op = if enable {
                match std::env::current_exe() {
                    Ok(exe) => pm.install_autostart_task(&exe),
                    Err(e) => {
                        return IpcResponse::Error(format!("gagal membaca lokasi binary: {e}"));
                    }
                }
            } else {
                pm.remove_autostart_task()
            };
            if let Err(err) = op {
                return IpcResponse::Error(format!("gagal memperbarui auto-start: {err}"));
            }
            if let Ok(mut guard) = ipc_cfg.lock() {
                // Reload latest persisted config so any earlier offline save isn't overwritten.
                if ipc_config_path.exists() {
                    *guard = load_or_default_config(&ipc_config_path);
                }
                guard.auto_start_enabled = enable;
                let _ = save_config_atomic(&ipc_config_path, &guard);
                if let Ok(mut slot) = ipc_pending.lock() {
                    *slot = Some(guard.clone());
                }
            }
            IpcResponse::AutostartUpdated(enable)
        }
        IpcRequest::DisableDetectedVpns | IpcRequest::RestoreDisabledVpns => {
            let cmd = if matches!(req, IpcRequest::DisableDetectedVpns) {
                EngineControlCmd::DisableVpns
            } else {
                EngineControlCmd::RestoreVpns
            };
            let (reply_tx, reply_rx) = mpsc::channel();
            let send_ok = ipc_ctrl_tx
                .lock()
                .ok()
                .is_some_and(|tx| tx.send((cmd, reply_tx)).is_ok());
            if !send_ok {
                return IpcResponse::Error("layanan engine tidak merespons".to_string());
            }
            match reply_rx.recv_timeout(Duration::from_secs(15)) {
                Ok(Ok(msg)) => IpcResponse::VpnActionResult(msg),
                Ok(Err(err)) => IpcResponse::Error(err),
                Err(_) => IpcResponse::Error(
                    "batas waktu pengendalian layanan VPN/tunnel habis".to_string(),
                ),
            }
        }
        IpcRequest::ApplyDnsOverride { servers } => {
            let (reply_tx, reply_rx) = mpsc::channel();
            let send_ok = ipc_ctrl_tx
                .lock()
                .ok()
                .is_some_and(|tx| tx.send((EngineControlCmd::ApplyDns(servers), reply_tx)).is_ok());
            if !send_ok {
                return IpcResponse::Error("layanan engine tidak merespons".to_string());
            }
            match reply_rx.recv_timeout(Duration::from_secs(15)) {
                Ok(Ok(msg)) => IpcResponse::DnsActionResult(msg),
                Ok(Err(err)) => IpcResponse::Error(err),
                Err(_) => IpcResponse::Error("batas waktu penerapan DNS habis".to_string()),
            }
        }
        IpcRequest::RestoreDnsOverride => {
            let (reply_tx, reply_rx) = mpsc::channel();
            let send_ok = ipc_ctrl_tx
                .lock()
                .ok()
                .is_some_and(|tx| tx.send((EngineControlCmd::RestoreDns, reply_tx)).is_ok());
            if !send_ok {
                return IpcResponse::Error("layanan engine tidak merespons".to_string());
            }
            match reply_rx.recv_timeout(Duration::from_secs(15)) {
                Ok(Ok(msg)) => IpcResponse::DnsActionResult(msg),
                Ok(Err(err)) => IpcResponse::Error(err),
                Err(_) => IpcResponse::Error("batas waktu pemulihan DNS habis".to_string()),
            }
        }
        IpcRequest::ShutdownDaemon => IpcResponse::Ack,
    })?;

    // Build native tray icon and context menu (silent during matches — no pop-ups/sounds).
    let menu = Menu::new();
    let item_open = MenuItem::new("Buka Dasbor DPing", true, None);
    let item_status = MenuItem::new(tray_tooltip(TrayIndicator::IdleGray), false, None);
    let item_copy = MenuItem::new("Salin Paket Diagnosa", true, None);
    let item_quit = MenuItem::new("Keluar", true, None);

    menu.append(&item_open)?;
    menu.append(&item_status)?;
    menu.append(&PredefinedMenuItem::separator())?;
    menu.append(&item_copy)?;
    menu.append(&PredefinedMenuItem::separator())?;
    menu.append(&item_quit)?;

    let mut current_indicator = TrayIndicator::IdleGray;
    let tray_icon = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(false)
        .with_tooltip(tray_tooltip(current_indicator))
        .with_icon(build_tray_icon(current_indicator)?)
        .build()?;

    let open_id = item_open.id().clone();
    let copy_id = item_copy.id().clone();
    let quit_id = item_quit.id().clone();

    let mut msg = windows::Win32::UI::WindowsAndMessaging::MSG::default();
    loop {
        while unsafe { PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE) }.as_bool() {
            if msg.message == WM_QUIT {
                shutdown_flag.store(true, Ordering::SeqCst);
                break;
            }
            // SAFETY: Standard Win32 message dispatch loop.
            unsafe {
                let _ = TranslateMessage(&msg);
                let _ = DispatchMessageW(&msg);
            }
        }

        if shutdown_flag.load(Ordering::SeqCst) || SESSION_ENDING.load(Ordering::SeqCst) {
            shutdown_flag.store(true, Ordering::SeqCst);
            break;
        }

        while let Ok(event) = TrayIconEvent::receiver().try_recv() {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                spawn_or_focus_ui();
            }
        }

        while let Ok(event) = MenuEvent::receiver().try_recv() {
            if event.id == open_id {
                spawn_or_focus_ui();
            } else if event.id == copy_id {
                if let Some(bundle) = shared_status
                    .lock()
                    .ok()
                    .and_then(|s| s.latest_report.as_ref().and_then(|r| r.latest_bundle.clone()))
                {
                    let prompt = format_copyable_ai_prompt(&bundle);
                    let _ = copy_text_to_clipboard(&prompt);
                }
            } else if event.id == quit_id {
                shutdown_flag.store(true, Ordering::SeqCst);
            }
        }

        if let Ok(status) = shared_status.lock() {
            if status.tray != current_indicator {
                current_indicator = status.tray;
                if let Ok(icon) = build_tray_icon(current_indicator) {
                    let _ = tray_icon.set_icon(Some(icon));
                }
                let tip = tray_tooltip(current_indicator);
                let _ = tray_icon.set_tooltip(Some(tip));
                item_status.set_text(tip);
            }
        }

        thread::sleep(Duration::from_millis(50));
    }

    drop(tray_icon);
    ipc_server.stop();
    let _ = engine_thread.join();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tray_indicator_icon_rgba_and_tooltip_indonesian() {
        let states = [
            TrayIndicator::IdleGray,
            TrayIndicator::GuardingGreen,
            TrayIndicator::MitigatedYellow,
            TrayIndicator::ExternalOrActionRed,
        ];
        let mut center_rgbs = Vec::new();
        for state in states {
            let rgba = tray_icon_rgba(state);
            assert_eq!(rgba.len(), 32 * 32 * 4);
            let center_idx = (16 * 32 + 16) * 4;
            center_rgbs.push([rgba[center_idx], rgba[center_idx + 1], rgba[center_idx + 2]]);
        }
        for i in 0..center_rgbs.len() {
            for j in (i + 1)..center_rgbs.len() {
                assert_ne!(
                    center_rgbs[i], center_rgbs[j],
                    "state {i} and {j} must have distinct RGB"
                );
            }
        }
        assert!(tray_tooltip(TrayIndicator::ExternalOrActionRed).contains("Gangguan rute ISP"));
    }

    #[test]
    fn test_global_mem_guard_disarms_cleanly_and_frees_on_error() {
        // SAFETY: Small moveable allocation used strictly to verify RAII guard ownership semantics.
        let h1 = unsafe { GlobalAlloc(GMEM_MOVEABLE, 16) }.expect("alloc h1");
        let mut g1 = GlobalMemGuard(Some(h1));
        assert!(g1.0.is_some());
        g1.disarm();
        assert!(g1.0.is_none());
        drop(g1);
        // Free h1 explicitly since no clipboard takeover happened in this unit test.
        unsafe {
            let _ = GlobalFree(Some(h1));
        }

        let h2 = unsafe { GlobalAlloc(GMEM_MOVEABLE, 16) }.expect("alloc h2");
        let g2 = GlobalMemGuard(Some(h2));
        assert!(g2.0.is_some());
        drop(g2); // Must invoke GlobalFree without panic or crash.
    }
}
