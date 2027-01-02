pub mod assistant;
pub mod checks;
pub mod dashboard;
pub mod games;
pub mod settings;
pub mod theme;

use std::error::Error;
use std::net::IpAddr;
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use eframe::egui::{self, CornerRadius, Margin, RichText, Stroke};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::PCWSTR;

use crate::config::AppConfig;
use crate::engine::{EngineMode, EngineStatusSnapshot};
use crate::integrations::{
    ChatTurn, ReleaseInfo, check_latest_release, download_and_verify_release_asset,
};
use crate::ipc::{DPING_PIPE_NAME, IpcRequest, IpcResponse, send_pipe_request};
use crate::storage::{DataPaths, is_under_program_files};
use crate::tray::{is_daemon_running, load_or_default_config, save_config_atomic, tray_tooltip};
use crate::win::adapter::{
    AbBenchResult, ActiveNetApp, DEFAULT_DNS_CANDIDATES, WARP_DOWNLOAD_URL, WarpAbResult,
    WarpState, WifiRssiSnapshot, detect_active_network_apps, detect_default_gateway_ipv4,
    detect_warp_status, measure_ab_connection, measure_burst_p50, read_live_wifi_rssi,
    run_warp_ab_test, set_warp_connected,
};
use crate::win::{AdapterAuditor, WinAdapterAuditor, to_wide_null};

const UI_WINDOW_TITLE: &str = "DPing — Pendamping Latensi Game";
const STATUS_POLL_INTERVAL: Duration = Duration::from_millis(1200);
const BUFFERBLOAT_TARGET_IP: &str = "1.1.1.1";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const SIDEBAR_WIDTH: f32 = 236.0;
const CONTENT_MAX_WIDTH: f32 = 900.0;
const LOGO_RGBA_64: &[u8] = include_bytes!("../../assets/dping-icon-64.rgba");

/// Formatted Indonesian status badge copy for the dashboard header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusBadges {
    pub mode_banner: Option<String>,
    pub rollback_badge: String,
    pub tray_summary: String,
}

/// Formats status banner and rollback badge copy from the latest engine snapshot.
pub fn format_status_badges(status: &EngineStatusSnapshot) -> StatusBadges {
    let mode_banner = match status.mode {
        EngineMode::FullAdmin => None,
        EngineMode::LimitedUserMode => Some(
            "Mode Terbatas: analisa per aplikasi (ETW) dan perbaikan otomatis membutuhkan izin Admin."
                .to_string(),
        ),
    };

    let rollback_badge = if status.rollback_clean {
        "Semua setelan kembali normal".to_string()
    } else if status.active_game.is_some() {
        "Sesi aktif — snapshot pemulihan siaga".to_string()
    } else if !status.vpn_disabled_names.is_empty() {
        format!(
            "{} VPN/tunnel dijeda — siap dinyalakan kembali",
            status.vpn_disabled_names.len()
        )
    } else if !status.active_dns_override.is_empty() {
        format!(
            "DNS {} aktif — siap dipulihkan",
            status.active_dns_override.join(", ")
        )
    } else {
        "Perlu pemeriksaan rollback — ada setelan sistem belum pulih".to_string()
    };

    StatusBadges {
        mode_banner,
        rollback_badge,
        tray_summary: tray_tooltip(status.tray).to_string(),
    }
}

/// Relaunches `dping.exe` with a single UAC prompt (`runas`) to enable full admin monitoring.
pub fn relaunch_elevated() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("gagal membaca lokasi binary: {e}"))?;
    let exe_str = exe
        .to_str()
        .ok_or_else(|| "path binary bukan UTF-8 valid".to_string())?;
    let verb = to_wide_null("runas");
    let file = to_wide_null(exe_str);
    // SAFETY: Invokes standard Windows UAC elevation prompt for our own executable.
    let res = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(file.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    if (res.0 as isize) <= 32 {
        return Err("Permintaan izin Admin dibatalkan atau gagal.".to_string());
    }
    Ok(())
}

/// Ensures the background tray daemon is running when a user launches `dping.exe --ui` directly.
fn ensure_daemon_running() {
    if is_daemon_running() {
        return;
    }
    if let Ok(exe) = std::env::current_exe() {
        let _ = Command::new(exe).creation_flags(CREATE_NO_WINDOW).spawn();
        for _ in 0..10 {
            if is_daemon_running() {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
    }
}

fn elevate_with_handoff_hooks<S, W, R>(
    shutdown_daemon: S,
    wait_for_exit: W,
    relaunch: R,
) -> Result<(), String>
where
    S: FnOnce(),
    W: FnOnce() -> bool,
    R: FnOnce() -> Result<(), String>,
{
    shutdown_daemon();
    if !wait_for_exit() {
        return Err(
            "Layanan tray lama belum berhenti. Tutup ikon DPing di system tray lalu coba lagi."
                .to_string(),
        );
    }
    relaunch()
}

/// Gracefully shuts down an unprivileged daemon so its mutex releases before elevated relaunch.
pub fn request_elevated_handoff() -> Result<(), String> {
    elevate_with_handoff_hooks(
        || {
            let _ = send_pipe_request(DPING_PIPE_NAME, &IpcRequest::ShutdownDaemon);
        },
        || {
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                if !is_daemon_running() {
                    return true;
                }
                thread::sleep(Duration::from_millis(100));
            }
            !is_daemon_running()
        },
        relaunch_elevated,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SettingsPage {
    Home,
    Checks,
    Vpn,
    Assistant,
    RegisteredGames,
    Safelist,
    System,
    Developer,
}

impl SettingsPage {
    fn title(self) -> &'static str {
        match self {
            Self::Home => "Beranda",
            Self::Checks => "Cek Koneksi",
            Self::Vpn => "VPN & Tunnel",
            Self::Assistant => "Asisten AI",
            Self::RegisteredGames => "Game Terdaftar",
            Self::Safelist => "Safelist & Jeda",
            Self::System => "Perilaku Otomatis",
            Self::Developer => "Detail Teknis",
        }
    }
}

/// Filters sidebar page visibility by the Discord-style search box.
pub(crate) fn sidebar_matches(query: &str, label: &str, keywords: &str) -> bool {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return true;
    }
    label.to_ascii_lowercase().contains(&q) || keywords.to_ascii_lowercase().contains(&q)
}

enum BgResult {
    Status(Result<EngineStatusSnapshot, String>),
    ConfigSaved(Result<(), String>),
    AiReply(Result<String, String>),
    TicketSubmitted(Result<(), String>),
    Autostart(Result<bool, String>),
    ReleaseCheck(Result<Option<ReleaseInfo>, String>),
    UpdateDownloaded(Result<(std::path::PathBuf, bool), String>),
    ElevateResult(Result<(), String>),
    DnsBenchResult(Vec<(String, Option<f32>)>),
    BufferbloatIdle(Option<f32>),
    BufferbloatLoaded(Option<f32>),
    ConnAbA(AbBenchResult),
    ConnAbB(AbBenchResult),
    WarpStatus(WarpState),
    WarpAction(Result<WarpState, String>, bool),
    WarpAbDone(Result<WarpAbResult, String>),
    WifiRssi(Option<WifiRssiSnapshot>),
    ActiveNetApps(Vec<ActiveNetApp>),
    VpnAction(Result<String, String>),
    DnsAction(Result<String, String>),
    ChatReply(Result<String, String>),
}

pub(crate) struct DpingUiState {
    pub data_paths: DataPaths,
    pub config: AppConfig,
    pub status: Option<EngineStatusSnapshot>,
    pub daemon_error: Option<String>,
    pub toast: Option<(String, bool)>,
    pub sidebar_search: String,
    pub show_manual_game_form: bool,
    pub detected_apps: Vec<crate::win::process::DetectedGuiApp>,
    pub selected_detected_idx: Option<usize>,
    pub ai_note_input: String,
    pub ai_reply: Option<String>,
    pub ai_loading: bool,
    pub chat_history: Vec<ChatTurn>,
    pub chat_input: String,
    pub chat_loading: bool,
    pub ai_auto_apply: bool,
    pub pending_ai_auto_apply: bool,
    pub pending_ai_apply_best_dns: bool,
    pub game_search: String,
    pub new_game_name: String,
    pub new_game_exe: String,
    pub new_game_launcher: String,
    pub new_safelist_exe: String,
    pub new_suspend_exe: String,
    pub plain_ai_key_input: String,
    pub latest_release: Option<ReleaseInfo>,
    pub release_status: Option<String>,
    pub checking_release: bool,
    pub installing_update: bool,
    pub plot_reset_pending: bool,
    pub plot_had_data: bool,
    pub plot_session_id: Option<String>,
    pub dns_benchmark: Vec<(String, Option<f32>)>,
    pub dns_benchmark_loading: bool,
    pub bb_idle_ms: Option<f32>,
    pub bb_loaded_ms: Option<f32>,
    pub bb_idle_loading: bool,
    pub bb_loaded_loading: bool,
    pub conn_ab_a: Option<AbBenchResult>,
    pub conn_ab_b: Option<AbBenchResult>,
    pub conn_ab_loading: Option<bool>,
    pub warp_state: Option<WarpState>,
    pub warp_loading: bool,
    pub warp_ab_loading: bool,
    pub warp_ab_result: Option<WarpAbResult>,
    pub wifi_rssi: Option<WifiRssiSnapshot>,
    pub active_net_apps: Vec<ActiveNetApp>,
}

struct DpingUiApp {
    page: SettingsPage,
    state: DpingUiState,
    logo_texture: Option<egui::TextureHandle>,
    rx: Receiver<BgResult>,
    tx: mpsc::Sender<BgResult>,
    last_poll: Instant,
    poll_in_flight: bool,
    last_env_poll: Instant,
    env_poll_in_flight: bool,
}

impl DpingUiApp {
    fn new(ctx: &egui::Context, data_paths: DataPaths) -> Self {
        let logo_img = egui::ColorImage::from_rgba_unmultiplied([64, 64], LOGO_RGBA_64);
        let logo_texture = Some(ctx.load_texture(
            "dping_brand_logo",
            logo_img,
            egui::TextureOptions::LINEAR,
        ));
        let config = load_or_default_config(&data_paths.config_path);
        let (tx, rx) = mpsc::channel();
        let mut app = Self {
            page: SettingsPage::Home,
            logo_texture,
            state: DpingUiState {
                data_paths,
                config,
                status: None,
                daemon_error: None,
                toast: None,
                sidebar_search: String::new(),
                show_manual_game_form: false,
                detected_apps: Vec::new(),
                selected_detected_idx: None,
                ai_note_input: String::new(),
                ai_reply: None,
                ai_loading: false,
                chat_history: Vec::new(),
                chat_input: String::new(),
                chat_loading: false,
                ai_auto_apply: false,
                pending_ai_auto_apply: false,
                pending_ai_apply_best_dns: false,
                game_search: String::new(),
                new_game_name: String::new(),
                new_game_exe: String::new(),
                new_game_launcher: String::new(),
                new_safelist_exe: String::new(),
                new_suspend_exe: String::new(),
                plain_ai_key_input: String::new(),
                latest_release: None,
                release_status: None,
                checking_release: false,
                installing_update: false,
                plot_reset_pending: false,
                plot_had_data: false,
                plot_session_id: None,
                dns_benchmark: Vec::new(),
                dns_benchmark_loading: false,
                bb_idle_ms: None,
                bb_loaded_ms: None,
                bb_idle_loading: false,
                bb_loaded_loading: false,
                conn_ab_a: None,
                conn_ab_b: None,
                conn_ab_loading: None,
                warp_state: None,
                warp_loading: false,
                warp_ab_loading: false,
                warp_ab_result: None,
                wifi_rssi: None,
                active_net_apps: Vec::new(),
            },
            rx,
            tx,
            last_poll: Instant::now()
                .checked_sub(STATUS_POLL_INTERVAL)
                .unwrap_or_else(Instant::now),
            poll_in_flight: false,
            last_env_poll: Instant::now()
                .checked_sub(Duration::from_secs(10))
                .unwrap_or_else(Instant::now),
            env_poll_in_flight: false,
        };
        app.trigger_poll();
        app
    }

    fn trigger_poll(&mut self) {
        if self.poll_in_flight {
            return;
        }
        self.poll_in_flight = true;
        self.last_poll = Instant::now();
        let tx = self.tx.clone();
        thread::spawn(move || {
            let res = match send_pipe_request(DPING_PIPE_NAME, &IpcRequest::GetStatus) {
                Ok(IpcResponse::Status(s)) => Ok(s),
                Ok(IpcResponse::Error(msg)) => Err(msg),
                Ok(_) => Err("Respons daemon tidak terduga.".to_string()),
                Err(err) => Err(err.to_string()),
            };
            let _ = tx.send(BgResult::Status(res));
        });
    }

    fn send_config_update(&self, cfg: AppConfig) {
        let tx = self.tx.clone();
        let cfg_path = self.state.data_paths.config_path.clone();
        thread::spawn(move || {
            let res =
                match send_pipe_request(DPING_PIPE_NAME, &IpcRequest::UpdateConfig(cfg.clone())) {
                    Ok(IpcResponse::ConfigUpdated) => Ok(()),
                    Ok(IpcResponse::Error(msg)) => Err(msg),
                    Ok(_) => Err("Respons tidak terduga saat menyimpan pengaturan.".to_string()),
                    Err(_) => save_config_atomic(&cfg_path, &cfg)
                        .map_err(|e| format!("Daemon offline & gagal simpan config.json: {e}")),
                };
            let _ = tx.send(BgResult::ConfigSaved(res));
        });
    }

    fn send_ai_consult(&mut self) {
        if self.state.ai_loading {
            return;
        }
        self.state.ai_loading = true;
        let note = {
            let t = self.state.ai_note_input.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            }
        };
        let tx = self.tx.clone();
        thread::spawn(move || {
            let res = match send_pipe_request(
                DPING_PIPE_NAME,
                &IpcRequest::RequestAiConsult { prompt_note: note },
            ) {
                Ok(IpcResponse::AiReply(reply)) => Ok(reply),
                Ok(IpcResponse::Error(msg)) => Err(msg),
                Ok(_) => Err("Respons AI tidak valid.".to_string()),
                Err(err) => Err(err.to_string()),
            };
            let _ = tx.send(BgResult::AiReply(res));
        });
    }

    fn send_admin_ticket(&self) {
        let tx = self.tx.clone();
        thread::spawn(move || {
            let res = match send_pipe_request(DPING_PIPE_NAME, &IpcRequest::SubmitAdminTicket) {
                Ok(IpcResponse::TicketSubmitted) => Ok(()),
                Ok(IpcResponse::Error(msg)) => Err(msg),
                Ok(_) => Err("Respons pengiriman tiket tidak valid.".to_string()),
                Err(err) => Err(err.to_string()),
            };
            let _ = tx.send(BgResult::TicketSubmitted(res));
        });
    }

    fn send_toggle_autostart(&self, enable: bool) {
        let tx = self.tx.clone();
        thread::spawn(move || {
            let res = match send_pipe_request(DPING_PIPE_NAME, &IpcRequest::ToggleAutostart(enable))
            {
                Ok(IpcResponse::AutostartUpdated(actual)) => Ok(actual),
                Ok(IpcResponse::Error(msg)) => Err(msg),
                Ok(_) => Err("Respons auto-start tidak valid.".to_string()),
                Err(err) => Err(err.to_string()),
            };
            let _ = tx.send(BgResult::Autostart(res));
        });
    }

    fn trigger_release_check(&mut self) {
        if self.state.checking_release {
            return;
        }
        let repo = self.state.config.github_release_repo.trim().to_string();
        if repo.is_empty() {
            self.state.release_status =
                Some("Isi repositori rilis GitHub (owner/repo) terlebih dahulu.".to_string());
            return;
        }
        self.state.checking_release = true;
        self.state.release_status = Some("Memeriksa rilis terbaru...".to_string());
        let tx = self.tx.clone();
        thread::spawn(move || {
            let res = check_latest_release(&repo, env!("CARGO_PKG_VERSION"))
                .map_err(|e| e.to_string());
            let _ = tx.send(BgResult::ReleaseCheck(res));
        });
    }

    fn drain_bg_results(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                BgResult::Status(Ok(snap)) => {
                    self.poll_in_flight = false;
                    self.state.daemon_error = None;
                    self.state.status = Some(snap);
                }
                BgResult::Status(Err(err)) => {
                    self.poll_in_flight = false;
                    self.state.daemon_error = Some(err);
                }
                BgResult::ConfigSaved(Ok(())) => {
                    self.state.toast = Some(("Pengaturan disimpan.".to_string(), false));
                }
                BgResult::ConfigSaved(Err(err)) => {
                    self.state.toast = Some((err, true));
                }
                BgResult::AiReply(Ok(reply)) => {
                    self.state.ai_loading = false;
                    self.state.ai_reply = Some(reply);
                    self.state.toast = Some(("Analisa AI diterima.".to_string(), false));
                }
                BgResult::AiReply(Err(err)) => {
                    self.state.ai_loading = false;
                    self.state.toast = Some((err, true));
                }
                BgResult::TicketSubmitted(Ok(())) => {
                    self.state.toast =
                        Some(("Tiket tersanitasi dikirim ke admin.".to_string(), false));
                }
                BgResult::TicketSubmitted(Err(err)) => {
                    self.state.toast = Some((err, true));
                }
                BgResult::Autostart(Ok(enabled)) => {
                    self.state.config.auto_start_enabled = enabled;
                    let msg = if enabled {
                        "Auto-Start 1x Izin Admin diaktifkan."
                    } else {
                        "Auto-Start dinonaktifkan."
                    };
                    self.state.toast = Some((msg.to_string(), false));
                }
                BgResult::Autostart(Err(err)) => {
                    self.state.toast = Some((err, true));
                }
                BgResult::ReleaseCheck(Ok(Some(info))) => {
                    self.state.checking_release = false;
                    self.state.release_status = Some(format!(
                        "Versi baru tersedia: v{} ({})",
                        info.version, info.html_url
                    ));
                    self.state.latest_release = Some(info);
                }
                BgResult::ReleaseCheck(Ok(None)) => {
                    self.state.checking_release = false;
                    self.state.latest_release = None;
                    self.state.release_status =
                        Some("Anda sudah memakai versi terbaru DPing.".to_string());
                }
                BgResult::ReleaseCheck(Err(err)) => {
                    self.state.checking_release = false;
                    self.state.release_status = Some(format!("Gagal cek rilis: {err}"));
                }
                BgResult::UpdateDownloaded(Ok((path, is_installer))) => {
                    self.state.installing_update = false;
                    match apply_downloaded_update(&path, is_installer) {
                        Ok(()) => std::process::exit(0),
                        Err(err) => {
                            self.state.release_status = Some(format!("Gagal memasang update: {err}"));
                            self.state.toast = Some((err, true));
                        }
                    }
                }
                BgResult::UpdateDownloaded(Err(err)) => {
                    self.state.installing_update = false;
                    self.state.release_status = Some(format!("Gagal mengunduh update: {err}"));
                    self.state.toast = Some((err, true));
                }
                BgResult::ElevateResult(Ok(())) => {
                    self.state.toast = Some((
                        "Layanan DPing ditingkatkan ke Mode Penuh (Admin).".to_string(),
                        false,
                    ));
                }
                BgResult::ElevateResult(Err(err)) => {
                    self.state.toast = Some((err, true));
                }
                BgResult::DnsBenchResult(results) => {
                    self.state.dns_benchmark_loading = false;
                    let best_opt = results.iter().find_map(|(srv, rtt)| rtt.map(|_| srv.clone()));
                    self.state.dns_benchmark = results;
                    self.state.toast = Some(("Benchmark DNS selesai.".to_string(), false));
                    if self.state.pending_ai_apply_best_dns {
                        self.state.pending_ai_apply_best_dns = false;
                        if let Some(best) = best_opt {
                            let is_limited = self
                                .state
                                .status
                                .as_ref()
                                .is_some_and(|s| s.mode == EngineMode::LimitedUserMode);
                            if !is_limited {
                                self.send_dns_command(IpcRequest::ApplyDnsOverride {
                                    servers: vec![best.clone()],
                                });
                                self.state.chat_history.push(ChatTurn {
                                    role: "assistant".to_string(),
                                    content: format!("AI Agent menerapkan DNS tercepat ({best}) ke adapter aktif dengan backup otomatis."),
                                });
                            } else {
                                self.state.chat_history.push(ChatTurn {
                                    role: "assistant".to_string(),
                                    content: format!("DNS tercepat ditemukan: {best}. Aktifkan Mode Admin agar DPing bisa menerapkannya otomatis."),
                                });
                            }
                        }
                    }
                }
                BgResult::BufferbloatIdle(res) => {
                    self.state.bb_idle_loading = false;
                    self.state.bb_idle_ms = res;
                    self.state.toast = Some((
                        if res.is_some() {
                            "Pengukuran ping santai selesai.".to_string()
                        } else {
                            "Ping santai tidak menerima balasan.".to_string()
                        },
                        res.is_none(),
                    ));
                }
                BgResult::BufferbloatLoaded(res) => {
                    self.state.bb_loaded_loading = false;
                    self.state.bb_loaded_ms = res;
                    self.state.toast = Some((
                        if res.is_some() {
                            "Pengukuran ping saat beban selesai.".to_string()
                        } else {
                            "Ping saat beban tidak menerima balasan.".to_string()
                        },
                        res.is_none(),
                    ));
                }
                BgResult::ConnAbA(res) => {
                    self.state.conn_ab_loading = None;
                    self.state.conn_ab_a = Some(res);
                    self.state.toast = Some(("Pengukuran Koneksi A selesai.".to_string(), false));
                }
                BgResult::ConnAbB(res) => {
                    self.state.conn_ab_loading = None;
                    self.state.conn_ab_b = Some(res);
                    self.state.toast = Some(("Pengukuran Koneksi B selesai.".to_string(), false));
                }
                BgResult::WarpStatus(ws) => {
                    self.state.warp_loading = false;
                    self.state.warp_state = Some(ws);
                }
                BgResult::WarpAction(Ok(ws), desired_on) => {
                    self.state.warp_loading = false;
                    self.state.warp_state = Some(ws.clone());
                    let is_on = ws == WarpState::Connected;
                    if self.state.config.keep_warp_enabled != (desired_on && is_on) {
                        self.state.config.keep_warp_enabled = desired_on && is_on;
                        self.send_config_update(self.state.config.clone());
                    }
                    let msg = if is_on {
                        "Cloudflare WARP terhubung & disinkronkan dengan VPN & Tunnel."
                    } else if desired_on {
                        "Perintah WARP terkirim — cek status koneksi Anda."
                    } else {
                        "Cloudflare WARP dimatikan."
                    };
                    self.state.toast = Some((msg.to_string(), false));
                }
                BgResult::WarpAction(Err(err), _) => {
                    self.state.warp_loading = false;
                    self.state.toast = Some((err, true));
                }
                BgResult::WarpAbDone(Ok(ab)) => {
                    self.state.warp_ab_loading = false;
                    self.state.warp_state = Some(if ab.restored_to_connected {
                        WarpState::Connected
                    } else {
                        WarpState::Disconnected
                    });
                    self.state.warp_ab_result = Some(ab);
                    self.state.toast = Some(("Uji A/B WARP selesai.".to_string(), false));
                }
                BgResult::WarpAbDone(Err(err)) => {
                    self.state.warp_ab_loading = false;
                    self.state.toast = Some((err, true));
                }
                BgResult::WifiRssi(rssi) => {
                    self.env_poll_in_flight = false;
                    self.state.wifi_rssi = rssi;
                }
                BgResult::ActiveNetApps(apps) => {
                    self.state.active_net_apps = apps;
                }
                BgResult::VpnAction(Ok(msg)) => {
                    self.state.toast = Some((msg, false));
                    self.trigger_poll();
                }
                BgResult::VpnAction(Err(err)) => {
                    self.state.toast = Some((err, true));
                    self.trigger_poll();
                }
                BgResult::DnsAction(Ok(msg)) => {
                    self.state.toast = Some((msg, false));
                    self.trigger_poll();
                }
                BgResult::DnsAction(Err(err)) => {
                    self.state.toast = Some((err, true));
                    self.trigger_poll();
                }
                BgResult::ChatReply(Ok(reply)) => {
                    self.state.chat_loading = false;
                    let (_, actions) = assistant::parse_ai_actions(&reply);
                    let should_apply = self.state.pending_ai_auto_apply;
                    self.state.pending_ai_auto_apply = false;
                    self.state.chat_history.push(ChatTurn {
                        role: "assistant".to_string(),
                        content: reply,
                    });
                    if should_apply && !actions.is_empty() {
                        let mut applied = Vec::new();
                        for act in actions {
                            self.execute_ai_agent_action(act);
                            applied.push(act.label());
                        }
                        self.state.chat_history.push(ChatTurn {
                            role: "assistant".to_string(),
                            content: format!("Aksi aman dijalankan otomatis: {}.", applied.join(", ")),
                        });
                    }
                }
                BgResult::ChatReply(Err(err)) => {
                    self.state.chat_loading = false;
                    self.state.pending_ai_auto_apply = false;
                    self.state.chat_history.push(ChatTurn {
                        role: "assistant".to_string(),
                        content: format!("Maaf, belum bisa menjawab: {err}"),
                    });
                }
            }
        }
    }

    fn execute_ai_agent_action(&mut self, act: assistant::AiAgentAction) {
        let is_limited = self
            .state
            .status
            .as_ref()
            .is_some_and(|s| s.mode == EngineMode::LimitedUserMode);
        match act {
            assistant::AiAgentAction::BenchmarkDns => {
                self.trigger_dns_benchmark();
            }
            assistant::AiAgentAction::ApplyBestDns => {
                if let Some(best) = self
                    .state
                    .dns_benchmark
                    .iter()
                    .find_map(|(srv, rtt)| rtt.map(|_| srv.clone()))
                {
                    if !is_limited {
                        self.send_dns_command(IpcRequest::ApplyDnsOverride {
                            servers: vec![best],
                        });
                    } else {
                        self.state.toast = Some((
                            "Aktifkan Mode Admin agar AI Agent dapat menerapkan DNS otomatis.".to_string(),
                            true,
                        ));
                    }
                } else {
                    self.state.pending_ai_apply_best_dns = true;
                    self.trigger_dns_benchmark();
                }
            }
            assistant::AiAgentAction::DisableVpns => {
                if !is_limited {
                    self.send_vpn_command(IpcRequest::DisableDetectedVpns);
                } else {
                    self.state.toast = Some((
                        "Aktifkan Mode Admin untuk mematikan layanan VPN/tunnel.".to_string(),
                        true,
                    ));
                }
            }
            assistant::AiAgentAction::EnableFocusMode => {
                self.state.config.auto_focus_mode = true;
                self.send_config_update(self.state.config.clone());
                self.state.toast = Some((
                    "Mode Fokus Game Otomatis diaktifkan.".to_string(),
                    false,
                ));
            }
            assistant::AiAgentAction::EnableWifiScanPause => {
                self.state.config.auto_pause_wifi_scan = true;
                self.send_config_update(self.state.config.clone());
                self.state.toast = Some((
                    "Jeda otomatis background scan Wi-Fi diaktifkan.".to_string(),
                    false,
                ));
            }
            assistant::AiAgentAction::TestWarpAb => {
                self.trigger_warp_ab();
            }
        }
    }

    fn send_chat_message(&mut self, text: String) {
        self.send_chat_message_with_mode(text, false);
    }

    fn send_chat_message_with_mode(&mut self, text: String, auto_apply: bool) {
        if self.state.chat_loading {
            return;
        }
        let prior = self.state.chat_history.clone();
        self.state.chat_history.push(ChatTurn {
            role: "user".to_string(),
            content: text.clone(),
        });
        self.state.chat_loading = true;
        self.state.pending_ai_auto_apply = auto_apply;

        // Attach live local telemetry snapshot (zero PII) so the AI Agent diagnoses accurately.
        let mut live_notes = Vec::new();
        if let Some(rssi) = &self.state.wifi_rssi {
            live_notes.push(format!(
                "Wi-Fi: {} ch {:?} sinyal {:?}% RSSI {:?} dBm",
                rssi.band_label, rssi.channel, rssi.signal_percent, rssi.rssi_dbm
            ));
        }
        if !self.state.active_net_apps.is_empty() {
            let summary: Vec<String> = self
                .state
                .active_net_apps
                .iter()
                .take(5)
                .map(|a| format!("{}({} TCP)", a.exe_name, a.tcp_connections))
                .collect();
            live_notes.push(format!("App TCP aktif: {}", summary.join(", ")));
        }
        live_notes.push(format!(
            "Opsi DPing: auto_pause_wifi_scan={}, auto_focus_mode={}, keep_warp_enabled={}",
            self.state.config.auto_pause_wifi_scan,
            self.state.config.auto_focus_mode,
            self.state.config.keep_warp_enabled
        ));
        let enriched_msg = format!("{text}\n\n[Data live tersanitasi]\n{}", live_notes.join("\n"));

        let tx = self.tx.clone();
        thread::spawn(move || {
            let res = match send_pipe_request(
                DPING_PIPE_NAME,
                &IpcRequest::SendChatMessage {
                    history: prior,
                    message: enriched_msg,
                },
            ) {
                Ok(IpcResponse::ChatReply(reply)) => Ok(reply),
                Ok(IpcResponse::Error(msg)) => Err(msg),
                Ok(_) => Err("Respons chatbot AI tidak valid.".to_string()),
                Err(err) => Err(err.to_string()),
            };
            let _ = tx.send(BgResult::ChatReply(res));
        });
    }

    fn open_router_page(&mut self) {
        let Some(gw) = detect_default_gateway_ipv4() else {
            self.state.toast = Some((
                "Alamat router lokal tidak terdeteksi otomatis.".to_string(),
                true,
            ));
            return;
        };
        let url = format!("http://{gw}/");
        let verb = to_wide_null("open");
        let target = to_wide_null(&url);
        // SAFETY: `gw` is validated as a private IPv4 address; opens user's default browser.
        let res = unsafe {
            ShellExecuteW(
                None,
                PCWSTR(verb.as_ptr()),
                PCWSTR(target.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            )
        };
        if (res.0 as isize) > 32 {
            self.state.toast = Some((format!("Membuka halaman router {url}..."), false));
        } else {
            self.state.toast = Some(("Gagal membuka browser ke halaman router.".to_string(), true));
        }
    }

    fn send_dns_command(&self, req: IpcRequest) {
        let tx = self.tx.clone();
        thread::spawn(move || {
            let res = match send_pipe_request(DPING_PIPE_NAME, &req) {
                Ok(IpcResponse::DnsActionResult(msg)) => Ok(msg),
                Ok(IpcResponse::Error(msg)) => Err(msg),
                Ok(_) => Err("Respons pengaturan DNS tidak valid.".to_string()),
                Err(err) => Err(err.to_string()),
            };
            let _ = tx.send(BgResult::DnsAction(res));
        });
    }

    fn send_vpn_command(&self, req: IpcRequest) {
        let tx = self.tx.clone();
        thread::spawn(move || {
            let res = match send_pipe_request(DPING_PIPE_NAME, &req) {
                Ok(IpcResponse::VpnActionResult(msg)) => Ok(msg),
                Ok(IpcResponse::Error(msg)) => Err(msg),
                Ok(_) => Err("Respons VPN/tunnel tidak valid.".to_string()),
                Err(err) => Err(err.to_string()),
            };
            let _ = tx.send(BgResult::VpnAction(res));
        });
    }

    fn trigger_dns_benchmark(&mut self) {
        if self.state.dns_benchmark_loading {
            return;
        }
        self.state.dns_benchmark_loading = true;
        let tx = self.tx.clone();
        thread::spawn(move || {
            let candidates: Vec<IpAddr> = DEFAULT_DNS_CANDIDATES
                .iter()
                .filter_map(|s| s.parse().ok())
                .collect();
            let mut results: Vec<(String, Option<f32>)> = WinAdapterAuditor
                .benchmark_dns(&candidates)
                .into_iter()
                .map(|(ip, rtt)| (ip.to_string(), rtt))
                .collect();
            results.sort_by(|a, b| match (a.1, b.1) {
                (Some(x), Some(y)) => x.total_cmp(&y),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => a.0.cmp(&b.0),
            });
            let _ = tx.send(BgResult::DnsBenchResult(results));
        });
    }

    fn trigger_bufferbloat(&mut self, loaded: bool) {
        if self.state.bb_idle_loading || self.state.bb_loaded_loading {
            return;
        }
        if loaded {
            self.state.bb_loaded_loading = true;
        } else {
            self.state.bb_idle_loading = true;
        }
        let tx = self.tx.clone();
        thread::spawn(move || {
            let target: IpAddr = BUFFERBLOAT_TARGET_IP.parse().unwrap();
            let p50 = measure_burst_p50(target, 8);
            let _ = tx.send(if loaded {
                BgResult::BufferbloatLoaded(p50)
            } else {
                BgResult::BufferbloatIdle(p50)
            });
        });
    }

    fn trigger_warp_check(&mut self) {
        if self.state.warp_loading {
            return;
        }
        self.state.warp_loading = true;
        let tx = self.tx.clone();
        thread::spawn(move || {
            let state = detect_warp_status();
            let _ = tx.send(BgResult::WarpStatus(state));
        });
    }

    fn trigger_env_poll(&mut self) {
        if self.env_poll_in_flight {
            return;
        }
        self.env_poll_in_flight = true;
        self.last_env_poll = Instant::now();
        let tx = self.tx.clone();
        let mut excludes = self.state.config.strict_safelist.clone();
        for g in &self.state.config.games {
            excludes.push(g.exe_name.clone());
            if let Some(l) = &g.owned_by_launcher {
                excludes.push(l.clone());
            }
        }
        thread::spawn(move || {
            let apps = detect_active_network_apps(&excludes);
            let _ = tx.send(BgResult::ActiveNetApps(apps));
            let rssi = read_live_wifi_rssi();
            let _ = tx.send(BgResult::WifiRssi(rssi));
        });
    }

    fn trigger_conn_ab(&mut self, is_b: bool) {
        if self.state.conn_ab_loading.is_some() {
            return;
        }
        self.state.conn_ab_loading = Some(is_b);
        let tx = self.tx.clone();
        thread::spawn(move || {
            let target: IpAddr = BUFFERBLOAT_TARGET_IP.parse().unwrap();
            let res = measure_ab_connection(target, 15, 950);
            let _ = tx.send(if is_b {
                BgResult::ConnAbB(res)
            } else {
                BgResult::ConnAbA(res)
            });
        });
    }

    fn trigger_warp_toggle(&mut self, connect: bool) {
        if self.state.warp_loading || self.state.warp_ab_loading {
            return;
        }
        self.state.warp_loading = true;
        let tx = self.tx.clone();
        thread::spawn(move || {
            let res = set_warp_connected(connect);
            let _ = tx.send(BgResult::WarpAction(res, connect));
        });
    }

    fn trigger_warp_ab(&mut self) {
        if self.state.warp_loading || self.state.warp_ab_loading {
            return;
        }
        self.state.warp_ab_loading = true;
        let tx = self.tx.clone();
        thread::spawn(move || {
            let target: IpAddr = BUFFERBLOAT_TARGET_IP.parse().unwrap();
            let res = run_warp_ab_test(target);
            let _ = tx.send(BgResult::WarpAbDone(res));
        });
    }

    fn open_warp_download(&mut self) {
        let verb = to_wide_null("open");
        let file = to_wide_null(WARP_DOWNLOAD_URL);
        unsafe {
            ShellExecuteW(
                None,
                PCWSTR(verb.as_ptr()),
                PCWSTR(file.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            );
        }
        self.state.toast = Some((
            "Membuka halaman resmi unduhan Cloudflare WARP...".to_string(),
            false,
        ));
    }

    fn trigger_install_update(&mut self) {
        if self.state.installing_update {
            return;
        }
        let Some(rel) = self.state.latest_release.clone() else {
            return;
        };
        let prefer_installer = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .is_some_and(|dir| {
                let pf = std::env::var_os("ProgramFiles").map(std::path::PathBuf::from);
                let pf86 = std::env::var_os("ProgramFiles(x86)").map(std::path::PathBuf::from);
                is_under_program_files(&dir, pf.as_deref(), pf86.as_deref())
            });
        let dest_dir = self.state.data_paths.base_dir.join("updates");
        self.state.installing_update = true;
        self.state.release_status = Some(format!(
            "Mengunduh & memverifikasi SHA-256 DPing v{}...",
            rel.version
        ));
        let tx = self.tx.clone();
        thread::spawn(move || {
            let res = download_and_verify_release_asset(&rel, prefer_installer, &dest_dir)
                .map_err(|e| e.to_string());
            let _ = tx.send(BgResult::UpdateDownloaded(res));
        });
    }

    fn trigger_elevate_handoff(&mut self) {
        self.state.toast = Some((
            "Menutup layanan tray terbatas dan meminta izin Admin...".to_string(),
            false,
        ));
        let tx = self.tx.clone();
        thread::spawn(move || {
            let res = request_elevated_handoff();
            let _ = tx.send(BgResult::ElevateResult(res));
        });
    }

    fn handle_checks_action(&mut self, act: checks::ChecksAction) {
        match act {
            checks::ChecksAction::None => {}
            checks::ChecksAction::BenchmarkDns => self.trigger_dns_benchmark(),
            checks::ChecksAction::ApplyDns(servers) => {
                self.state.toast = Some((
                    format!("Menerapkan DNS {} ke adapter aktif...", servers.join(", ")),
                    false,
                ));
                self.send_dns_command(IpcRequest::ApplyDnsOverride { servers });
            }
            checks::ChecksAction::RestoreDns => {
                self.state.toast =
                    Some(("Mengembalikan DNS ke setelan awal...".to_string(), false));
                self.send_dns_command(IpcRequest::RestoreDnsOverride);
            }
            checks::ChecksAction::MeasureBufferbloatIdle => self.trigger_bufferbloat(false),
            checks::ChecksAction::MeasureBufferbloatLoaded => self.trigger_bufferbloat(true),
            checks::ChecksAction::MeasureConnAbA => self.trigger_conn_ab(false),
            checks::ChecksAction::MeasureConnAbB => self.trigger_conn_ab(true),
            checks::ChecksAction::CheckWarp => self.trigger_warp_check(),
            checks::ChecksAction::ToggleWarp(connect) => self.trigger_warp_toggle(connect),
            checks::ChecksAction::OpenWarpDownload => self.open_warp_download(),
            checks::ChecksAction::RunWarpAbTest => self.trigger_warp_ab(),
            checks::ChecksAction::OpenRouterPage => self.open_router_page(),
            checks::ChecksAction::DisableVpns => {
                self.state.toast = Some((
                    "Mematikan layanan & menjeda proses VPN/tunnel...".to_string(),
                    false,
                ));
                self.send_vpn_command(IpcRequest::DisableDetectedVpns);
            }
            checks::ChecksAction::RestoreVpns => {
                self.state.toast = Some((
                    "Menyalakan kembali layanan & proses VPN/tunnel...".to_string(),
                    false,
                ));
                self.send_vpn_command(IpcRequest::RestoreDisabledVpns);
            }
            checks::ChecksAction::Elevate => self.trigger_elevate_handoff(),
        }
    }

    fn render_sidebar(&mut self, ui: &mut egui::Ui) {
        // App identity header (real DPing logo + mode/version).
        ui.horizontal(|ui| {
            if let Some(tex) = &self.logo_texture {
                ui.add(egui::Image::new(tex).fit_to_exact_size(egui::vec2(34.0, 34.0)));
            } else {
                let (badge_rect, _) =
                    ui.allocate_exact_size(egui::vec2(34.0, 34.0), egui::Sense::hover());
                ui.painter().circle_filled(badge_rect.center(), 16.0, theme::ACCENT);
                theme::paint_icon(
                    ui.painter(),
                    badge_rect,
                    theme::IconKind::Pulse,
                    egui::Color32::WHITE,
                );
            }

            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 1.0;
                ui.label(
                    RichText::new("DPing")
                        .color(theme::TEXT)
                        .size(theme::FS_EMPHASIS)
                        .strong(),
                );
                let mode_text = match self.state.status.as_ref().map(|s| s.mode) {
                    Some(EngineMode::FullAdmin) => {
                        format!("Mode Admin · v{}", env!("CARGO_PKG_VERSION"))
                    }
                    Some(EngineMode::LimitedUserMode) => {
                        format!("Mode Terbatas · v{}", env!("CARGO_PKG_VERSION"))
                    }
                    None => format!("Menghubungkan · v{}", env!("CARGO_PKG_VERSION")),
                };
                ui.label(
                    RichText::new(mode_text)
                        .color(theme::TEXT_MUTED)
                        .size(theme::FS_CAPTION),
                );
            });
        });

        ui.add_space(theme::SP_MD);

        // Rounded search bar.
        egui::Frame::new()
            .fill(theme::SURFACE_SUBTLE)
            .stroke(Stroke::new(1.0, theme::BORDER))
            .corner_radius(CornerRadius::same(theme::R_SM))
            .inner_margin(Margin::symmetric(8, 5))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let (ir, _) =
                        ui.allocate_exact_size(egui::vec2(15.0, 15.0), egui::Sense::hover());
                    theme::paint_icon(ui.painter(), ir, theme::IconKind::Search, theme::TEXT_DIM);
                    ui.add(
                        egui::TextEdit::singleline(&mut self.state.sidebar_search)
                            .hint_text("Cari pengaturan...")
                            .frame(egui::Frame::NONE)
                            .desired_width(f32::INFINITY),
                    );
                });
            });

        ui.add_space(theme::SP_SM);

        let q = self.state.sidebar_search.clone();

        egui::ScrollArea::vertical().show(ui, |ui| {
            // Section 1: Koneksi
            let show_home = sidebar_matches(&q, "Beranda", "ping status grafik latency home");
            let show_checks = sidebar_matches(&q, "Cek Koneksi", "dns bufferbloat warp test router");
            let show_vpn = sidebar_matches(&q, "VPN & Tunnel", "radmin netbird hamachi zerotier warp");
            let show_ai = sidebar_matches(&q, "Asisten AI", "chat bot bantuan ai gratis");
            if show_home || show_checks || show_vpn || show_ai {
                theme::sidebar_section(ui, "Koneksi");
                if show_home
                    && theme::sidebar_item(
                        ui,
                        theme::IconKind::Home,
                        "Beranda",
                        self.page == SettingsPage::Home,
                    )
                    .clicked()
                {
                    self.page = SettingsPage::Home;
                }
                if show_checks
                    && theme::sidebar_item(
                        ui,
                        theme::IconKind::Pulse,
                        "Cek Koneksi",
                        self.page == SettingsPage::Checks,
                    )
                    .clicked()
                {
                    self.page = SettingsPage::Checks;
                }
                if show_vpn
                    && theme::sidebar_item(
                        ui,
                        theme::IconKind::Shield,
                        "VPN & Tunnel",
                        self.page == SettingsPage::Vpn,
                    )
                    .clicked()
                {
                    self.page = SettingsPage::Vpn;
                }
                if show_ai
                    && theme::sidebar_item(
                        ui,
                        theme::IconKind::Message,
                        "Asisten AI",
                        self.page == SettingsPage::Assistant,
                    )
                    .clicked()
                {
                    self.page = SettingsPage::Assistant;
                }
            }

            // Section 2: Game & Aplikasi
            let show_games =
                sidebar_matches(&q, "Game Terdaftar", "valorant cs2 dota roblox daftar game");
            let show_safe =
                sidebar_matches(&q, "Safelist & Jeda", "protect suspend discord obs opt-in");
            if show_games || show_safe {
                ui.add_space(theme::SP_SM);
                sidebar_hairline(ui);
                theme::sidebar_section(ui, "Game & Aplikasi");
                if show_games {
                    if theme::sidebar_item(
                        ui,
                        theme::IconKind::Gamepad,
                        "Game Terdaftar",
                        self.page == SettingsPage::RegisteredGames,
                    )
                    .clicked()
                    {
                        self.page = SettingsPage::RegisteredGames;
                    }
                    if self.page == SettingsPage::RegisteredGames {
                        theme::sidebar_sub_item(ui, "Game Saat Ini", true);
                        theme::sidebar_sub_item(ui, "Game Ditambahkan", false);
                    }
                }
                if show_safe
                    && theme::sidebar_item(
                        ui,
                        theme::IconKind::Lock,
                        "Safelist & Jeda",
                        self.page == SettingsPage::Safelist,
                    )
                    .clicked()
                {
                    self.page = SettingsPage::Safelist;
                }
            }

            // Section 3: Sistem
            let show_sys =
                sidebar_matches(&q, "Perilaku Otomatis", "autostart wifi scan update rilis");
            let show_dev =
                sidebar_matches(&q, "Detail Teknis", "developer traceroute etw ai json webhook");
            if show_sys || show_dev {
                ui.add_space(theme::SP_SM);
                sidebar_hairline(ui);
                theme::sidebar_section(ui, "Sistem");
                if show_sys
                    && theme::sidebar_item(
                        ui,
                        theme::IconKind::Sliders,
                        "Perilaku Otomatis",
                        self.page == SettingsPage::System,
                    )
                    .clicked()
                {
                    self.page = SettingsPage::System;
                }
                if show_dev
                    && theme::sidebar_item(
                        ui,
                        theme::IconKind::Code,
                        "Detail Teknis",
                        self.page == SettingsPage::Developer,
                    )
                    .clicked()
                {
                    self.page = SettingsPage::Developer;
                }
            }

            if let Some(status) = &self.state.status {
                ui.add_space(theme::SP_MD);
                sidebar_hairline(ui);
                ui.add_space(theme::SP_SM);
                let badges = format_status_badges(status);
                let dot_color = if status.rollback_clean {
                    theme::OK
                } else if status.active_game.is_some()
                    || !status.vpn_disabled_names.is_empty()
                    || !status.active_dns_override.is_empty()
                {
                    theme::INFO
                } else {
                    theme::WARN
                };
                ui.horizontal_wrapped(|ui| {
                    theme::status_dot(ui, dot_color, 3.5);
                    ui.label(
                        RichText::new(badges.rollback_badge)
                            .color(theme::TEXT_MUTED)
                            .size(theme::FS_CAPTION),
                    );
                });
                if status.mode == EngineMode::LimitedUserMode {
                    ui.add_space(theme::SP_SM);
                    if theme::sidebar_item(ui, theme::IconKind::Power, "Aktifkan Mode Admin", false)
                        .clicked()
                    {
                        self.trigger_elevate_handoff();
                    }
                }
            }
        });
    }
}

fn sidebar_hairline(ui: &mut egui::Ui) {
    let w = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(egui::vec2(w, 1.0), egui::Sense::hover());
    ui.painter()
        .line_segment([rect.left_center(), rect.right_center()], Stroke::new(1.0, theme::BORDER));
}

impl eframe::App for DpingUiApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.drain_bg_results();
        if self.last_poll.elapsed() >= STATUS_POLL_INTERVAL {
            self.trigger_poll();
        }
        if self.page == SettingsPage::Home && self.last_env_poll.elapsed() >= Duration::from_secs(4)
        {
            self.trigger_env_poll();
        }
        ui.ctx().request_repaint_after(Duration::from_millis(250));

        // Left Discord-style settings navigation rail.
        egui::Panel::left("dping_sidebar")
            .exact_size(SIDEBAR_WIDTH)
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(theme::SIDEBAR_BG)
                    .stroke(Stroke::new(1.0, theme::BORDER))
                    .inner_margin(Margin::symmetric(theme::SP_MD as i8, theme::SP_LG as i8)),
            )
            .show(ui, |ui| {
                self.render_sidebar(ui);
            });

        // Compact top bar inside main pane (shows current section title + live feedback).
        egui::Panel::top("dping_content_header")
            .frame(
                egui::Frame::new()
                    .fill(theme::BG)
                    .stroke(Stroke::new(1.0, theme::BORDER))
                    .inner_margin(Margin::symmetric(theme::SP_XL as i8, 12)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(self.page.title())
                            .color(theme::TEXT)
                            .size(theme::FS_EMPHASIS)
                            .strong(),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if let Some((msg, is_err)) = &self.state.toast {
                            let c = if *is_err { theme::BAD } else { theme::OK };
                            theme::status_pill(ui, c, msg);
                        } else if let Some(err) = &self.state.daemon_error {
                            theme::status_pill(ui, theme::WARN, &format!("Tray offline: {err}"));
                        }
                    });
                });
            });

        // Main scrollable right content canvas: ScrollArea spans 100% width so the scrollbar
        // stays pinned cleanly at the far right edge at every resolution!
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(theme::BG)
                    .inner_margin(Margin::ZERO),
            )
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let outer_w = ui.available_width();
                        let pad_x = theme::SP_XL;
                        let inner_avail = (outer_w - pad_x * 2.0).max(320.0);
                        let content_w = inner_avail.min(CONTENT_MAX_WIDTH);
                        let side_pad = ((outer_w - content_w) * 0.5).max(pad_x);

                        ui.add_space(theme::SP_XL);
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 0.0;
                            ui.add_space(side_pad);
                            ui.allocate_ui_with_layout(
                                egui::vec2(content_w, 0.0),
                                egui::Layout::top_down(egui::Align::LEFT),
                                |ui| {
                                    ui.set_width(content_w);
                                    ui.spacing_mut().item_spacing.x = theme::SP_SM;
                                    self.render_active_page(ui);
                                },
                            );
                        });
                        ui.add_space(theme::SP_XL);
                    });
            });
    }
}

impl DpingUiApp {
    fn render_active_page(&mut self, ui: &mut egui::Ui) {
        match self.page {
            SettingsPage::Home => match dashboard::render(ui, &mut self.state) {
                dashboard::DashboardAction::None => {}
                dashboard::DashboardAction::Elevate => self.trigger_elevate_handoff(),
                dashboard::DashboardAction::DisableVpns => {
                    self.state.toast = Some((
                        "Mematikan layanan & menjeda proses VPN/tunnel...".to_string(),
                        false,
                    ));
                    self.send_vpn_command(IpcRequest::DisableDetectedVpns);
                }
                dashboard::DashboardAction::RestoreVpns => {
                    self.state.toast = Some((
                        "Menyalakan kembali layanan & proses VPN/tunnel...".to_string(),
                        false,
                    ));
                    self.send_vpn_command(IpcRequest::RestoreDisabledVpns);
                }
                dashboard::DashboardAction::OpenChecks => {
                    self.page = SettingsPage::Checks;
                }
                dashboard::DashboardAction::OpenGames => {
                    self.page = SettingsPage::RegisteredGames;
                }
                dashboard::DashboardAction::OpenVpn => {
                    self.page = SettingsPage::Vpn;
                }
                dashboard::DashboardAction::OpenSafelist => {
                    self.page = SettingsPage::Safelist;
                }
            },
            SettingsPage::Checks => {
                let act = checks::render(ui, &self.state);
                self.handle_checks_action(act);
            }
            SettingsPage::Vpn => {
                let act = checks::render_vpn_page(ui, &self.state);
                self.handle_checks_action(act);
            }
            SettingsPage::Assistant => match assistant::render(ui, &mut self.state) {
                assistant::AssistantAction::None => {}
                assistant::AssistantAction::SendMessage { text, auto_apply } => {
                    self.send_chat_message_with_mode(text, auto_apply);
                }
                assistant::AssistantAction::ExecuteAction(act) => {
                    self.execute_ai_agent_action(act);
                    self.state.chat_history.push(ChatTurn {
                        role: "assistant".to_string(),
                        content: format!("Menjalankan aksi aman: {}.", act.label()),
                    });
                }
                assistant::AssistantAction::ClearChat => self.state.chat_history.clear(),
            },
            SettingsPage::RegisteredGames => {
                match games::render_registered_games(ui, &mut self.state) {
                    games::GamesAction::None => {}
                    games::GamesAction::SaveConfig => {
                        self.send_config_update(self.state.config.clone());
                    }
                    games::GamesAction::OpenSafelist => {
                        self.page = SettingsPage::Safelist;
                    }
                    games::GamesAction::OpenChecks => {
                        self.page = SettingsPage::Checks;
                    }
                }
            }
            SettingsPage::Safelist => match games::render_safelist_page(ui, &mut self.state) {
                games::GamesAction::None => {}
                games::GamesAction::SaveConfig => {
                    self.send_config_update(self.state.config.clone());
                }
                games::GamesAction::OpenSafelist => {
                    self.page = SettingsPage::Safelist;
                }
                games::GamesAction::OpenChecks => {
                    self.page = SettingsPage::Checks;
                }
            },
            SettingsPage::System => match settings::render_system_page(ui, &mut self.state) {
                settings::SettingsAction::None => {}
                settings::SettingsAction::SaveConfig => {
                    self.send_config_update(self.state.config.clone());
                }
                settings::SettingsAction::ToggleAutostart(enable) => {
                    self.send_toggle_autostart(enable);
                }
                settings::SettingsAction::SubmitAdminTicket => {
                    self.send_admin_ticket();
                }
                settings::SettingsAction::CheckRelease => {
                    self.trigger_release_check();
                }
                settings::SettingsAction::InstallUpdate => {
                    self.trigger_install_update();
                }
                settings::SettingsAction::ConsultAi => {
                    self.send_ai_consult();
                }
                settings::SettingsAction::OpenDeveloper => {
                    self.page = SettingsPage::Developer;
                }
                settings::SettingsAction::AnalyzeLogsWithAi(prompt) => {
                    self.page = SettingsPage::Assistant;
                    self.send_chat_message(prompt);
                }
            },
            SettingsPage::Developer => {
                match settings::render_developer_page(ui, &mut self.state) {
                    settings::SettingsAction::None => {}
                    settings::SettingsAction::SaveConfig => {
                        self.send_config_update(self.state.config.clone());
                    }
                    settings::SettingsAction::ToggleAutostart(enable) => {
                        self.send_toggle_autostart(enable);
                    }
                    settings::SettingsAction::SubmitAdminTicket => {
                        self.send_admin_ticket();
                    }
                    settings::SettingsAction::CheckRelease => {
                        self.trigger_release_check();
                    }
                    settings::SettingsAction::InstallUpdate => {
                        self.trigger_install_update();
                    }
                    settings::SettingsAction::ConsultAi => {
                        self.send_ai_consult();
                    }
                    settings::SettingsAction::OpenDeveloper => {
                        self.page = SettingsPage::Developer;
                    }
                    settings::SettingsAction::AnalyzeLogsWithAi(prompt) => {
                        self.page = SettingsPage::Assistant;
                        self.send_chat_message(prompt);
                    }
                }
            }
        }
    }
}

/// Gracefully stops the daemon and applies a SHA-256 verified update binary or installer.
fn apply_downloaded_update(new_path: &std::path::Path, is_installer: bool) -> Result<(), String> {
    let _ = send_pipe_request(DPING_PIPE_NAME, &IpcRequest::ShutdownDaemon);
    thread::sleep(Duration::from_millis(600));

    if is_installer {
        let p_str = new_path
            .to_str()
            .ok_or_else(|| "path installer bukan UTF-8 valid".to_string())?;
        let verb = to_wide_null("open");
        let file = to_wide_null(p_str);
        let res = unsafe {
            ShellExecuteW(
                None,
                PCWSTR(verb.as_ptr()),
                PCWSTR(file.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            )
        };
        if (res.0 as isize) <= 32 {
            return Err("Gagal membuka installer pembaruan.".to_string());
        }
        return Ok(());
    }

    let current_exe =
        std::env::current_exe().map_err(|e| format!("gagal membaca lokasi dping.exe: {e}"))?;
    let script_path = new_path.with_file_name("_dping_apply_update.cmd");
    let new_s = new_path.to_string_lossy();
    let cur_s = current_exe.to_string_lossy();
    let script = format!(
        "@echo off\r\n\
         ping 127.0.0.1 -n 3 >nul\r\n\
         for /L %%i in (1,1,15) do (\r\n\
           copy /Y \"{new_s}\" \"{cur_s}\" >nul 2>&1 && goto done\r\n\
           ping 127.0.0.1 -n 2 >nul\r\n\
         )\r\n\
         :done\r\n\
         del /Q \"{new_s}\" >nul 2>&1\r\n\
         start \"\" \"{cur_s}\" --ui\r\n\
         del /Q \"%~f0\" >nul 2>&1\r\n"
    );
    std::fs::write(&script_path, script)
        .map_err(|e| format!("gagal membuat skrip pembaruan: {e}"))?;
    Command::new("cmd.exe")
        .args(["/C", &script_path.to_string_lossy()])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("gagal menjalankan skrip pembaruan: {e}"))?;
    Ok(())
}

/// Opens the lazy-spawned `eframe` diagnostics & settings window, auto-starting the tray daemon
/// if it is not already running so first-time Start Menu launches connect right away.
pub fn run_ui_window(data_paths: DataPaths) -> Result<(), Box<dyn Error>> {
    ensure_daemon_running();

    let icon = egui::IconData {
        rgba: LOGO_RGBA_64.to_vec(),
        width: 64,
        height: 64,
    };
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(UI_WINDOW_TITLE)
            .with_icon(std::sync::Arc::new(icon))
            .with_inner_size([1060.0, 720.0])
            .with_min_inner_size([900.0, 600.0]),
        ..Default::default()
    };

    eframe::run_native(
        UI_WINDOW_TITLE,
        options,
        Box::new(move |cc| {
            theme::apply_theme(&cc.egui_ctx);
            Ok(Box::new(DpingUiApp::new(&cc.egui_ctx, data_paths)))
        }),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{EngineMode, TrayIndicator};

    #[test]
    fn test_dashboard_status_copy_shows_limited_mode_banner_and_rollback_badge() {
        let snap = EngineStatusSnapshot {
            mode: EngineMode::LimitedUserMode,
            tray: TrayIndicator::IdleGray,
            active_game: None,
            current_ping_ms: None,
            current_jitter_ms: 0.0,
            current_loss_pct: 0.0,
            rollback_clean: true,
            wifi_scan_paused: false,
            focus_mode_active: false,
            status_headline: String::new(),
            recommended_actions: Vec::new(),
            vpn_disabled_names: Vec::new(),
            active_dns_override: Vec::new(),
            active_dns_interface: None,
            top_bandwidth_apps: Vec::new(),
            latest_report: None,
        };
        let badges = format_status_badges(&snap);
        let banner = badges
            .mode_banner
            .expect("LimitedUserMode must show banner");
        assert!(banner.contains("Mode Terbatas"));
        assert!(badges.rollback_badge.contains("Semua setelan kembali normal"));
    }

    #[test]
    fn test_active_session_rollback_badge_is_not_alarm_warning() {
        let active = EngineStatusSnapshot {
            mode: EngineMode::FullAdmin,
            tray: TrayIndicator::GuardingGreen,
            active_game: Some("Valorant".to_string()),
            current_ping_ms: Some(27.0),
            current_jitter_ms: 1.5,
            current_loss_pct: 0.0,
            rollback_clean: false,
            wifi_scan_paused: false,
            focus_mode_active: false,
            status_headline: String::new(),
            recommended_actions: Vec::new(),
            vpn_disabled_names: Vec::new(),
            active_dns_override: Vec::new(),
            active_dns_interface: None,
            top_bandwidth_apps: Vec::new(),
            latest_report: None,
        };
        let active_badges = format_status_badges(&active);
        assert!(
            active_badges.rollback_badge.contains("Sesi aktif"),
            "expected calm active-session badge, got: {}",
            active_badges.rollback_badge
        );

        let idle_dirty = EngineStatusSnapshot {
            active_game: None,
            ..active.clone()
        };
        let dirty_badges = format_status_badges(&idle_dirty);
        assert!(
            dirty_badges
                .rollback_badge
                .contains("Perlu pemeriksaan rollback"),
            "idle dirty state must still warn, got: {}",
            dirty_badges.rollback_badge
        );

        let vpn_paused = EngineStatusSnapshot {
            active_game: None,
            vpn_disabled_names: vec!["Service: RvControlSvc".to_string()],
            ..active.clone()
        };
        let vpn_badges = format_status_badges(&vpn_paused);
        assert!(
            vpn_badges.rollback_badge.contains("1 VPN/tunnel dijeda"),
            "expected calm VPN-paused badge, got: {}",
            vpn_badges.rollback_badge
        );

        let dns_active = EngineStatusSnapshot {
            active_game: None,
            active_dns_override: vec!["9.9.9.9".to_string()],
            active_dns_interface: Some("Wi-Fi".to_string()),
            ..active
        };
        let dns_badges = format_status_badges(&dns_active);
        assert!(
            dns_badges.rollback_badge.contains("DNS 9.9.9.9 aktif"),
            "expected calm DNS-active badge, got: {}",
            dns_badges.rollback_badge
        );
    }

    #[test]
    fn test_sidebar_matches_filters_label_and_keywords() {
        assert!(sidebar_matches("", "Beranda", "ping"));
        assert!(sidebar_matches("VPN", "VPN & Tunnel", "radmin netbird"));
        assert!(sidebar_matches("radmin", "VPN & Tunnel", "radmin netbird"));
        assert!(sidebar_matches("ETW", "Detail Teknis", "developer traceroute etw"));
        assert!(!sidebar_matches("spotify", "Beranda", "ping status grafik"));
    }

    #[test]
    fn test_elevated_handoff_shuts_down_daemon_before_relaunch() {
        use std::cell::RefCell;

        let order = RefCell::new(Vec::new());
        let res = elevate_with_handoff_hooks(
            || order.borrow_mut().push("shutdown"),
            || {
                order.borrow_mut().push("wait");
                true
            },
            || {
                order.borrow_mut().push("relaunch");
                Ok(())
            },
        );
        assert!(res.is_ok());
        assert_eq!(*order.borrow(), vec!["shutdown", "wait", "relaunch"]);

        let mut relaunched = false;
        let err = elevate_with_handoff_hooks(
            || {},
            || false,
            || {
                relaunched = true;
                Ok(())
            },
        )
        .unwrap_err();
        assert!(!relaunched, "must not relaunch if old daemon is still holding mutex");
        assert!(err.contains("Layanan tray lama"));
    }
}
