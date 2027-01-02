use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::net::IpAddr;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::analyzer::{
    AdapterAudit, AnalyzerStateMachine, DiagnosisVerdict, LinkType, ProbeSample, ProcessBandwidth,
    RemediationKind, RemediationOutcome,
};
use crate::config::{resolve_protection_decision, AppConfig, GameEntry, ProcessActionPolicy};
use crate::pii::{
    sanitize_diagnostic_bundle, DiagnosticHop, DiagnosticProcess, PiiContext, RawDiagnosticContext,
    SanitizedBundle, UnknownIssueTicket,
};
use crate::snapshot::{
    DnsBackup, LiveProcessInfo, SnapshotLoadStatus, SuspendedProcessRecord, SystemSnapshot,
    clear_snapshot, load_snapshot, plan_crash_recovery, save_snapshot_atomic,
};
use crate::storage::{append_rotating_jsonl, DataPaths};
use crate::win::adapter::{detect_vpn_processes, is_vpn_process_name, is_vpn_service_candidate};
use crate::win::{
    AdapterAuditor, EtwError, EtwTrafficSource, NetworkProber, PrivilegeManager, ProcessEnumerator,
    SystemMutator,
};

const MAX_TRACEROUTE_TTL: u8 = 15;
const LOSS_WINDOW_LEN: usize = 20;
const JITTER_WINDOW_LEN: usize = 15;
const SESSION_LOG_MAX_BYTES: u64 = 2 * 1024 * 1024;
const SESSION_LOG_MAX_FILES: usize = 5;
const MAX_RAW_LOGS: usize = 50;
pub const MAX_TIMELINE_POINTS: usize = 1_800;
const UDP_REFRESH_INTERVAL_MS: u64 = 3_000;
const WIFI_DISCONNECT_RESTORE_TICKS: u32 = 3;

/// Privilege mode under which the DPing orchestrator is operating.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EngineMode {
    FullAdmin,
    LimitedUserMode,
}

/// Color-coded tray indicator state exposed to the daemon tray and UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrayIndicator {
    IdleGray,
    GuardingGreen,
    MitigatedYellow,
    ExternalOrActionRed,
}

/// Single diagnostic sample point stored in the session timeline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimelinePoint {
    pub timestamp_ms: u64,
    pub anchor_rtt_ms: Option<f32>,
    pub gateway_rtt_ms: Option<f32>,
    pub jitter_ms: f32,
    pub loss_pct: f32,
    pub event_note: Option<String>,
}

/// Percentile latency summary computed from valid server/anchor timeline samples.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LatencyStats {
    pub samples: usize,
    pub p50_ms: Option<f32>,
    pub p95_ms: Option<f32>,
    pub p99_ms: Option<f32>,
}

/// Computes nearest-rank p50/p95/p99 latency stats, ignoring missing, NaN, infinite, or negative values.
pub fn compute_latency_stats(timeline: &[TimelinePoint]) -> LatencyStats {
    let mut vals: Vec<f32> = timeline
        .iter()
        .filter_map(|p| p.anchor_rtt_ms.filter(|v| v.is_finite() && *v >= 0.0))
        .collect();
    if vals.is_empty() {
        return LatencyStats::default();
    }
    vals.sort_by(|a, b| a.total_cmp(b));
    let n = vals.len();
    let pick = |pct: f64| -> f32 {
        let rank = (pct * n as f64).ceil() as usize;
        let idx = rank.saturating_sub(1).min(n - 1);
        vals[idx]
    };
    LatencyStats {
        samples: n,
        p50_ms: Some(pick(0.50)),
        p95_ms: Some(pick(0.95)),
        p99_ms: Some(pick(0.99)),
    }
}

/// Aggregated report for a completed or active gaming session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionReport {
    pub session_id: String,
    pub game_name: String,
    pub started_at_epoch_s: u64,
    pub ended_at_epoch_s: Option<u64>,
    pub timeline: Vec<TimelinePoint>,
    pub actions_taken: Vec<String>,
    pub external_fault_detected: bool,
    pub rollback_verified: bool,
    #[serde(default)]
    pub recommended_actions: Vec<String>,
    #[serde(default)]
    pub latency_stats: LatencyStats,
    pub unknown_issue_ticket: Option<UnknownIssueTicket>,
    pub latest_bundle: Option<SanitizedBundle>,
}

/// Live status snapshot exchanged with the UI over Named Pipe IPC.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EngineStatusSnapshot {
    pub mode: EngineMode,
    pub tray: TrayIndicator,
    pub active_game: Option<String>,
    pub current_ping_ms: Option<f32>,
    pub current_jitter_ms: f32,
    pub current_loss_pct: f32,
    pub rollback_clean: bool,
    #[serde(default)]
    pub wifi_scan_paused: bool,
    #[serde(default)]
    pub focus_mode_active: bool,
    #[serde(default)]
    pub status_headline: String,
    #[serde(default)]
    pub recommended_actions: Vec<String>,
    #[serde(default)]
    pub vpn_disabled_names: Vec<String>,
    #[serde(default)]
    pub active_dns_override: Vec<String>,
    #[serde(default)]
    pub active_dns_interface: Option<String>,
    #[serde(default)]
    pub top_bandwidth_apps: Vec<ProcessBandwidth>,
    pub latest_report: Option<SessionReport>,
}

/// Non-fatal or I/O errors produced by the DPing orchestrator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineError {
    ProcessEnumeration(String),
    Snapshot(String),
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProcessEnumeration(msg) => write!(f, "gagal membaca daftar proses: {msg}"),
            Self::Snapshot(msg) => write!(f, "kesalahan snapshot pemulihan: {msg}"),
        }
    }
}

impl std::error::Error for EngineError {}

struct ActiveSessionState {
    session_id: String,
    game: GameEntry,
    game_pid: u32,
    game_exe_path: Option<String>,
    started_at_epoch_s: u64,
    target_ip: Option<IpAddr>,
    target_port: Option<u16>,
    target_proto: Option<crate::win::TransportProto>,
    last_endpoint_refresh_ms: u64,
    anchor_ip: Option<IpAddr>,
    anchor_is_fallback_hop: bool,
    traffic_direction: String,
    if_index: Option<u32>,
    gateway_ip: Option<IpAddr>,
    isp_hop2_ip: Option<IpAddr>,
    border_hop_ip: Option<IpAddr>,
    initial_hops: Vec<(u8, Option<IpAddr>, Option<f32>)>,
    last_audit: Option<AdapterAudit>,
    snapshot: SystemSnapshot,
    services_paused: bool,
    qos_applied: bool,
    wifi_autoconf_paused: bool,
    focus_mode_active: bool,
    gateway_lost_streak: u32,
    local_mitigation_applied: bool,
    throttled_pids: Vec<u32>,
    suspended_pids: Vec<u32>,
    post_remediation_samples: Vec<ProbeSample>,
    timeline: Vec<TimelinePoint>,
    actions_taken: Vec<String>,
    recommended_actions: Vec<String>,
    status_headline: String,
    external_fault_detected: bool,
    unknown_issue_ticket: Option<UnknownIssueTicket>,
    latest_bundle: Option<SanitizedBundle>,
    raw_logs: Vec<String>,
    recent_anchor_rtts: VecDeque<f32>,
    recent_loss_window: VecDeque<bool>,
    last_traffic: Vec<ProcessBandwidth>,
    process_actions: HashMap<u32, String>,
}

impl ActiveSessionState {
    fn to_report(&self, ended_at_epoch_s: Option<u64>, rollback_verified: bool) -> SessionReport {
        SessionReport {
            session_id: self.session_id.clone(),
            game_name: self.game.display_name.clone(),
            started_at_epoch_s: self.started_at_epoch_s,
            ended_at_epoch_s,
            latency_stats: compute_latency_stats(&self.timeline),
            timeline: self.timeline.clone(),
            actions_taken: self.actions_taken.clone(),
            recommended_actions: self.recommended_actions.clone(),
            external_fault_detected: self.external_fault_detected,
            rollback_verified,
            unknown_issue_ticket: self.unknown_issue_ticket.clone(),
            latest_bundle: self.latest_bundle.clone(),
        }
    }

    fn push_log(&mut self, msg: impl Into<String>) {
        if self.raw_logs.len() >= MAX_RAW_LOGS {
            self.raw_logs.remove(0);
        }
        self.raw_logs.push(msg.into());
    }

    fn push_action_unique(&mut self, msg: String) {
        if !self.actions_taken.contains(&msg) {
            self.actions_taken.push(msg);
        }
    }
}

/// Core DPing orchestrator coordinating Windows inspection, 4-step diagnostics,
/// crash-safe remediation, and post-game rollback.
pub struct DpingEngine<P, N, A, E, M, U>
where
    P: ProcessEnumerator,
    N: NetworkProber,
    A: AdapterAuditor,
    E: EtwTrafficSource,
    M: SystemMutator,
    U: PrivilegeManager,
{
    config: AppConfig,
    paths: DataPaths,
    process_enum: P,
    prober: N,
    auditor: A,
    etw: E,
    mutator: M,
    privilege: U,
    pii: PiiContext,
    mode: EngineMode,
    etw_started: bool,
    analyzer: AnalyzerStateMachine,
    active_session: Option<ActiveSessionState>,
    latest_report: Option<SessionReport>,
    rollback_clean: bool,
    vpn_services_disabled: Vec<crate::snapshot::ServiceBackup>,
    vpn_suspended_disabled: Vec<SuspendedProcessRecord>,
    manual_dns_backup: Option<DnsBackup>,
    manual_dns_servers: Vec<String>,
    manual_dns_interface: Option<String>,
    current_ping_ms: Option<f32>,
    current_jitter_ms: f32,
    current_loss_pct: f32,
    tray: TrayIndicator,
    started_instant: Instant,
    session_counter: u64,
}

impl<P, N, A, E, M, U> DpingEngine<P, N, A, E, M, U>
where
    P: ProcessEnumerator,
    N: NetworkProber,
    A: AdapterAuditor,
    E: EtwTrafficSource,
    M: SystemMutator,
    U: PrivilegeManager,
{
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: AppConfig,
        paths: DataPaths,
        process_enum: P,
        prober: N,
        auditor: A,
        etw: E,
        mutator: M,
        privilege: U,
    ) -> Self {
        let mode = if privilege.is_elevated() {
            EngineMode::FullAdmin
        } else {
            EngineMode::LimitedUserMode
        };

        Self {
            config,
            paths,
            process_enum,
            prober,
            auditor,
            etw,
            mutator,
            privilege,
            pii: default_pii_context(),
            mode,
            etw_started: false,
            analyzer: AnalyzerStateMachine::new(),
            active_session: None,
            latest_report: None,
            rollback_clean: true,
            vpn_services_disabled: Vec::new(),
            vpn_suspended_disabled: Vec::new(),
            manual_dns_backup: None,
            manual_dns_servers: Vec::new(),
            manual_dns_interface: None,
            current_ping_ms: None,
            current_jitter_ms: 0.0,
            current_loss_pct: 0.0,
            tray: TrayIndicator::IdleGray,
            started_instant: Instant::now(),
            session_counter: 0,
        }
    }

    /// Overrides the PII scrubbing context (primarily for deterministic testing).
    pub fn with_pii_context(mut self, pii: PiiContext) -> Self {
        self.pii = pii;
        self
    }

    /// Updates the live PII scrubbing context (e.g., after Wi-Fi roaming).
    pub fn update_pii_context(&mut self, pii: PiiContext) {
        self.pii = pii;
    }

    /// Returns a reference to the current engine configuration.
    pub fn current_config(&self) -> &AppConfig {
        &self.config
    }

    /// Applies an updated runtime configuration.
    pub fn update_config(&mut self, cfg: AppConfig) {
        self.config = cfg;
        if let Some(session) = &mut self.active_session {
            if let Some(updated_game) = self
                .config
                .games
                .iter()
                .find(|g| g.id == session.game.id)
                .cloned()
            {
                session.game = updated_game;
            }
        }
    }

    /// Returns a point-in-time snapshot of engine status and latest session report.
    pub fn status_snapshot(&self) -> EngineStatusSnapshot {
        let report = match &self.active_session {
            Some(session) => Some(session.to_report(None, false)),
            None => self.latest_report.clone(),
        };

        EngineStatusSnapshot {
            mode: self.mode,
            tray: self.tray,
            active_game: self
                .active_session
                .as_ref()
                .map(|s| s.game.display_name.clone()),
            current_ping_ms: self.current_ping_ms,
            current_jitter_ms: self.current_jitter_ms,
            current_loss_pct: self.current_loss_pct,
            rollback_clean: self.rollback_clean,
            wifi_scan_paused: self
                .active_session
                .as_ref()
                .is_some_and(|s| s.wifi_autoconf_paused),
            focus_mode_active: self
                .active_session
                .as_ref()
                .is_some_and(|s| s.focus_mode_active),
            status_headline: self
                .active_session
                .as_ref()
                .map(|s| s.status_headline.clone())
                .unwrap_or_else(|| "DPing — Siaga menunggu game aktif".to_string()),
            recommended_actions: self
                .active_session
                .as_ref()
                .map(|s| s.recommended_actions.clone())
                .or_else(|| {
                    self.latest_report
                        .as_ref()
                        .map(|r| r.recommended_actions.clone())
                })
                .unwrap_or_default(),
            vpn_disabled_names: self.collect_vpn_disabled_names(),
            active_dns_override: self.manual_dns_servers.clone(),
            active_dns_interface: self.manual_dns_interface.clone(),
            top_bandwidth_apps: self
                .active_session
                .as_ref()
                .map(|s| {
                    let mut apps: Vec<ProcessBandwidth> = s
                        .last_traffic
                        .iter()
                        .filter(|p| {
                            (p.tx_bytes_per_sec + p.rx_bytes_per_sec) > 0
                                && resolve_protection_decision(&p.name, Some(&s.game), &self.config)
                                    != ProcessActionPolicy::StrictProtected
                        })
                        .cloned()
                        .collect();
                    apps.sort_by(|a, b| {
                        (b.tx_bytes_per_sec + b.rx_bytes_per_sec)
                            .cmp(&(a.tx_bytes_per_sec + a.rx_bytes_per_sec))
                    });
                    apps.truncate(6);
                    apps
                })
                .unwrap_or_default(),
            latest_report: report,
        }
    }

    fn collect_vpn_disabled_names(&self) -> Vec<String> {
        let mut names = Vec::with_capacity(
            self.vpn_services_disabled.len() + self.vpn_suspended_disabled.len(),
        );
        for svc in &self.vpn_services_disabled {
            names.push(format!("Service: {}", svc.name));
        }
        for rec in &self.vpn_suspended_disabled {
            names.push(exe_basename(&rec.image_name).to_string());
        }
        names
    }

    fn persist_vpn_snapshot(&mut self) -> Result<(), EngineError> {
        if let Some(session) = &mut self.active_session {
            session.snapshot.vpn_services = self.vpn_services_disabled.clone();
            session.snapshot.suspended_vpn_processes = self.vpn_suspended_disabled.clone();
            if self.manual_dns_backup.is_some() {
                session.snapshot.dns_backup = self.manual_dns_backup.clone();
            }
            save_snapshot_atomic(&self.paths.snapshot_path, &session.snapshot)
                .map_err(|e| EngineError::Snapshot(e.to_string()))?;
            self.rollback_clean = false;
            return Ok(());
        }

        if self.vpn_services_disabled.is_empty()
            && self.vpn_suspended_disabled.is_empty()
            && self.manual_dns_backup.is_none()
        {
            clear_snapshot(&self.paths.snapshot_path)
                .map_err(|e| EngineError::Snapshot(e.to_string()))?;
            self.rollback_clean = true;
            return Ok(());
        }

        let snap = SystemSnapshot {
            session_active: false,
            session_id: "manual-overrides".to_string(),
            created_at_epoch_s: current_epoch_s(),
            qos_policies_created: Vec::new(),
            previous_nla_value: None,
            services: Vec::new(),
            suspended_processes: Vec::new(),
            adapter_power_tweak: None,
            dns_backup: self.manual_dns_backup.clone(),
            wifi_autoconf_backup: None,
            focus_mode_backup: None,
            vpn_services: self.vpn_services_disabled.clone(),
            suspended_vpn_processes: self.vpn_suspended_disabled.clone(),
        };
        save_snapshot_atomic(&self.paths.snapshot_path, &snap)
            .map_err(|e| EngineError::Snapshot(e.to_string()))?;
        self.rollback_clean = false;
        Ok(())
    }

    /// Applies a custom IPv4 DNS server list to the currently active Wi-Fi/network adapter,
    /// keeping the original DNS/DHCP backup in `snapshot.json` for safe rollback.
    pub fn apply_dns_override(&mut self, servers: &[String]) -> Result<String, String> {
        if self.mode != EngineMode::FullAdmin {
            return Err("Butuh izin Admin untuk mengubah DNS adapter aktif.".to_string());
        }
        let mut parsed_ips = Vec::new();
        let mut clean_strs = Vec::new();
        for raw in servers.iter().take(2) {
            let trimmed = raw.trim();
            let ip: IpAddr = trimmed
                .parse()
                .map_err(|_| format!("alamat DNS tidak valid: '{trimmed}'"))?;
            let IpAddr::V4(v4) = ip else {
                return Err(format!("hanya alamat DNS IPv4 yang didukung: '{trimmed}'"));
            };
            if v4.is_unspecified() || v4.is_multicast() {
                return Err(format!("alamat DNS tidak diizinkan: '{trimmed}'"));
            }
            if !parsed_ips.contains(&ip) {
                parsed_ips.push(ip);
                clean_strs.push(v4.to_string());
            }
        }
        if parsed_ips.is_empty() {
            return Err("pilih minimal satu server DNS terlebih dahulu.".to_string());
        }

        let probe_dest: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1));
        let if_index = self
            .prober
            .best_interface_for(probe_dest)
            .map_err(|e| format!("gagal mendeteksi adapter aktif: {e}"))?;
        let audit = self
            .auditor
            .audit_active_adapter(if_index)
            .map_err(|e| format!("gagal membaca informasi adapter aktif: {e}"))?;
        let target_id = audit
            .wifi_interface_guid
            .clone()
            .unwrap_or_else(|| audit.interface_name.clone());
        let display_iface = audit.interface_name.clone();

        let new_backup = self
            .mutator
            .set_adapter_dns(&target_id, &parsed_ips)
            .map_err(|e| format!("gagal menerapkan DNS ke {display_iface}: {e}"))?;

        let prev_backup = self.manual_dns_backup.clone();
        let prev_servers = self.manual_dns_servers.clone();
        let prev_iface = self.manual_dns_interface.clone();

        let keep_original = prev_backup
            .as_ref()
            .is_some_and(|b| b.interface_luid.eq_ignore_ascii_case(&new_backup.interface_luid));
        self.manual_dns_backup = if keep_original {
            prev_backup.clone()
        } else {
            Some(new_backup.clone())
        };
        self.manual_dns_servers = clean_strs.clone();
        self.manual_dns_interface = Some(display_iface.clone());

        if let Err(err) = self.persist_vpn_snapshot() {
            let _ = self.mutator.restore_adapter_dns(&new_backup);
            self.manual_dns_backup = prev_backup;
            self.manual_dns_servers = prev_servers;
            self.manual_dns_interface = prev_iface;
            return Err(format!("gagal menyimpan snapshot pemulihan DNS: {err}"));
        }

        Ok(format!(
            "DNS {} diterapkan ke {display_iface}.",
            clean_strs.join(", ")
        ))
    }

    /// Restores the active adapter's original DNS/DHCP settings saved by `apply_dns_override`.
    pub fn restore_dns_override(&mut self) -> Result<String, String> {
        if self.mode != EngineMode::FullAdmin {
            return Err("Butuh izin Admin untuk memulihkan DNS adapter.".to_string());
        }
        let Some(backup) = self.manual_dns_backup.clone() else {
            return Ok("DNS sudah memakai pengaturan awal sistem.".to_string());
        };
        let iface_label = self
            .manual_dns_interface
            .clone()
            .unwrap_or_else(|| backup.interface_luid.clone());

        self.mutator
            .restore_adapter_dns(&backup)
            .map_err(|e| format!("gagal memulihkan DNS {iface_label}: {e}"))?;

        self.manual_dns_backup = None;
        self.manual_dns_servers.clear();
        self.manual_dns_interface = None;
        if let Some(session) = &mut self.active_session {
            session.snapshot.dns_backup = None;
        }
        self.persist_vpn_snapshot().map_err(|e| e.to_string())?;

        Ok(format!("DNS {iface_label} dikembalikan ke setelan semula."))
    }

    /// Stops detected VPN/tunnel Windows services and suspends non-service VPN/tunnel background
    /// processes (protecting OS-critical, anti-cheat, safelist, and active game processes).
    pub fn disable_detected_vpn_tunnels(&mut self) -> Result<String, String> {
        if self.mode != EngineMode::FullAdmin {
            return Err("Butuh izin Admin untuk mematikan layanan dan proses VPN/tunnel.".to_string());
        }

        let live_procs = self
            .process_enum
            .list_processes()
            .map_err(|e| format!("gagal membaca daftar proses: {e}"))?;
        let running_services = self
            .mutator
            .list_running_services()
            .unwrap_or_default();

        let proc_names_by_pid: HashMap<u32, &str> = live_procs
            .iter()
            .map(|p| (p.pid, exe_basename(&p.name)))
            .collect();
        let all_service_pids: std::collections::HashSet<u32> = running_services
            .iter()
            .filter(|s| s.pid != 0)
            .map(|s| s.pid)
            .collect();

        let mut svc_names_to_stop = Vec::new();
        for svc in &running_services {
            if self
                .vpn_services_disabled
                .iter()
                .any(|b| b.name.eq_ignore_ascii_case(&svc.name))
            {
                continue;
            }
            let pname = proc_names_by_pid.get(&svc.pid).copied();
            if self.config.keep_warp_enabled && is_cloudflare_warp_entry(&svc.name, &svc.display_name, pname) {
                continue;
            }
            if is_vpn_service_candidate(&svc.name, &svc.display_name, pname)
                && !svc_names_to_stop
                    .iter()
                    .any(|n: &String| n.eq_ignore_ascii_case(&svc.name))
            {
                svc_names_to_stop.push(svc.name.clone());
            }
        }

        let (stopped_svcs, failed_svcs) = self.mutator.stop_services_best_effort(&svc_names_to_stop);
        let stopped_svc_count = stopped_svcs.len();
        self.vpn_services_disabled.extend(stopped_svcs);
        if stopped_svc_count > 0 {
            self.persist_vpn_snapshot().map_err(|e| e.to_string())?;
        }

        let active_game = self.active_session.as_ref().map(|s| s.game.clone());
        let mut suspended_count = 0usize;
        let mut failed_procs = Vec::new();

        for p in &live_procs {
            if all_service_pids.contains(&p.pid) {
                continue;
            }
            if !is_vpn_process_name(&p.name) {
                continue;
            }
            if self.config.keep_warp_enabled && is_cloudflare_warp_entry(&p.name, "", Some(&p.name)) {
                continue;
            }
            if crate::win::process::is_protected_process(p.pid, &p.name) {
                continue;
            }
            if resolve_protection_decision(&p.name, active_game.as_ref(), &self.config)
                == ProcessActionPolicy::StrictProtected
            {
                continue;
            }
            if self
                .vpn_suspended_disabled
                .iter()
                .any(|r| r.pid == p.pid && r.creation_time_100ns == p.creation_time_100ns)
            {
                continue;
            }

            let pending = SuspendedProcessRecord {
                pid: p.pid,
                creation_time_100ns: p.creation_time_100ns,
                image_name: p.name.clone(),
            };
            self.vpn_suspended_disabled.push(pending);
            if let Err(err) = self.persist_vpn_snapshot() {
                self.vpn_suspended_disabled.pop();
                return Err(err.to_string());
            }

            match self
                .mutator
                .suspend_process(p.pid, p.creation_time_100ns, &p.name)
            {
                Ok(rec) => {
                    if let Some(slot) = self
                        .vpn_suspended_disabled
                        .iter_mut()
                        .rfind(|r| r.pid == rec.pid && r.creation_time_100ns == rec.creation_time_100ns)
                    {
                        *slot = rec;
                    }
                    let _ = self.persist_vpn_snapshot();
                    suspended_count += 1;
                }
                Err(_) => {
                    self.vpn_suspended_disabled
                        .retain(|r| !(r.pid == p.pid && r.creation_time_100ns == p.creation_time_100ns));
                    let _ = self.persist_vpn_snapshot();
                    failed_procs.push(exe_basename(&p.name).to_string());
                }
            }
        }

        if let Some(session) = &mut self.active_session {
            if stopped_svc_count > 0 || suspended_count > 0 {
                session.recommended_actions.retain(|r| {
                    let low = r.to_ascii_lowercase();
                    !(low.contains("proses vpn") || low.contains("tunnel berjalan"))
                });
                session.push_action_unique(format!(
                    "Mematikan sementara {stopped_svc_count} layanan dan menjeda {suspended_count} proses VPN/tunnel."
                ));
            }
        }

        if stopped_svc_count == 0
            && suspended_count == 0
            && failed_svcs.is_empty()
            && failed_procs.is_empty()
        {
            return Ok("Tidak ada layanan/proses VPN atau tunnel aktif baru yang perlu dimatikan.".to_string());
        }

        let mut summary = format!(
            "Berhasil mematikan {stopped_svc_count} layanan dan menjeda {suspended_count} proses VPN/tunnel."
        );
        if !failed_svcs.is_empty() || !failed_procs.is_empty() {
            let mut failed_all = failed_svcs;
            failed_all.extend(failed_procs);
            summary.push_str(&format!(" Gagal: {}.", failed_all.join(", ")));
        }
        Ok(summary)
    }

    /// Restores previously stopped VPN/tunnel Windows services and resumes suspended VPN processes
    /// (verifying exact `PID + creation_time_100ns + image_name` to avoid recycled PIDs).
    pub fn restore_disabled_vpn_tunnels(&mut self) -> Result<String, String> {
        if self.mode != EngineMode::FullAdmin {
            return Err("Butuh izin Admin untuk menyalakan kembali layanan VPN/tunnel.".to_string());
        }
        if self.vpn_services_disabled.is_empty() && self.vpn_suspended_disabled.is_empty() {
            return Ok("Tidak ada layanan/proses VPN atau tunnel yang sedang dimatikan DPing.".to_string());
        }

        let live_procs = self
            .process_enum
            .list_processes()
            .map_err(|e| format!("gagal membaca daftar proses: {e}"))?;

        let mut svc_restored = 0usize;
        let mut proc_resumed = 0usize;
        let mut had_err = None;

        if !self.vpn_services_disabled.is_empty() {
            match self.mutator.restore_services(&self.vpn_services_disabled) {
                Ok(()) => {
                    svc_restored = self.vpn_services_disabled.len();
                    self.vpn_services_disabled.clear();
                }
                Err(err) => {
                    had_err = Some(err.to_string());
                }
            }
        }

        if !self.vpn_suspended_disabled.is_empty() {
            let temp_snap = SystemSnapshot {
                session_active: false,
                session_id: "vpn-restore".to_string(),
                created_at_epoch_s: 0,
                qos_policies_created: Vec::new(),
                previous_nla_value: None,
                services: Vec::new(),
                suspended_processes: Vec::new(),
                adapter_power_tweak: None,
                dns_backup: None,
                wifi_autoconf_backup: None,
                focus_mode_backup: None,
                vpn_services: Vec::new(),
                suspended_vpn_processes: self.vpn_suspended_disabled.clone(),
            };
            let plan = plan_crash_recovery(&temp_snap, &live_procs);
            let mut remaining = Vec::new();
            for rec in self.vpn_suspended_disabled.drain(..) {
                if plan.resume_vpn_pids.contains(&rec.pid) {
                    if self.mutator.resume_process(&rec).is_ok() {
                        proc_resumed += 1;
                    } else {
                        had_err = Some(format!("gagal melanjutkan {}", exe_basename(&rec.image_name)));
                        remaining.push(rec);
                    }
                }
            }
            self.vpn_suspended_disabled = remaining;
        }

        self.persist_vpn_snapshot().map_err(|e| e.to_string())?;
        if let Some(session) = &mut self.active_session {
            if svc_restored > 0 || proc_resumed > 0 {
                session.push_action_unique(format!(
                    "Menyalakan kembali {svc_restored} layanan dan melanjutkan {proc_resumed} proses VPN/tunnel."
                ));
            }
        }

        match had_err {
            None => Ok(format!(
                "Berhasil menyalakan kembali {svc_restored} layanan dan melanjutkan {proc_resumed} proses VPN/tunnel."
            )),
            Some(err) => Err(format!(
                "Sebagian VPN/tunnel dipulihkan ({svc_restored} layanan, {proc_resumed} proses), tetapi ada kendala: {err}"
            )),
        }
    }

    /// Recovers any leftover system mutations from a prior crash using `snapshot.json`,
    /// quarantines corrupt snapshots safely, and initializes ETW in FullAdmin mode.
    pub fn startup_recover(&mut self) -> Result<(), EngineError> {
        self.recover_snapshot_only()?;
        self.ensure_etw_started();
        Ok(())
    }

    /// Recovers leftover system mutations from `snapshot.json` without starting ETW.
    fn recover_snapshot_only(&mut self) -> Result<(), EngineError> {
        self.mode = if self.privilege.is_elevated() {
            EngineMode::FullAdmin
        } else {
            EngineMode::LimitedUserMode
        };

        if self.mode == EngineMode::LimitedUserMode {
            // Never invoke ETW or SystemMutator when unprivileged.
            self.rollback_clean = match load_snapshot(&self.paths.snapshot_path) {
                Ok(Some(_)) => false,
                Ok(None) | Err(SnapshotLoadStatus::CorruptedQuarantined(_)) => true,
                Err(SnapshotLoadStatus::IoError(_)) => false,
            };
            return Ok(());
        }

        match load_snapshot(&self.paths.snapshot_path) {
            Ok(None) => {
                self.rollback_clean = true;
            }
            Err(SnapshotLoadStatus::CorruptedQuarantined(_)) => {
                // Corrupt JSON was quarantined safely aside without panicking.
                self.rollback_clean = true;
            }
            Err(SnapshotLoadStatus::IoError(msg)) => {
                self.rollback_clean = false;
                return Err(EngineError::Snapshot(msg));
            }
            Ok(Some(snap)) => {
                let live = match self.process_enum.list_processes() {
                    Ok(procs) => procs,
                    Err(err) => {
                        self.rollback_clean = false;
                        return Err(EngineError::ProcessEnumeration(err.to_string()));
                    }
                };
                let plan = plan_crash_recovery(&snap, &live);
                let mut all_ok = true;

                for pid in &plan.resume_pids {
                    if let Some(rec) = snap
                        .suspended_processes
                        .iter()
                        .find(|r| r.pid == *pid)
                    {
                        if self.mutator.resume_process(rec).is_err() {
                            all_ok = false;
                        }
                    }
                }

                for pid in &plan.resume_vpn_pids {
                    if let Some(rec) = snap
                        .suspended_vpn_processes
                        .iter()
                        .find(|r| r.pid == *pid)
                    {
                        if self.mutator.resume_process(rec).is_err() {
                            all_ok = false;
                        }
                    }
                }

                if !plan.services_to_restore.is_empty()
                    && self.mutator.restore_services(&plan.services_to_restore).is_err()
                {
                    all_ok = false;
                }

                if !plan.vpn_services_to_restore.is_empty()
                    && self
                        .mutator
                        .restore_services(&plan.vpn_services_to_restore)
                        .is_err()
                {
                    all_ok = false;
                }

                if plan.clear_qos
                    && self
                        .mutator
                        .clear_active_qos(
                            &snap.qos_policies_created,
                            snap.previous_nla_value.as_deref(),
                        )
                        .is_err()
                {
                    all_ok = false;
                }

                if let Some(dns) = &plan.dns_to_restore {
                    if self.mutator.restore_adapter_dns(dns).is_err() {
                        all_ok = false;
                    }
                }

                if let Some((if_luid, _)) = &snap.adapter_power_tweak {
                    if self.mutator.set_adapter_power_saving(if_luid, false).is_err() {
                        all_ok = false;
                    }
                }

                if let Some(wifi_backup) = &plan.wifi_autoconf_to_restore {
                    if self.mutator.restore_wifi_autoconf(wifi_backup).is_err() {
                        all_ok = false;
                    }
                }

                if let Some(focus_backup) = &plan.focus_mode_to_restore {
                    if self.mutator.restore_focus_mode(focus_backup).is_err() {
                        all_ok = false;
                    }
                }

                if all_ok {
                    clear_snapshot(&self.paths.snapshot_path)
                        .map_err(|e| EngineError::Snapshot(e.to_string()))?;
                }
                self.rollback_clean = all_ok;
            }
        }

        Ok(())
    }

    /// Executes one orchestrator poll cycle using monotonic elapsed time.
    pub fn poll_tick(&mut self) -> Result<(), EngineError> {
        let now_ms = self.started_instant.elapsed().as_millis() as u64;
        self.poll_tick_at(now_ms)
    }

    /// Executes one orchestrator poll cycle at an explicit monotonic timestamp in milliseconds.
    pub fn poll_tick_at(&mut self, timestamp_ms: u64) -> Result<(), EngineError> {
        let live_procs = self
            .process_enum
            .list_processes()
            .map_err(|e| EngineError::ProcessEnumeration(e.to_string()))?;

        if let Some(session) = &self.active_session {
            let game_alive = live_procs.iter().any(|p| {
                p.pid == session.game_pid
                    && exe_basename(&p.name)
                        .eq_ignore_ascii_case(exe_basename(&session.game.exe_name))
            });

            if !game_alive {
                self.finish_active_session(&live_procs);
                return Ok(());
            }

            self.run_live_tick(timestamp_ms, &live_procs)?;
            return Ok(());
        }

        if let Some((game, proc_info)) = self.find_running_game(&live_procs) {
            self.start_game_session(game, proc_info)?;
            self.run_live_tick(timestamp_ms, &live_procs)?;
        } else {
            self.tray = TrayIndicator::IdleGray;
        }

        Ok(())
    }

    /// Immediately rolls back any active session mutations and prepares for clean daemon exit.
    pub fn shutdown_rollback(&mut self) -> Result<(), EngineError> {
        if self.active_session.is_some() {
            let has_pending_suspended = self.active_session.as_ref().is_some_and(|s| {
                self.mode == EngineMode::FullAdmin
                    && (!s.snapshot.suspended_processes.is_empty()
                        || !s.suspended_pids.is_empty()
                        || !self.vpn_suspended_disabled.is_empty())
            });
            let live_procs = match self.process_enum.list_processes() {
                Ok(procs) => procs,
                Err(err) if has_pending_suspended => {
                    self.rollback_clean = false;
                    return Err(EngineError::ProcessEnumeration(err.to_string()));
                }
                Err(_) => Vec::new(),
            };
            self.finish_active_session(&live_procs);
            if self.mode == EngineMode::FullAdmin
                && (!self.vpn_services_disabled.is_empty()
                    || !self.vpn_suspended_disabled.is_empty())
            {
                if self.restore_disabled_vpn_tunnels().is_err() {
                    self.rollback_clean = false;
                }
            }
            if self.mode == EngineMode::FullAdmin && self.manual_dns_backup.is_some() {
                if self.restore_dns_override().is_err() {
                    self.rollback_clean = false;
                }
            }
            if !self.rollback_clean {
                return Err(EngineError::Snapshot(
                    "gagal mengembalikan seluruh perubahan sistem; snapshot pemulihan dipertahankan"
                        .to_string(),
                ));
            }
            return Ok(());
        }

        if self.mode == EngineMode::FullAdmin
            && (!self.vpn_services_disabled.is_empty() || !self.vpn_suspended_disabled.is_empty())
        {
            if self.restore_disabled_vpn_tunnels().is_err() {
                self.rollback_clean = false;
                return Err(EngineError::Snapshot(
                    "gagal memulihkan VPN/tunnel yang sempat dimatikan; snapshot pemulihan dipertahankan"
                        .to_string(),
                ));
            }
        }

        if self.mode == EngineMode::FullAdmin && self.manual_dns_backup.is_some() {
            if self.restore_dns_override().is_err() {
                self.rollback_clean = false;
                return Err(EngineError::Snapshot(
                    "gagal memulihkan DNS kustom ke setelan awal; snapshot pemulihan dipertahankan"
                        .to_string(),
                ));
            }
        }

        if self.mode == EngineMode::FullAdmin && self.paths.snapshot_path.exists() {
            self.recover_snapshot_only()?;
            if !self.rollback_clean {
                return Err(EngineError::Snapshot(
                    "gagal memulihkan snapshot tersisa; snapshot pemulihan dipertahankan"
                        .to_string(),
                ));
            }
        }

        self.tray = TrayIndicator::IdleGray;
        Ok(())
    }

    fn ensure_etw_started(&mut self) {
        if self.mode != EngineMode::FullAdmin || self.etw_started {
            return;
        }
        match self.etw.start() {
            Ok(()) | Err(EtwError::AlreadyRunning) => {
                self.etw_started = true;
            }
            Err(EtwError::AccessDenied(_)) => {
                self.mode = EngineMode::LimitedUserMode;
                self.etw_started = false;
            }
            Err(EtwError::SessionFailed(_)) => {
                self.etw_started = false;
            }
        }
    }

    fn find_running_game(&self, live_procs: &[LiveProcessInfo]) -> Option<(GameEntry, LiveProcessInfo)> {
        for game in &self.config.games {
            if !game.enabled {
                continue;
            }
            let target = exe_basename(&game.exe_name);
            if let Some(proc_info) = live_procs
                .iter()
                .find(|p| exe_basename(&p.name).eq_ignore_ascii_case(target))
            {
                return Some((game.clone(), proc_info.clone()));
            }
        }
        None
    }

    fn start_game_session(
        &mut self,
        game: GameEntry,
        proc_info: LiveProcessInfo,
    ) -> Result<(), EngineError> {
        self.session_counter = self.session_counter.saturating_add(1);
        let epoch_s = current_epoch_s();
        let session_id = format!("sess-{epoch_s}-{}", self.session_counter);

        self.ensure_etw_started();

        let snapshot = SystemSnapshot {
            session_active: true,
            session_id: session_id.clone(),
            created_at_epoch_s: epoch_s,
            qos_policies_created: Vec::new(),
            previous_nla_value: None,
            services: Vec::new(),
            suspended_processes: Vec::new(),
            adapter_power_tweak: None,
            dns_backup: self.manual_dns_backup.clone(),
            wifi_autoconf_backup: None,
            focus_mode_backup: None,
            vpn_services: self.vpn_services_disabled.clone(),
            suspended_vpn_processes: self.vpn_suspended_disabled.clone(),
        };

        if self.mode == EngineMode::FullAdmin {
            save_snapshot_atomic(&self.paths.snapshot_path, &snapshot)
                .map_err(|e| EngineError::Snapshot(e.to_string()))?;
            self.rollback_clean = false;
        }

        let mut session = ActiveSessionState {
            session_id,
            game,
            game_pid: proc_info.pid,
            game_exe_path: proc_info.exe_path,
            started_at_epoch_s: epoch_s,
            target_ip: None,
            target_port: None,
            target_proto: None,
            last_endpoint_refresh_ms: 0,
            anchor_ip: None,
            anchor_is_fallback_hop: false,
            traffic_direction: "Belum terdeteksi".to_string(),
            if_index: None,
            gateway_ip: None,
            isp_hop2_ip: None,
            border_hop_ip: None,
            initial_hops: Vec::new(),
            last_audit: None,
            snapshot,
            services_paused: false,
            qos_applied: false,
            wifi_autoconf_paused: false,
            focus_mode_active: false,
            gateway_lost_streak: 0,
            local_mitigation_applied: false,
            throttled_pids: Vec::new(),
            suspended_pids: Vec::new(),
            post_remediation_samples: Vec::new(),
            timeline: Vec::new(),
            actions_taken: Vec::new(),
            recommended_actions: Vec::new(),
            status_headline: "DPing — Game aktif & koneksi stabil".to_string(),
            external_fault_detected: false,
            unknown_issue_ticket: None,
            latest_bundle: None,
            raw_logs: Vec::new(),
            recent_anchor_rtts: VecDeque::with_capacity(JITTER_WINDOW_LEN),
            recent_loss_window: VecDeque::with_capacity(LOSS_WINDOW_LEN),
            last_traffic: Vec::new(),
            process_actions: HashMap::new(),
        };

        self.discover_route_for_session(&mut session, 0);
        session.push_log(format!(
            "Sesi {} dimulai untuk {} (PID {})",
            session.session_id, session.game.display_name, session.game_pid
        ));

        self.analyzer = AnalyzerStateMachine::new();
        self.tray = TrayIndicator::GuardingGreen;
        self.current_ping_ms = None;
        self.current_jitter_ms = 0.0;
        self.current_loss_pct = 0.0;
        self.active_session = Some(session);

        Ok(())
    }

    fn discover_route_for_session(&self, session: &mut ActiveSessionState, now_ms: u64) -> bool {
        session.last_endpoint_refresh_ms = now_ms;

        let mut endpoint = None;
        if self.mode == EngineMode::FullAdmin && self.etw_started {
            let udp = self.etw.recent_udp_endpoints(session.game_pid);
            endpoint = select_preferred_endpoint(&udp);
        }

        // Only fall back to TCP lobby endpoints when we do not already have a live UDP match server.
        if endpoint.is_none() && session.target_proto != Some(crate::win::TransportProto::Udp) {
            if let Ok(tcp) = self.prober.discover_tcp_endpoints(session.game_pid) {
                endpoint = select_preferred_endpoint(&tcp);
            }
        }

        let Some(ep) = endpoint else {
            return false;
        };

        // Never downgrade from a live UDP match server back to a TCP lobby endpoint.
        if session.target_proto == Some(crate::win::TransportProto::Udp)
            && ep.proto == crate::win::TransportProto::Tcp
        {
            return false;
        }

        let same_target = session.target_proto == Some(ep.proto)
            && session.target_ip == Some(ep.remote_ip)
            && session.target_port == Some(ep.remote_port);
        if same_target && session.anchor_ip.is_some() {
            return false;
        }

        let had_previous = session.target_ip.is_some();
        session.target_proto = Some(ep.proto);
        session.target_ip = Some(ep.remote_ip);
        session.target_port = Some(ep.remote_port);

        if let Ok(if_idx) = self.prober.best_interface_for(ep.remote_ip) {
            session.if_index = Some(if_idx);
            if let Ok(audit) = self.auditor.audit_active_adapter(if_idx) {
                session.last_audit = Some(audit);
            }
        }

        let hops = self
            .prober
            .bounded_traceroute(ep.remote_ip, MAX_TRACEROUTE_TTL)
            .unwrap_or_default();
        extract_route_hops(&hops, ep.remote_ip, session);

        let target_replied_icmp = hops
            .iter()
            .any(|(_, ip, rtt)| *ip == Some(ep.remote_ip) && rtt.is_some());

        if target_replied_icmp || hops.is_empty() {
            session.anchor_ip = Some(ep.remote_ip);
            session.anchor_is_fallback_hop = false;
            session.traffic_direction = match ep.proto {
                crate::win::TransportProto::Udp => {
                    format!("{}:{} (UDP server match)", ep.remote_ip, ep.remote_port)
                }
                crate::win::TransportProto::Tcp => {
                    format!(
                        "{}:{} (TCP lobby — menunggu server match UDP)",
                        ep.remote_ip, ep.remote_port
                    )
                }
            };
        } else if let Some((_, Some(hop_ip), _)) = hops
            .iter()
            .rev()
            .find(|(ttl, ip, rtt)| *ttl >= 2 && ip.is_some() && rtt.is_some())
        {
            session.anchor_ip = Some(*hop_ip);
            session.anchor_is_fallback_hop = true;
            session.traffic_direction = match ep.proto {
                crate::win::TransportProto::Udp => {
                    format!(
                        "{hop_ip} (hop perbatasan -> {}:{} UDP, server blokir ICMP)",
                        ep.remote_ip, ep.remote_port
                    )
                }
                crate::win::TransportProto::Tcp => {
                    format!(
                        "{hop_ip} (hop perbatasan -> {}:{} TCP lobby, server blokir ICMP)",
                        ep.remote_ip, ep.remote_port
                    )
                }
            };
        } else {
            session.anchor_ip = Some(ep.remote_ip);
            session.anchor_is_fallback_hop = false;
            session.traffic_direction = match ep.proto {
                crate::win::TransportProto::Udp => {
                    format!("{}:{} (UDP server match)", ep.remote_ip, ep.remote_port)
                }
                crate::win::TransportProto::Tcp => {
                    format!(
                        "{}:{} (TCP lobby — menunggu server match UDP)",
                        ep.remote_ip, ep.remote_port
                    )
                }
            };
        }

        session.initial_hops = hops;
        if had_previous {
            session.recent_anchor_rtts.clear();
            session.recent_loss_window.clear();
            session.post_remediation_samples.clear();
            session.push_log(format!(
                "Target server diperbarui ke {}",
                session.traffic_direction
            ));
        }
        had_previous
    }

    fn run_live_tick(
        &mut self,
        timestamp_ms: u64,
        live_procs: &[LiveProcessInfo],
    ) -> Result<(), EngineError> {
        let mut session = self.active_session.take().expect("active session must exist");

        let should_discover = session.target_ip.is_none()
            || session.target_proto == Some(crate::win::TransportProto::Tcp)
            || timestamp_ms.saturating_sub(session.last_endpoint_refresh_ms)
                >= UDP_REFRESH_INTERVAL_MS;
        if should_discover && self.discover_route_for_session(&mut session, timestamp_ms) {
            self.analyzer = AnalyzerStateMachine::new();
        }

        let gateway_rtt_ms = session
            .gateway_ip
            .and_then(|ip| self.prober.ping_once(ip, 400).ok().flatten());
        let isp_hop2_rtt_ms = session
            .isp_hop2_ip
            .and_then(|ip| self.prober.ping_once(ip, 400).ok().flatten());
        let border_hop_rtt_ms = session
            .border_hop_ip
            .and_then(|ip| self.prober.ping_once(ip, 500).ok().flatten());
        let anchor_rtt_ms = session
            .anchor_ip
            .and_then(|ip| self.prober.ping_once(ip, 600).ok().flatten());

        let gateway_lost = session.gateway_ip.is_some() && gateway_rtt_ms.is_none();
        let anchor_lost = session.anchor_ip.is_some() && anchor_rtt_ms.is_none();

        let sample = ProbeSample {
            timestamp_ms,
            gateway_rtt_ms,
            isp_hop2_rtt_ms,
            border_hop_rtt_ms,
            anchor_rtt_ms,
            gateway_lost,
            anchor_lost,
        };

        update_live_metrics(
            &mut session,
            anchor_rtt_ms,
            anchor_lost,
            &mut self.current_ping_ms,
            &mut self.current_jitter_ms,
            &mut self.current_loss_pct,
        );

        let traffic = if self.mode == EngineMode::FullAdmin && self.etw_started {
            self.etw.snapshot_and_reset_rates()
        } else {
            Vec::new()
        };
        session.last_traffic = traffic.clone();

        if let Some(if_idx) = session.if_index {
            if let Ok(fresh_audit) = self.auditor.audit_active_adapter(if_idx) {
                session.last_audit = Some(fresh_audit);
            }
        }
        let audit = session
            .last_audit
            .clone()
            .unwrap_or_else(default_adapter_audit);

        // Auto-pause Windows WLAN AutoConfig background scan during active matches on Wi-Fi
        // (recorded atomically in snapshot.json and restored on exit/disconnect/crash).
        if self.mode == EngineMode::FullAdmin
            && self.config.auto_pause_wifi_scan
            && !session.wifi_autoconf_paused
            && audit.link_type == LinkType::WiFi
        {
            if let Some(guid) = audit.wifi_interface_guid.as_deref() {
                if let Ok(Some(backup)) = self.mutator.set_wifi_autoconf(guid, false) {
                    session.snapshot.wifi_autoconf_backup = Some(backup.clone());
                    session.wifi_autoconf_paused = true;
                    if let Err(err) =
                        save_snapshot_atomic(&self.paths.snapshot_path, &session.snapshot)
                    {
                        if self.mutator.restore_wifi_autoconf(&backup).is_ok() {
                            session.snapshot.wifi_autoconf_backup = None;
                            session.wifi_autoconf_paused = false;
                        }
                        self.active_session = Some(session);
                        return Err(EngineError::Snapshot(err.to_string()));
                    }
                    session.push_action_unique(
                        "Menjeda sementara background scan Wi-Fi (WLAN AutoConfig) agar tidak memicu spike."
                            .to_string(),
                    );
                }
            }
        }

        // Auto-enable Game Focus Mode (High Performance power plan, PCIe ASPM off on AC,
        // and NetworkThrottlingIndex = 0xFFFFFFFF) with full snapshot rollback on exit/crash.
        if self.mode == EngineMode::FullAdmin
            && self.config.auto_focus_mode
            && !session.focus_mode_active
        {
            if let Ok(Some(backup)) = self.mutator.apply_focus_mode() {
                session.snapshot.focus_mode_backup = Some(backup.clone());
                session.focus_mode_active = true;
                if let Err(err) =
                    save_snapshot_atomic(&self.paths.snapshot_path, &session.snapshot)
                {
                    if self.mutator.restore_focus_mode(&backup).is_ok() {
                        session.snapshot.focus_mode_backup = None;
                        session.focus_mode_active = false;
                    }
                    self.active_session = Some(session);
                    return Err(EngineError::Snapshot(err.to_string()));
                }
                session.push_action_unique(
                    "Mengaktifkan Mode Fokus Game (Power Plan High Performance & NetworkThrottlingIndex). Otomatis pulih saat selesai."
                        .to_string(),
                );
            }
        }

        // Safety guard: if gateway disappears for 3 consecutive ticks while Wi-Fi scan is paused,
        // restore WLAN AutoConfig immediately so Windows can reconnect.
        if session.wifi_autoconf_paused {
            if gateway_lost {
                session.gateway_lost_streak = session.gateway_lost_streak.saturating_add(1);
                if session.gateway_lost_streak >= WIFI_DISCONNECT_RESTORE_TICKS {
                    if let Some(backup) = session.snapshot.wifi_autoconf_backup.clone() {
                        if self.mutator.restore_wifi_autoconf(&backup).is_ok() {
                            session.snapshot.wifi_autoconf_backup = None;
                            session.wifi_autoconf_paused = false;
                            session.gateway_lost_streak = 0;
                            let _ = save_snapshot_atomic(
                                &self.paths.snapshot_path,
                                &session.snapshot,
                            );
                            session.push_action_unique(
                                "Memulihkan WLAN AutoConfig otomatis karena koneksi router terputus."
                                    .to_string(),
                            );
                        }
                    }
                }
            } else {
                session.gateway_lost_streak = 0;
            }
        }

        let mut recs = Vec::new();
        for vpn in &audit.active_vpns {
            recs.push(format!("VPN/tunnel aktif terdeteksi: {vpn}. Nonaktifkan bila tidak dipakai saat bermain."));
        }
        for proc_vpn in detect_vpn_processes(live_procs) {
            if !recs.iter().any(|existing: &String| existing.contains(&proc_vpn)) {
                recs.push(proc_vpn);
            }
        }
        if audit.power_saving_enabled == Some(true) {
            recs.push(format!(
                "Matikan hemat daya (Power Saving / Leisure Power Save) pada adapter '{}' di Device Manager -> Advanced.",
                audit.interface_name
            ));
        }
        if audit.link_type == LinkType::WiFi {
            if let Some(sig) = audit.signal_percent {
                if sig < 60 {
                    recs.push(format!(
                        "Sinyal Wi-Fi lemah ({sig}%). Pindah lebih dekat ke router atau gunakan kabel LAN."
                    ));
                }
            }
            if let Some(ghz) = audit.wifi_band_ghz {
                if ghz > 0.0 && ghz < 3.0 {
                    recs.push(format!(
                        "Wi-Fi masih di pita {ghz:.1} GHz; pindah ke 5 GHz atau kabel LAN."
                    ));
                }
            }
        }
        if let Some(dns_ms) = audit.dns_probe_ms {
            if dns_ms.is_finite() && dns_ms > 150.0 {
                recs.push(format!(
                    "Respon DNS saat ini lambat ({dns_ms:.0} ms). Cek tab Detail 4-Langkah -> Uji Ulang DNS."
                ));
            }
        }

        let was_remediation_active = self.analyzer.remediation_active();
        let decision = self.analyzer.evaluate_tick(
            &sample,
            &traffic,
            &audit,
            &self.config,
            Some(&session.game),
        );

        match &decision.remediation {
            RemediationKind::None => {
                if !self.analyzer.remediation_active() {
                    session.local_mitigation_applied = false;
                    self.tray = TrayIndicator::GuardingGreen;
                    session.status_headline = "DPing — Game aktif & koneksi stabil".to_string();
                }
            }
            RemediationKind::ThrottleAndPauseUpdates {
                suspend_pids,
                throttle_pids,
            } => {
                if self.mode == EngineMode::FullAdmin {
                    let res = self.apply_local_remediations(
                        &mut session,
                        live_procs,
                        &traffic,
                        suspend_pids,
                        throttle_pids,
                    );
                    let applied = match res {
                        Ok(applied) => applied,
                        Err(err) => {
                            self.active_session = Some(session);
                            return Err(err);
                        }
                    };
                    if applied || session.local_mitigation_applied {
                        self.tray = TrayIndicator::MitigatedYellow;
                        session.status_headline =
                            "DPing — Gangguan lokal sedang diredam".to_string();
                    } else {
                        self.tray = TrayIndicator::ExternalOrActionRed;
                        session.status_headline =
                            "DPing — Trafik lokal padat perlu tindakan manual".to_string();
                    }
                } else {
                    self.tray = TrayIndicator::ExternalOrActionRed;
                    session.status_headline =
                        "DPing — Mode Terbatas: gangguan lokal perlu izin Admin".to_string();
                }
            }
            RemediationKind::AdapterAndDnsAdvice => {
                if !decision.spike_detected {
                    // Keep tray green when latency is currently healthy; surface optimization tips in dashboard.
                    if !self.analyzer.remediation_active() {
                        self.tray = TrayIndicator::GuardingGreen;
                        session.status_headline =
                            "DPing — Game aktif & koneksi stabil (ada saran optimasi lokal)"
                                .to_string();
                    }
                } else {
                    if !was_remediation_active {
                        session.local_mitigation_applied = false;
                    }
                    self.tray = TrayIndicator::ExternalOrActionRed;
                    session.status_headline = if audit.link_type == LinkType::WiFi {
                        "DPing — Lonjakan Wi-Fi / router rumah terdeteksi".to_string()
                    } else {
                        "DPing — Bufferbloat / antrean router rumah terdeteksi".to_string()
                    };
                    if let DiagnosisVerdict::LocalBufferbloatOrWifi { detail } = &decision.verdict {
                        recs.insert(0, detail.clone());
                    }
                }
            }
            RemediationKind::NotifyExternalIspShift => {
                session.external_fault_detected = true;
                self.tray = TrayIndicator::ExternalOrActionRed;
                session.status_headline =
                    "DPing — Gangguan rute ISP eksternal terdeteksi".to_string();
                if let Some(note) = verdict_event_note(&decision.verdict, false) {
                    recs.insert(0, note.clone());
                    session.push_action_unique(note);
                }
            }
            RemediationKind::EscalateUnknownIssue { signature } => {
                self.tray = TrayIndicator::ExternalOrActionRed;
                let msg =
                    humanize_unknown_signature(signature, session.local_mitigation_applied);
                session.status_headline =
                    "DPing — Gangguan berulang belum teratasi".to_string();
                recs.insert(0, msg.clone());
                session.push_action_unique(msg);
            }
        }
        session.recommended_actions = recs;

        let mut event_note =
            verdict_event_note(&decision.verdict, session.local_mitigation_applied);

        // Evaluate 5–10s post-remediation observation window on subsequent ticks.
        if self.analyzer.remediation_active()
            && (was_remediation_active
                || self.analyzer.remediation_started_ms() != Some(timestamp_ms))
        {
            session.post_remediation_samples.push(sample.clone());
            match self
                .analyzer
                .evaluate_remediation_outcome(&session.post_remediation_samples)
            {
                RemediationOutcome::Observing => {}
                RemediationOutcome::Recovered => {
                    let mitigated = session.local_mitigation_applied;
                    session.local_mitigation_applied = false;
                    session.post_remediation_samples.clear();
                    self.tray = TrayIndicator::GuardingGreen;
                    let note = if mitigated {
                        "Latensi kembali stabil setelah mitigasi lokal.".to_string()
                    } else {
                        "Latensi kembali stabil.".to_string()
                    };
                    event_note = Some(note.clone());
                    session.push_action_unique(note);
                }
                RemediationOutcome::PersistsNeedsEscalation => {
                    session.post_remediation_samples.clear();
                    self.tray = TrayIndicator::ExternalOrActionRed;
                    if let DiagnosisVerdict::UnknownRecurringIssue { signature } =
                        self.analyzer.current_verdict().clone()
                    {
                        let mitigated = session.local_mitigation_applied;
                        let friendly = humanize_unknown_signature(&signature, mitigated);
                        event_note = Some(friendly.clone());
                        session.push_action_unique(friendly.clone());
                        if mitigated {
                            session.push_log(format!(
                                "Gangguan berulang tidak teratasi setelah mitigasi: {friendly}"
                            ));
                        } else {
                            session.push_log(format!(
                                "Gangguan berulang belum teratasi tanpa perubahan lokal: {friendly}"
                            ));
                        }
                        let bundle = build_sanitized_bundle(
                            &session,
                            live_procs,
                            &audit,
                            &friendly,
                            &self.pii,
                        );
                        session.latest_bundle = Some(bundle.clone());
                        if session.unknown_issue_ticket.is_none() {
                            session.unknown_issue_ticket = Some(UnknownIssueTicket {
                                app_version: env!("CARGO_PKG_VERSION").to_string(),
                                issue_signature: signature,
                                created_at_epoch_s: current_epoch_s(),
                                bundle,
                                ai_summary: None,
                            });
                        }
                    }
                }
            }
        }

        if let Some(note) = &event_note {
            session.push_log(note.clone());
        }

        if session.timeline.len() >= MAX_TIMELINE_POINTS {
            let overflow = session.timeline.len() + 1 - MAX_TIMELINE_POINTS;
            session.timeline.drain(0..overflow);
        }
        session.timeline.push(TimelinePoint {
            timestamp_ms,
            anchor_rtt_ms,
            gateway_rtt_ms,
            jitter_ms: self.current_jitter_ms,
            loss_pct: self.current_loss_pct,
            event_note,
        });

        let summary_text = match self.analyzer.current_verdict() {
            DiagnosisVerdict::UnknownRecurringIssue { signature } => {
                humanize_unknown_signature(signature, session.local_mitigation_applied)
            }
            verdict => verdict_summary(verdict, session.local_mitigation_applied),
        };
        session.latest_bundle = Some(build_sanitized_bundle(
            &session,
            live_procs,
            &audit,
            &summary_text,
            &self.pii,
        ));

        self.active_session = Some(session);
        Ok(())
    }

    fn apply_local_remediations(
        &mut self,
        session: &mut ActiveSessionState,
        live_procs: &[LiveProcessInfo],
        traffic: &[ProcessBandwidth],
        suspend_pids: &[u32],
        throttle_pids: &[u32],
    ) -> Result<bool, EngineError> {
        let mut applied_any = false;

        if !session.services_paused {
            if let Ok(backups) = self.mutator.pause_update_services() {
                session.snapshot.services = backups;
                session.services_paused = true;
                if let Err(err) =
                    save_snapshot_atomic(&self.paths.snapshot_path, &session.snapshot)
                {
                    if self
                        .mutator
                        .restore_services(&session.snapshot.services)
                        .is_ok()
                    {
                        session.snapshot.services.clear();
                        session.services_paused = false;
                    }
                    return Err(EngineError::Snapshot(err.to_string()));
                }
                applied_any = true;
                session.local_mitigation_applied = true;
                session.push_action_unique(
                    "Menjeda sementara layanan Windows Update untuk menjaga latensi."
                        .to_string(),
                );
            }
        }

        if !session.qos_applied {
            let throttle_exes =
                collect_throttle_exes(throttle_pids, live_procs, traffic, &session.game, &self.config);
            if let Ok(qos_backup) = self
                .mutator
                .apply_active_qos(&session.game.exe_name, &throttle_exes)
            {
                session.snapshot.qos_policies_created = qos_backup.policy_names;
                session.snapshot.previous_nla_value = qos_backup.previous_nla_value;
                session.qos_applied = true;
                if let Err(err) =
                    save_snapshot_atomic(&self.paths.snapshot_path, &session.snapshot)
                {
                    if self
                        .mutator
                        .clear_active_qos(
                            &session.snapshot.qos_policies_created,
                            session.snapshot.previous_nla_value.as_deref(),
                        )
                        .is_ok()
                    {
                        session.snapshot.qos_policies_created.clear();
                        session.snapshot.previous_nla_value = None;
                        session.qos_applied = false;
                    }
                    return Err(EngineError::Snapshot(err.to_string()));
                }
                applied_any = true;
                session.local_mitigation_applied = true;
                session.push_action_unique(
                    "Menerapkan prioritas QoS ActiveStore untuk trafik game.".to_string(),
                );
            }
        }

        for &pid in throttle_pids {
            if session.throttled_pids.contains(&pid) {
                continue;
            }
            let Some(proc_name) = resolve_process_name(pid, live_procs, traffic) else {
                continue;
            };
            let policy = resolve_protection_decision(&proc_name, Some(&session.game), &self.config);
            if policy == ProcessActionPolicy::StrictProtected {
                continue;
            }
            if self.mutator.lower_process_priority(pid).is_ok() {
                session.throttled_pids.push(pid);
                applied_any = true;
                session.local_mitigation_applied = true;
                session
                    .process_actions
                    .insert(pid, "Prioritas diturunkan".to_string());
                session.push_action_unique(format!(
                    "Menurunkan prioritas {} (PID {}) selama pertandingan.",
                    exe_basename(&proc_name),
                    pid
                ));
            }
        }

        for &pid in suspend_pids {
            if session.suspended_pids.contains(&pid) {
                continue;
            }
            let Some(proc_info) = live_procs.iter().find(|p| p.pid == pid) else {
                continue;
            };
            // Defense-in-depth: never suspend safelist, active game, or active game's launcher.
            let policy =
                resolve_protection_decision(&proc_info.name, Some(&session.game), &self.config);
            if policy != ProcessActionPolicy::OptInSuspendAllowed {
                continue;
            }

            let pending_rec = SuspendedProcessRecord {
                pid: proc_info.pid,
                creation_time_100ns: proc_info.creation_time_100ns,
                image_name: proc_info.name.clone(),
            };
            session.snapshot.suspended_processes.push(pending_rec);
            if let Err(err) = save_snapshot_atomic(&self.paths.snapshot_path, &session.snapshot) {
                session.snapshot.suspended_processes.retain(|r| {
                    !(r.pid == proc_info.pid
                        && r.creation_time_100ns == proc_info.creation_time_100ns)
                });
                return Err(EngineError::Snapshot(err.to_string()));
            }

            match self.mutator.suspend_process(
                proc_info.pid,
                proc_info.creation_time_100ns,
                &proc_info.name,
            ) {
                Ok(rec) => {
                    if let Some(slot) = session
                        .snapshot
                        .suspended_processes
                        .iter_mut()
                        .rfind(|r| r.pid == rec.pid)
                    {
                        *slot = rec.clone();
                    }
                    let _ = save_snapshot_atomic(&self.paths.snapshot_path, &session.snapshot);
                    session.suspended_pids.push(pid);
                    applied_any = true;
                    session.local_mitigation_applied = true;
                    session
                        .process_actions
                        .insert(pid, "Dijeda sementara (opt-in)".to_string());
                    session.push_action_unique(format!(
                        "Menjeda sementara {} (PID {}) untuk meredam lonjakan ping.",
                        exe_basename(&rec.image_name),
                        rec.pid
                    ));
                }
                Err(_) => {
                    session
                        .snapshot
                        .suspended_processes
                        .retain(|r| !(r.pid == proc_info.pid && r.creation_time_100ns == proc_info.creation_time_100ns));
                    let _ = save_snapshot_atomic(&self.paths.snapshot_path, &session.snapshot);
                }
            }
        }

        Ok(applied_any)
    }

    fn finish_active_session(&mut self, live_procs: &[LiveProcessInfo]) {
        let Some(mut session) = self.active_session.take() else {
            return;
        };

        let mut rollback_ok = true;

        if self.mode == EngineMode::FullAdmin {
            let plan = plan_crash_recovery(&session.snapshot, live_procs);

            for pid in &plan.resume_pids {
                if let Some(rec) = session
                    .snapshot
                    .suspended_processes
                    .iter()
                    .find(|r| r.pid == *pid)
                {
                    if self.mutator.resume_process(rec).is_err() {
                        rollback_ok = false;
                    }
                }
            }

            if session.qos_applied || plan.clear_qos {
                if self
                    .mutator
                    .clear_active_qos(
                        &session.snapshot.qos_policies_created,
                        session.snapshot.previous_nla_value.as_deref(),
                    )
                    .is_err()
                {
                    rollback_ok = false;
                }
            }

            if session.services_paused || !plan.services_to_restore.is_empty() {
                if self
                    .mutator
                    .restore_services(&session.snapshot.services)
                    .is_err()
                {
                    rollback_ok = false;
                }
            }

            if self.manual_dns_backup.is_none() {
                if let Some(dns) = &plan.dns_to_restore {
                    if self.mutator.restore_adapter_dns(dns).is_err() {
                        rollback_ok = false;
                    }
                }
            }

            if let Some((if_luid, _)) = &session.snapshot.adapter_power_tweak {
                if self.mutator.set_adapter_power_saving(if_luid, false).is_err() {
                    rollback_ok = false;
                }
            }

            if let Some(wifi_backup) = &plan.wifi_autoconf_to_restore {
                if self.mutator.restore_wifi_autoconf(wifi_backup).is_err() {
                    rollback_ok = false;
                }
            }

            if let Some(focus_backup) = &plan.focus_mode_to_restore {
                if self.mutator.restore_focus_mode(focus_backup).is_err() {
                    rollback_ok = false;
                }
            }

            if rollback_ok {
                let keep_overrides = !self.vpn_services_disabled.is_empty()
                    || !self.vpn_suspended_disabled.is_empty()
                    || self.manual_dns_backup.is_some();
                if keep_overrides {
                    let idle_snap = SystemSnapshot {
                        session_active: false,
                        session_id: "manual-overrides".to_string(),
                        created_at_epoch_s: current_epoch_s(),
                        qos_policies_created: Vec::new(),
                        previous_nla_value: None,
                        services: Vec::new(),
                        suspended_processes: Vec::new(),
                        adapter_power_tweak: None,
                        dns_backup: self.manual_dns_backup.clone(),
                        wifi_autoconf_backup: None,
                        focus_mode_backup: None,
                        vpn_services: self.vpn_services_disabled.clone(),
                        suspended_vpn_processes: self.vpn_suspended_disabled.clone(),
                    };
                    if save_snapshot_atomic(&self.paths.snapshot_path, &idle_snap).is_err() {
                        rollback_ok = false;
                    }
                } else if clear_snapshot(&self.paths.snapshot_path).is_err() {
                    rollback_ok = false;
                }
            }
        }

        if rollback_ok
            && (session.services_paused
                || session.qos_applied
                || session.wifi_autoconf_paused
                || session.focus_mode_active
                || !session.suspended_pids.is_empty())
        {
            session.push_action_unique(
                "Semua setelan sistem dan proses latar belakang telah dikembalikan normal."
                    .to_string(),
            );
        }

        let ended_at = current_epoch_s();
        let report = session.to_report(Some(ended_at), rollback_ok);
        if let Ok(line) = serde_json::to_string(&report) {
            let _ = append_rotating_jsonl(
                &self.paths.logs_dir,
                "sessions",
                &line,
                SESSION_LOG_MAX_BYTES,
                SESSION_LOG_MAX_FILES,
            );
        }

        let keep_overrides = !self.vpn_services_disabled.is_empty()
            || !self.vpn_suspended_disabled.is_empty()
            || self.manual_dns_backup.is_some();
        self.latest_report = Some(report);
        self.rollback_clean = rollback_ok && !keep_overrides;
        self.tray = TrayIndicator::IdleGray;
        self.current_ping_ms = None;
        self.current_jitter_ms = 0.0;
        self.current_loss_pct = 0.0;
        self.analyzer = AnalyzerStateMachine::new();
    }
}

fn default_pii_context() -> PiiContext {
    PiiContext {
        local_username: std::env::var("USERNAME").unwrap_or_default(),
        hostname: std::env::var("COMPUTERNAME").unwrap_or_default(),
        local_macs: Vec::new(),
        bssids: Vec::new(),
        ssids: Vec::new(),
    }
}

fn current_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn exe_basename(name: &str) -> &str {
    name.trim().rsplit(['\\', '/']).next().unwrap_or(name).trim()
}

fn is_non_loopback_ip(ip: IpAddr) -> bool {
    !ip.is_loopback() && !ip.is_unspecified()
}

fn is_public_ipv4(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let cgnat = o[0] == 100 && (o[1] & 0xC0) == 64;
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_unspecified()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && !cgnat
        }
        IpAddr::V6(_) => false,
    }
}

fn select_preferred_endpoint(endpoints: &[crate::win::RemoteEndpoint]) -> Option<crate::win::RemoteEndpoint> {
    endpoints
        .iter()
        .find(|ep| ep.proto == crate::win::TransportProto::Udp && is_public_ipv4(ep.remote_ip))
        .or_else(|| endpoints.iter().find(|ep| is_public_ipv4(ep.remote_ip)))
        .or_else(|| {
            endpoints
                .iter()
                .find(|ep| ep.proto == crate::win::TransportProto::Udp && is_non_loopback_ip(ep.remote_ip))
        })
        .or_else(|| endpoints.iter().find(|ep| is_non_loopback_ip(ep.remote_ip)))
        .cloned()
}

fn extract_route_hops(
    hops: &[(u8, Option<IpAddr>, Option<f32>)],
    anchor_ip: IpAddr,
    session: &mut ActiveSessionState,
) {
    session.gateway_ip = hops
        .iter()
        .find(|(ttl, ip, _)| *ttl == 1 && ip.is_some())
        .and_then(|(_, ip, _)| *ip);

    session.isp_hop2_ip = hops
        .iter()
        .find(|(ttl, ip, _)| *ttl == 2 && ip.is_some())
        .and_then(|(_, ip, _)| *ip);

    session.border_hop_ip = hops
        .iter()
        .find(|(ttl, ip, _)| *ttl == 3 && ip.is_some_and(|addr| addr != anchor_ip))
        .or_else(|| {
            hops.iter()
                .find(|(ttl, ip, _)| *ttl >= 3 && ip.is_some_and(|addr| addr != anchor_ip))
        })
        .or_else(|| {
            hops.iter()
                .find(|(ttl, ip, _)| *ttl == 3 && ip.is_some())
        })
        .and_then(|(_, ip, _)| *ip);
}

fn update_live_metrics(
    session: &mut ActiveSessionState,
    anchor_rtt_ms: Option<f32>,
    anchor_lost: bool,
    current_ping_ms: &mut Option<f32>,
    current_jitter_ms: &mut f32,
    current_loss_pct: &mut f32,
) {
    *current_ping_ms = anchor_rtt_ms;

    if let Some(rtt) = anchor_rtt_ms.filter(|r| r.is_finite() && *r >= 0.0) {
        if session.recent_anchor_rtts.len() >= JITTER_WINDOW_LEN {
            session.recent_anchor_rtts.pop_front();
        }
        session.recent_anchor_rtts.push_back(rtt);
    }

    if session.recent_anchor_rtts.len() >= 2 {
        let mut delta_sum = 0.0f32;
        let mut prev: Option<f32> = None;
        for &val in &session.recent_anchor_rtts {
            if let Some(p) = prev {
                delta_sum += (val - p).abs();
            }
            prev = Some(val);
        }
        *current_jitter_ms = delta_sum / (session.recent_anchor_rtts.len() - 1) as f32;
    } else {
        *current_jitter_ms = 0.0;
    }

    if session.recent_loss_window.len() >= LOSS_WINDOW_LEN {
        session.recent_loss_window.pop_front();
    }
    session.recent_loss_window.push_back(anchor_lost);
    let lost_count = session.recent_loss_window.iter().filter(|&&l| l).count();
    *current_loss_pct = (lost_count as f32 / session.recent_loss_window.len() as f32) * 100.0;
}

fn default_adapter_audit() -> AdapterAudit {
    AdapterAudit {
        interface_name: "Default".to_string(),
        link_type: LinkType::Unknown,
        wifi_band_ghz: None,
        signal_percent: None,
        link_speed_mbps: 0,
        power_saving_enabled: None,
        dns_servers: Vec::new(),
        dns_probe_ms: None,
        wifi_interface_guid: None,
        active_vpns: Vec::new(),
    }
}

fn resolve_process_name(
    pid: u32,
    live_procs: &[LiveProcessInfo],
    traffic: &[ProcessBandwidth],
) -> Option<String> {
    live_procs
        .iter()
        .find(|p| p.pid == pid)
        .map(|p| p.name.clone())
        .or_else(|| traffic.iter().find(|t| t.pid == pid).map(|t| t.name.clone()))
}

fn collect_throttle_exes(
    throttle_pids: &[u32],
    live_procs: &[LiveProcessInfo],
    traffic: &[ProcessBandwidth],
    game: &GameEntry,
    cfg: &AppConfig,
) -> Vec<String> {
    let mut exes = Vec::new();
    for &pid in throttle_pids {
        if let Some(name) = resolve_process_name(pid, live_procs, traffic) {
            let policy = resolve_protection_decision(&name, Some(game), cfg);
            if policy != ProcessActionPolicy::StrictProtected {
                let base = exe_basename(&name).to_string();
                if !exes.iter().any(|e: &String| e.eq_ignore_ascii_case(&base)) {
                    exes.push(base);
                }
            }
        }
    }
    exes
}

fn humanize_unknown_signature(signature: &str, local_mitigation_applied: bool) -> String {
    match (signature, local_mitigation_applied) {
        ("persistent_gateway_and_anchor_spike_post_remediation", true) => {
            "Lonjakan latensi pada router rumah dan server game tetap terjadi setelah mitigasi lokal."
                .to_string()
        }
        ("persistent_gateway_and_anchor_spike_post_remediation", false) => {
            "Lonjakan latensi pada router rumah dan server game belum teratasi tanpa perubahan lokal."
                .to_string()
        }
        ("persistent_anchor_spike_gt2x_no_local_hog", _) => {
            "Latensi ke server game tetap tinggi (>2x baseline) tanpa aplikasi berat yang terdeteksi di PC ini."
                .to_string()
        }
        (_, true) => {
            "Gangguan latensi berulang yang belum terklasifikasi tetap berlanjut setelah mitigasi lokal."
                .to_string()
        }
        (_, false) => {
            "Gangguan latensi berulang yang belum terklasifikasi belum teratasi tanpa perubahan lokal."
                .to_string()
        }
    }
}

fn verdict_event_note(
    verdict: &DiagnosisVerdict,
    local_mitigation_applied: bool,
) -> Option<String> {
    match verdict {
        DiagnosisVerdict::Healthy => None,
        DiagnosisVerdict::LocalProcessCongestion { offenders } => {
            let names: Vec<&str> = offenders
                .iter()
                .take(3)
                .map(|p| exe_basename(&p.name))
                .collect();
            if local_mitigation_applied {
                Some(format!(
                    "Lonjakan ping dipicu trafik tinggi dari {}; mitigasi lokal diterapkan.",
                    names.join(", ")
                ))
            } else {
                Some(format!(
                    "Lonjakan ping dipicu trafik tinggi dari {}; tidak ada perubahan lokal yang diterapkan.",
                    names.join(", ")
                ))
            }
        }
        DiagnosisVerdict::LocalBufferbloatOrWifi { detail } => Some(detail.clone()),
        DiagnosisVerdict::AdapterConfigSuboptimal { findings } => Some(findings.join(" ")),
        DiagnosisVerdict::ExternalIspRouteShift {
            border_hop_ms,
            anchor_ms,
        } => {
            let border_str = fmt_rtt_or_timeout(*border_hop_ms);
            let anchor_str = fmt_rtt_or_timeout(*anchor_ms);
            Some(format!(
                "Gangguan rute ISP terdeteksi di hop perbatasan ({border_str}) dan tujuan ({anchor_str}). Tidak ada perubahan lokal yang dilakukan."
            ))
        }
        DiagnosisVerdict::UnknownRecurringIssue { signature } => {
            Some(humanize_unknown_signature(signature, local_mitigation_applied))
        }
    }
}

fn fmt_rtt_or_timeout(ms: f32) -> String {
    if !ms.is_finite() || ms < 0.0 {
        "timeout".to_string()
    } else {
        format!("{ms:.0} ms")
    }
}

fn is_cloudflare_warp_entry(name: &str, display_name: &str, process_name: Option<&str>) -> bool {
    let matches = |s: &str| {
        let low = s.to_ascii_lowercase();
        low.contains("cloudflarewarp") || low.contains("cloudflare warp") || low.contains("warp-svc")
    };
    matches(name) || matches(display_name) || process_name.is_some_and(matches)
}

fn verdict_summary(verdict: &DiagnosisVerdict, local_mitigation_applied: bool) -> String {
    verdict_event_note(verdict, local_mitigation_applied)
        .unwrap_or_else(|| "Koneksi ke server game dalam kondisi stabil.".to_string())
}

fn build_sanitized_bundle(
    session: &ActiveSessionState,
    live_procs: &[LiveProcessInfo],
    audit: &AdapterAudit,
    diagnosis_summary: &str,
    pii: &PiiContext,
) -> SanitizedBundle {
    let link_label = match audit.link_type {
        LinkType::Ethernet => "Ethernet",
        LinkType::WiFi => "Wi-Fi",
        LinkType::Unknown => "Tidak diketahui",
    };
    let adapter_summary = format!(
        "{} ({link_label}, {} Mbps, DNS: {})",
        audit.interface_name,
        audit.link_speed_mbps,
        if audit.dns_servers.is_empty() {
            "-".to_string()
        } else {
            audit.dns_servers.join(", ")
        }
    );

    let hops = session
        .initial_hops
        .iter()
        .map(|(ttl, ip, rtt)| DiagnosticHop {
            ttl: *ttl,
            addr: ip.map(|a| a.to_string()).unwrap_or_else(|| "*".to_string()),
            rtt_ms: *rtt,
            lost: ip.is_none() || rtt.is_none(),
        })
        .collect();

    let processes = session
        .last_traffic
        .iter()
        .map(|bw| {
            let exe_path = live_procs
                .iter()
                .find(|p| p.pid == bw.pid)
                .and_then(|p| p.exe_path.clone());
            DiagnosticProcess {
                name: bw.name.clone(),
                exe_path,
                tx_bytes_per_sec: bw.tx_bytes_per_sec,
                rx_bytes_per_sec: bw.rx_bytes_per_sec,
                action_taken: session.process_actions.get(&bw.pid).cloned(),
            }
        })
        .collect();

    let raw = RawDiagnosticContext {
        game_name: session.game.display_name.clone(),
        game_exe_path: session.game_exe_path.clone(),
        traffic_direction: session.traffic_direction.clone(),
        adapter_summary,
        diagnosis_summary: diagnosis_summary.to_string(),
        hops,
        processes,
        raw_logs: session.raw_logs.clone(),
    };

    sanitize_diagnostic_bundle(&raw, pii)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io;
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    use crate::snapshot::{DnsBackup, ServiceBackup, WifiAutoconfBackup};
    use crate::storage::resolve_data_paths;
    use crate::win::{QosApplyBackup, RemoteEndpoint, TransportProto, WinMutateError};

    fn make_temp_root(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "dping_engine_unit_{tag}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[derive(Clone, Default)]
    struct UnitMock {
        processes: Arc<Mutex<Vec<LiveProcessInfo>>>,
        resumed: Arc<Mutex<Vec<u32>>>,
        restored_services: Arc<Mutex<usize>>,
        cleared_qos: Arc<Mutex<usize>>,
        ping_gateway: Arc<Mutex<Option<f32>>>,
        ping_anchor: Arc<Mutex<f32>>,
        traffic: Arc<Mutex<Vec<ProcessBandwidth>>>,
        non_elevated: Arc<Mutex<bool>>,
        fail_list_processes: Arc<Mutex<bool>>,
        etw_start_calls: Arc<Mutex<usize>>,
        fail_pause_services: Arc<Mutex<bool>>,
        fail_restore_services: Arc<Mutex<bool>>,
        fail_apply_qos: Arc<Mutex<bool>>,
        fail_clear_qos: Arc<Mutex<bool>>,
        fail_lower_priority: Arc<Mutex<bool>>,
        fail_suspend_process: Arc<Mutex<bool>>,
        fail_resume_process: Arc<Mutex<bool>>,
    }

    impl ProcessEnumerator for UnitMock {
        fn list_processes(&self) -> io::Result<Vec<LiveProcessInfo>> {
            if *self.fail_list_processes.lock().unwrap() {
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    "mock process enumeration failed",
                ));
            }
            Ok(self.processes.lock().unwrap().clone())
        }
    }

    impl NetworkProber for UnitMock {
        fn discover_tcp_endpoints(&self, pid: u32) -> io::Result<Vec<RemoteEndpoint>> {
            Ok(vec![RemoteEndpoint {
                pid,
                proto: TransportProto::Tcp,
                remote_ip: "203.0.113.55".parse().unwrap(),
                remote_port: 443,
            }])
        }
        fn best_interface_for(&self, _dest: IpAddr) -> io::Result<u32> {
            Ok(1)
        }
        fn bounded_traceroute(
            &self,
            dest: IpAddr,
            _max_ttl: u8,
        ) -> io::Result<Vec<(u8, Option<IpAddr>, Option<f32>)>> {
            Ok(vec![
                (1, Some("192.168.1.1".parse().unwrap()), Some(1.5)),
                (2, Some("10.0.0.1".parse().unwrap()), Some(8.0)),
                (3, Some("103.10.1.1".parse().unwrap()), Some(20.0)),
                (4, Some(dest), Some(24.0)),
            ])
        }
        fn ping_once(&self, dest: IpAddr, _timeout_ms: u32) -> io::Result<Option<f32>> {
            if dest == "192.168.1.1".parse::<IpAddr>().unwrap() {
                Ok(Some(self.ping_gateway.lock().unwrap().unwrap_or(1.5)))
            } else if dest == "10.0.0.1".parse::<IpAddr>().unwrap() {
                Ok(Some(8.0))
            } else if dest == "103.10.1.1".parse::<IpAddr>().unwrap() {
                Ok(Some(20.0))
            } else {
                Ok(Some(*self.ping_anchor.lock().unwrap()))
            }
        }
    }

    impl AdapterAuditor for UnitMock {
        fn audit_active_adapter(&self, _if_index: u32) -> io::Result<AdapterAudit> {
            Ok(AdapterAudit {
                interface_name: "Ethernet".to_string(),
                link_type: LinkType::Ethernet,
                wifi_band_ghz: None,
                signal_percent: None,
                link_speed_mbps: 1000,
                power_saving_enabled: Some(false),
                dns_servers: vec!["1.1.1.1".to_string()],
                dns_probe_ms: Some(10.0),
                wifi_interface_guid: None,
                active_vpns: Vec::new(),
            })
        }
        fn benchmark_dns(&self, candidates: &[IpAddr]) -> Vec<(IpAddr, Option<f32>)> {
            candidates.iter().map(|ip| (*ip, Some(10.0))).collect()
        }
    }

    impl EtwTrafficSource for UnitMock {
        fn start(&mut self) -> Result<(), EtwError> {
            *self.etw_start_calls.lock().unwrap() += 1;
            Ok(())
        }
        fn snapshot_and_reset_rates(&mut self) -> Vec<ProcessBandwidth> {
            self.traffic.lock().unwrap().clone()
        }
        fn recent_udp_endpoints(&self, pid: u32) -> Vec<RemoteEndpoint> {
            vec![RemoteEndpoint {
                pid,
                proto: TransportProto::Udp,
                remote_ip: "203.0.113.55".parse().unwrap(),
                remote_port: 7000,
            }]
        }
    }

    impl SystemMutator for UnitMock {
        fn apply_active_qos(
            &self,
            game_exe: &str,
            _throttle_exes: &[String],
        ) -> Result<QosApplyBackup, WinMutateError> {
            if *self.fail_apply_qos.lock().unwrap() {
                return Err(WinMutateError::AccessDenied("mock qos apply failed".to_string()));
            }
            Ok(QosApplyBackup {
                policy_names: vec![format!("DPing_Game_{game_exe}")],
                previous_nla_value: Some("0".to_string()),
            })
        }
        fn clear_active_qos(
            &self,
            _policy_names: &[String],
            _previous_nla: Option<&str>,
        ) -> Result<(), WinMutateError> {
            if *self.fail_clear_qos.lock().unwrap() {
                return Err(WinMutateError::AccessDenied("mock qos clear failed".to_string()));
            }
            *self.cleared_qos.lock().unwrap() += 1;
            Ok(())
        }
        fn pause_update_services(&self) -> Result<Vec<ServiceBackup>, WinMutateError> {
            if *self.fail_pause_services.lock().unwrap() {
                return Err(WinMutateError::AccessDenied("mock pause failed".to_string()));
            }
            Ok(vec![ServiceBackup {
                name: "DoSvc".to_string(),
                previous_state: "Running".to_string(),
                previous_start_type: None,
            }])
        }
        fn restore_services(&self, _backups: &[ServiceBackup]) -> Result<(), WinMutateError> {
            if *self.fail_restore_services.lock().unwrap() {
                return Err(WinMutateError::AccessDenied("mock restore failed".to_string()));
            }
            *self.restored_services.lock().unwrap() += 1;
            Ok(())
        }
        fn lower_process_priority(&self, _pid: u32) -> Result<(), WinMutateError> {
            if *self.fail_lower_priority.lock().unwrap() {
                return Err(WinMutateError::AccessDenied("mock priority failed".to_string()));
            }
            Ok(())
        }
        fn suspend_process(
            &self,
            pid: u32,
            creation_time_100ns: u64,
            name: &str,
        ) -> Result<SuspendedProcessRecord, WinMutateError> {
            if *self.fail_suspend_process.lock().unwrap() {
                return Err(WinMutateError::AccessDenied("mock suspend failed".to_string()));
            }
            Ok(SuspendedProcessRecord {
                pid,
                creation_time_100ns,
                image_name: name.to_string(),
            })
        }
        fn resume_process(&self, rec: &SuspendedProcessRecord) -> Result<(), WinMutateError> {
            if *self.fail_resume_process.lock().unwrap() {
                return Err(WinMutateError::AccessDenied("mock resume failed".to_string()));
            }
            self.resumed.lock().unwrap().push(rec.pid);
            Ok(())
        }
        fn set_adapter_power_saving(
            &self,
            _if_luid: &str,
            _disable: bool,
        ) -> Result<Option<(String, String)>, WinMutateError> {
            Ok(None)
        }
        fn set_adapter_dns(
            &self,
            if_luid: &str,
            _dns_servers: &[IpAddr],
        ) -> Result<DnsBackup, WinMutateError> {
            Ok(DnsBackup {
                interface_luid: if_luid.to_string(),
                previous_ipv4_dns: Vec::new(),
            })
        }
        fn restore_adapter_dns(&self, _backup: &DnsBackup) -> Result<(), WinMutateError> {
            Ok(())
        }
    }

    impl PrivilegeManager for UnitMock {
        fn is_elevated(&self) -> bool {
            !*self.non_elevated.lock().unwrap()
        }
        fn install_autostart_task(&self, _exe_path: &Path) -> Result<(), WinMutateError> {
            Ok(())
        }
        fn remove_autostart_task(&self) -> Result<(), WinMutateError> {
            Ok(())
        }
        fn is_autostart_installed(&self) -> bool {
            false
        }
        fn dpapi_encrypt(&self, plain: &str) -> Result<String, WinMutateError> {
            Ok(plain.to_string())
        }
        fn dpapi_decrypt(&self, b64: &str) -> Result<String, WinMutateError> {
            Ok(b64.to_string())
        }
    }

    #[test]
    fn test_startup_recover_quarantines_corrupt_snapshot_and_skips_recycled_pid() {
        let root = make_temp_root("recover");
        let paths = resolve_data_paths(&root);
        fs::create_dir_all(&paths.base_dir).unwrap();
        fs::write(&paths.snapshot_path, "{corrupt_json").unwrap();

        let mock = UnitMock::default();
        let mut engine = DpingEngine::new(
            AppConfig::default(),
            paths.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
        );
        engine.startup_recover().expect("corrupt snapshot quarantined");
        assert!(engine.status_snapshot().rollback_clean);
        assert!(!paths.snapshot_path.exists());

        // Now write a valid snapshot with one matching process and one recycled PID
        let snap = SystemSnapshot {
            session_active: true,
            session_id: "crash-1".to_string(),
            created_at_epoch_s: 1_700_000_000,
            qos_policies_created: vec!["DPing_Game_cs2.exe".to_string()],
            previous_nla_value: Some("0".to_string()),
            services: vec![ServiceBackup {
                name: "DoSvc".to_string(),
                previous_state: "Running".to_string(),
                previous_start_type: None,
            }],
            suspended_processes: vec![
                SuspendedProcessRecord {
                    pid: 1001,
                    creation_time_100ns: 111,
                    image_name: "OneDrive.exe".to_string(),
                },
                SuspendedProcessRecord {
                    pid: 1002,
                    creation_time_100ns: 222,
                    image_name: "OneDrive.exe".to_string(),
                },
            ],
            adapter_power_tweak: None,
            dns_backup: None,
            wifi_autoconf_backup: None,
            focus_mode_backup: None,
            vpn_services: Vec::new(),
            suspended_vpn_processes: Vec::new(),
        };
        save_snapshot_atomic(&paths.snapshot_path, &snap).unwrap();
        *mock.processes.lock().unwrap() = vec![
            LiveProcessInfo {
                pid: 1001,
                creation_time_100ns: 999,
                name: "svchost.exe".to_string(),
                exe_path: None,
            },
            LiveProcessInfo {
                pid: 1002,
                creation_time_100ns: 222,
                name: "OneDrive.exe".to_string(),
                exe_path: None,
            },
        ];

        engine.startup_recover().expect("recover valid snapshot");
        assert_eq!(*mock.resumed.lock().unwrap(), vec![1002]);
        assert_eq!(*mock.cleared_qos.lock().unwrap(), 1);
        assert_eq!(*mock.restored_services.lock().unwrap(), 1);
        assert!(!paths.snapshot_path.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_escalation_maps_snake_case_signature_to_indonesian_copy() {
        let root = make_temp_root("escalation");
        let paths = resolve_data_paths(&root);
        let mock = UnitMock::default();
        *mock.ping_anchor.lock().unwrap() = 22.0;
        *mock.processes.lock().unwrap() = vec![
            LiveProcessInfo {
                pid: 2001,
                creation_time_100ns: 10,
                name: "VALORANT-Win64-Shipping.exe".to_string(),
                exe_path: Some(r"C:\Users\Budi\Games\VALORANT-Win64-Shipping.exe".to_string()),
            },
            LiveProcessInfo {
                pid: 2002,
                creation_time_100ns: 20,
                name: "OneDrive.exe".to_string(),
                exe_path: None,
            },
        ];

        let mut engine = DpingEngine::new(
            AppConfig::default(),
            paths,
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
        )
        .with_pii_context(PiiContext {
            local_username: "Budi".to_string(),
            ..PiiContext::default()
        });
        engine.startup_recover().unwrap();

        for t in 0..3 {
            engine.poll_tick_at(t * 1000).unwrap();
        }

        // Trigger local mitigation at t=3000
        *mock.ping_anchor.lock().unwrap() = 120.0;
        *mock.traffic.lock().unwrap() = vec![ProcessBandwidth {
            pid: 2002,
            name: "OneDrive.exe".to_string(),
            tx_bytes_per_sec: 1_500_000,
            rx_bytes_per_sec: 0,
        }];
        engine.poll_tick_at(3000).unwrap();

        // Latency remains > 2x baseline for >= 5s after local hog stopped
        mock.traffic.lock().unwrap().clear();
        for t in [4000, 6000, 8500] {
            engine.poll_tick_at(t).unwrap();
        }

        let report = engine
            .status_snapshot()
            .latest_report
            .expect("active report present");
        let ticket = report
            .unknown_issue_ticket
            .expect("unknown_issue_ticket created");
        assert_eq!(
            ticket.issue_signature,
            "persistent_anchor_spike_gt2x_no_local_hog"
        );
        for action in &report.actions_taken {
            assert!(!action.contains("persistent_anchor_spike_gt2x_no_local_hog"));
        }
        for point in &report.timeline {
            if let Some(note) = &point.event_note {
                assert!(!note.contains("persistent_anchor_spike_gt2x_no_local_hog"));
            }
        }
        let bundle = report.latest_bundle.expect("bundle present");
        assert!(!bundle
            .diagnosis_summary
            .contains("persistent_anchor_spike_gt2x_no_local_hog"));
        assert!(!bundle.diagnosis_summary.is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    fn seed_valorant_and_onedrive(mock: &UnitMock) {
        *mock.ping_anchor.lock().unwrap() = 22.0;
        *mock.processes.lock().unwrap() = vec![
            LiveProcessInfo {
                pid: 2001,
                creation_time_100ns: 10,
                name: "VALORANT-Win64-Shipping.exe".to_string(),
                exe_path: Some(r"C:\Users\Budi\Games\VALORANT-Win64-Shipping.exe".to_string()),
            },
            LiveProcessInfo {
                pid: 2002,
                creation_time_100ns: 20,
                name: "OneDrive.exe".to_string(),
                exe_path: None,
            },
        ];
    }

    #[test]
    fn test_snapshot_save_failure_preserves_session_and_rolls_back_services_and_qos() {
        // Subcase 1: pause_update_services succeeds, snapshot save fails -> immediate restore & session kept.
        let root = make_temp_root("snap_fail_services");
        let paths = resolve_data_paths(&root);
        let mock = UnitMock::default();
        seed_valorant_and_onedrive(&mock);

        let mut engine = DpingEngine::new(
            AppConfig::default(),
            paths.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
        );
        engine.startup_recover().unwrap();
        for t in 0..3 {
            engine.poll_tick_at(t * 1000).unwrap();
        }

        // Replace snapshot.json with a directory so save_snapshot_atomic fails reliably.
        fs::remove_file(&paths.snapshot_path).unwrap();
        fs::create_dir(&paths.snapshot_path).unwrap();

        *mock.ping_anchor.lock().unwrap() = 140.0;
        *mock.traffic.lock().unwrap() = vec![ProcessBandwidth {
            pid: 2002,
            name: "OneDrive.exe".to_string(),
            tx_bytes_per_sec: 1_500_000,
            rx_bytes_per_sec: 0,
        }];
        let err = engine
            .poll_tick_at(3000)
            .expect_err("snapshot save failure must return Err");
        assert!(matches!(err, EngineError::Snapshot(_)));
        assert_eq!(
            engine.status_snapshot().active_game.as_deref(),
            Some("Valorant"),
            "active_session must be preserved on snapshot save error"
        );
        assert_eq!(
            *mock.restored_services.lock().unwrap(),
            1,
            "paused services must be rolled back immediately on snapshot save failure"
        );

        let _ = fs::remove_dir(&paths.snapshot_path);
        let _ = fs::remove_dir_all(&root);

        // Subcase 2: apply_active_qos succeeds, snapshot save fails, immediate clear fails -> retained for shutdown_rollback.
        let root2 = make_temp_root("snap_fail_qos");
        let paths2 = resolve_data_paths(&root2);
        let mock2 = UnitMock::default();
        seed_valorant_and_onedrive(&mock2);
        *mock2.fail_pause_services.lock().unwrap() = true;
        *mock2.fail_clear_qos.lock().unwrap() = true;

        let mut engine2 = DpingEngine::new(
            AppConfig::default(),
            paths2.clone(),
            mock2.clone(),
            mock2.clone(),
            mock2.clone(),
            mock2.clone(),
            mock2.clone(),
            mock2.clone(),
        );
        engine2.startup_recover().unwrap();
        for t in 0..3 {
            engine2.poll_tick_at(t * 1000).unwrap();
        }

        fs::remove_file(&paths2.snapshot_path).unwrap();
        fs::create_dir(&paths2.snapshot_path).unwrap();

        *mock2.ping_anchor.lock().unwrap() = 140.0;
        *mock2.traffic.lock().unwrap() = vec![ProcessBandwidth {
            pid: 2002,
            name: "OneDrive.exe".to_string(),
            tx_bytes_per_sec: 1_500_000,
            rx_bytes_per_sec: 0,
        }];
        let err2 = engine2
            .poll_tick_at(3000)
            .expect_err("QoS snapshot save failure must return Err");
        assert!(matches!(err2, EngineError::Snapshot(_)));
        assert_eq!(
            engine2.status_snapshot().active_game.as_deref(),
            Some("Valorant"),
            "active_session must remain alive after QoS snapshot save error"
        );
        assert_eq!(*mock2.cleared_qos.lock().unwrap(), 0);

        // Fix filesystem and allow clear_active_qos so shutdown_rollback cleans up retained QoS state.
        fs::remove_dir(&paths2.snapshot_path).unwrap();
        *mock2.fail_clear_qos.lock().unwrap() = false;
        engine2
            .shutdown_rollback()
            .expect("shutdown_rollback must restore retained QoS state");
        assert_eq!(
            *mock2.cleared_qos.lock().unwrap(),
            1,
            "retained QoS policy must be cleared on shutdown_rollback"
        );

        let _ = fs::remove_dir_all(&root2);
    }

    #[test]
    fn test_limited_mode_never_sets_mitigated_yellow_or_claims_local_mitigation() {
        let root = make_temp_root("limited_copy");
        let paths = resolve_data_paths(&root);
        let mock = UnitMock::default();
        *mock.non_elevated.lock().unwrap() = true;
        seed_valorant_and_onedrive(&mock);

        let mut engine = DpingEngine::new(
            AppConfig::default(),
            paths,
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
        );
        engine.startup_recover().unwrap();
        for t in 0..3 {
            engine.poll_tick_at(t * 1000).unwrap();
        }

        // Gateway/bufferbloat spike in LimitedUserMode (triggers remediation_active without any mutation)
        *mock.ping_gateway.lock().unwrap() = Some(75.0);
        *mock.ping_anchor.lock().unwrap() = 140.0;
        engine.poll_tick_at(3000).unwrap();
        assert_eq!(
            engine.status_snapshot().tray,
            TrayIndicator::ExternalOrActionRed
        );

        // Latency returns to normal after 6s
        *mock.ping_gateway.lock().unwrap() = Some(1.5);
        *mock.ping_anchor.lock().unwrap() = 22.0;
        for t in [4000, 6000, 9000] {
            engine.poll_tick_at(t).unwrap();
        }
        assert_eq!(engine.status_snapshot().tray, TrayIndicator::GuardingGreen);

        // Trigger another gateway spike that persists -> escalation must not claim local mitigation ran
        *mock.ping_gateway.lock().unwrap() = Some(75.0);
        *mock.ping_anchor.lock().unwrap() = 140.0;
        engine.poll_tick_at(10_000).unwrap();
        for t in [11_000, 13_000, 15_500] {
            engine.poll_tick_at(t).unwrap();
        }
        assert_eq!(
            engine.status_snapshot().tray,
            TrayIndicator::ExternalOrActionRed
        );

        let report = engine.status_snapshot().latest_report.unwrap();
        assert!(report
            .actions_taken
            .iter()
            .any(|a| a == "Latensi kembali stabil."));
        assert!(report
            .actions_taken
            .iter()
            .any(|a| a.contains("tanpa perubahan lokal")));
        for action in &report.actions_taken {
            assert!(
                !action.contains("setelah mitigasi lokal")
                    && !action.contains("mitigasi lokal diterapkan"),
                "limited mode must not claim local mitigation ran: {action}"
            );
        }
        for point in &report.timeline {
            if let Some(note) = &point.event_note {
                assert!(
                    !note.contains("setelah mitigasi lokal")
                        && !note.contains("mitigasi lokal diterapkan"),
                    "limited mode timeline must not claim local mitigation ran: {note}"
                );
            }
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_full_admin_zero_mutations_and_bufferbloat_never_claim_local_mitigation() {
        // Subcase 1: FullAdmin where every mutator call fails
        let root = make_temp_root("full_admin_noop");
        let paths = resolve_data_paths(&root);
        let mock = UnitMock::default();
        seed_valorant_and_onedrive(&mock);
        *mock.fail_pause_services.lock().unwrap() = true;
        *mock.fail_apply_qos.lock().unwrap() = true;
        *mock.fail_lower_priority.lock().unwrap() = true;
        *mock.fail_suspend_process.lock().unwrap() = true;

        let mut engine = DpingEngine::new(
            AppConfig::default(),
            paths,
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
        );
        engine.startup_recover().unwrap();
        for t in 0..3 {
            engine.poll_tick_at(t * 1000).unwrap();
        }

        *mock.ping_anchor.lock().unwrap() = 140.0;
        *mock.traffic.lock().unwrap() = vec![ProcessBandwidth {
            pid: 2002,
            name: "OneDrive.exe".to_string(),
            tx_bytes_per_sec: 1_500_000,
            rx_bytes_per_sec: 0,
        }];
        engine.poll_tick_at(3000).unwrap();
        assert_eq!(
            engine.status_snapshot().tray,
            TrayIndicator::ExternalOrActionRed,
            "FullAdmin with zero applied mutations must not show MitigatedYellow"
        );

        // Escalate without local mutation
        mock.traffic.lock().unwrap().clear();
        for t in [4000, 6000, 8500] {
            engine.poll_tick_at(t).unwrap();
        }
        let report = engine.status_snapshot().latest_report.unwrap();
        for action in &report.actions_taken {
            assert!(
                !action.contains("setelah mitigasi lokal")
                    && !action.contains("mitigasi lokal diterapkan"),
                "noop FullAdmin must not claim local mitigation ran: {action}"
            );
        }

        let _ = fs::remove_dir_all(&root);

        // Subcase 2: LocalBufferbloatOrWifi (advice only, zero mutations)
        let root2 = make_temp_root("bufferbloat_copy");
        let paths2 = resolve_data_paths(&root2);
        let mock2 = UnitMock::default();
        seed_valorant_and_onedrive(&mock2);

        let mut engine2 = DpingEngine::new(
            AppConfig::default(),
            paths2,
            mock2.clone(),
            mock2.clone(),
            mock2.clone(),
            mock2.clone(),
            mock2.clone(),
            mock2.clone(),
        );
        engine2.startup_recover().unwrap();
        for t in 0..3 {
            engine2.poll_tick_at(t * 1000).unwrap();
        }

        *mock2.ping_gateway.lock().unwrap() = Some(75.0);
        *mock2.ping_anchor.lock().unwrap() = 110.0;
        engine2.poll_tick_at(3000).unwrap();
        assert_eq!(
            engine2.status_snapshot().tray,
            TrayIndicator::ExternalOrActionRed
        );

        *mock2.ping_gateway.lock().unwrap() = Some(1.5);
        *mock2.ping_anchor.lock().unwrap() = 22.0;
        for t in [4000, 6000, 9000] {
            engine2.poll_tick_at(t).unwrap();
        }
        let report2 = engine2.status_snapshot().latest_report.unwrap();
        assert!(report2
            .actions_taken
            .iter()
            .any(|a| a == "Latensi kembali stabil."));
        for action in &report2.actions_taken {
            assert!(
                !action.contains("setelah mitigasi lokal"),
                "advice-only bufferbloat must not claim local mitigation ran: {action}"
            );
        }

        let _ = fs::remove_dir_all(&root2);
    }

    #[test]
    fn test_shutdown_rollback_recovers_leftover_snapshot_without_starting_etw() {
        let root = make_temp_root("shutdown_no_etw");
        let paths = resolve_data_paths(&root);
        let mock = UnitMock::default();

        let snap = SystemSnapshot {
            session_active: true,
            session_id: "leftover-1".to_string(),
            created_at_epoch_s: 1_700_000_000,
            qos_policies_created: vec!["DPing_Game_cs2.exe".to_string()],
            previous_nla_value: Some("0".to_string()),
            services: vec![ServiceBackup {
                name: "DoSvc".to_string(),
                previous_state: "Running".to_string(),
                previous_start_type: None,
            }],
            suspended_processes: vec![SuspendedProcessRecord {
                pid: 1002,
                creation_time_100ns: 222,
                image_name: "OneDrive.exe".to_string(),
            }],
            adapter_power_tweak: None,
            dns_backup: None,
            wifi_autoconf_backup: None,
            focus_mode_backup: None,
            vpn_services: Vec::new(),
            suspended_vpn_processes: Vec::new(),
        };
        save_snapshot_atomic(&paths.snapshot_path, &snap).unwrap();
        *mock.processes.lock().unwrap() = vec![LiveProcessInfo {
            pid: 1002,
            creation_time_100ns: 222,
            name: "OneDrive.exe".to_string(),
            exe_path: None,
        }];

        let mut engine = DpingEngine::new(
            AppConfig::default(),
            paths.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
        );
        engine
            .shutdown_rollback()
            .expect("leftover snapshot recovered on shutdown");

        assert_eq!(
            *mock.etw_start_calls.lock().unwrap(),
            0,
            "shutdown_rollback must never start ETW"
        );
        assert_eq!(*mock.resumed.lock().unwrap(), vec![1002]);
        assert_eq!(*mock.cleared_qos.lock().unwrap(), 1);
        assert_eq!(*mock.restored_services.lock().unwrap(), 1);
        assert!(!paths.snapshot_path.exists());
        assert!(engine.status_snapshot().rollback_clean);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_shutdown_rollback_errors_on_enum_failure_and_dirty_rollback() {
        let root = make_temp_root("shutdown_errors");
        let paths = resolve_data_paths(&root);
        let mock = UnitMock::default();
        seed_valorant_and_onedrive(&mock);

        let mut engine = DpingEngine::new(
            AppConfig::default(),
            paths.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
        );
        engine.startup_recover().unwrap();
        for t in 0..3 {
            engine.poll_tick_at(t * 1000).unwrap();
        }
        *mock.ping_anchor.lock().unwrap() = 140.0;
        *mock.traffic.lock().unwrap() = vec![ProcessBandwidth {
            pid: 2002,
            name: "OneDrive.exe".to_string(),
            tx_bytes_per_sec: 1_500_000,
            rx_bytes_per_sec: 0,
        }];
        engine.poll_tick_at(3000).unwrap();

        // Subcase 1: list_processes fails while suspended process 2002 is pending.
        *mock.fail_list_processes.lock().unwrap() = true;
        let err = engine
            .shutdown_rollback()
            .expect_err("shutdown_rollback must fail when process enumeration fails with suspended processes");
        assert!(matches!(err, EngineError::ProcessEnumeration(_)));
        assert!(!engine.status_snapshot().rollback_clean);
        assert!(paths.snapshot_path.exists());

        // Subcase 2: list_processes succeeds, but resume_process fails (!rollback_clean).
        *mock.fail_list_processes.lock().unwrap() = false;
        *mock.fail_resume_process.lock().unwrap() = true;
        let err2 = engine
            .shutdown_rollback()
            .expect_err("shutdown_rollback must return Err when rollback is not clean");
        assert!(matches!(err2, EngineError::Snapshot(_)));
        assert!(!engine.status_snapshot().rollback_clean);
        assert!(paths.snapshot_path.exists());

        // Subcase 3: active_session is now None, leftover snapshot remains, restore fails -> Err and no ETW start.
        let etw_before = *mock.etw_start_calls.lock().unwrap();
        let err3 = engine
            .shutdown_rollback()
            .expect_err("leftover snapshot failure on shutdown must return Err");
        assert!(matches!(err3, EngineError::Snapshot(_)));
        assert!(!engine.status_snapshot().rollback_clean);
        assert_eq!(*mock.etw_start_calls.lock().unwrap(), etw_before);
        assert!(paths.snapshot_path.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_session_timeline_is_capped_to_max_points() {
        let root = make_temp_root("timeline_cap");
        let paths = resolve_data_paths(&root);
        let mock = UnitMock::default();
        seed_valorant_and_onedrive(&mock);

        let mut engine = DpingEngine::new(
            AppConfig::default(),
            paths,
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
        );
        engine.startup_recover().unwrap();
        let total = 1_850u64;
        for t in 0..total {
            engine.poll_tick_at(t * 1000).unwrap();
        }
        let status = engine.status_snapshot();
        let report = status.latest_report.as_ref().expect("active report");
        assert_eq!(report.timeline.len(), 1_800);
        assert_eq!(report.timeline.first().unwrap().timestamp_ms, 50_000);
        assert_eq!(report.timeline.last().unwrap().timestamp_ms, (total - 1) * 1000);
        let encoded_len = serde_json::to_vec(&status).unwrap().len();
        assert!(
            encoded_len < 4 * 1024 * 1024,
            "status snapshot must stay well below 4 MiB IPC frame limit (got {encoded_len})"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_engine_upgrades_from_tcp_lobby_to_udp_match_and_falls_back_to_border_hop() {
        #[derive(Clone)]
        struct DynamicEndpointMock {
            processes: Arc<Mutex<Vec<LiveProcessInfo>>>,
            udp_endpoints: Arc<Mutex<Vec<RemoteEndpoint>>>,
            icmp_blocked_ip: IpAddr,
            pinged_ips: Arc<Mutex<Vec<IpAddr>>>,
        }

        impl ProcessEnumerator for DynamicEndpointMock {
            fn list_processes(&self) -> io::Result<Vec<LiveProcessInfo>> {
                Ok(self.processes.lock().unwrap().clone())
            }
        }
        impl NetworkProber for DynamicEndpointMock {
            fn discover_tcp_endpoints(&self, pid: u32) -> io::Result<Vec<RemoteEndpoint>> {
                // Lobby Cloudflare TCP 443 endpoint (~7ms Jakarta edge).
                Ok(vec![RemoteEndpoint {
                    pid,
                    proto: TransportProto::Tcp,
                    remote_ip: "104.16.10.20".parse().unwrap(),
                    remote_port: 443,
                }])
            }
            fn best_interface_for(&self, _dest: IpAddr) -> io::Result<u32> {
                Ok(1)
            }
            fn bounded_traceroute(
                &self,
                dest: IpAddr,
                _max_ttl: u8,
            ) -> io::Result<Vec<(u8, Option<IpAddr>, Option<f32>)>> {
                if dest == self.icmp_blocked_ip {
                    // Real Valorant match server drops ICMP; last responsive border hop is 162.249.72.1 at 27 ms.
                    Ok(vec![
                        (1, Some("192.168.100.1".parse().unwrap()), Some(2.0)),
                        (2, Some("10.201.0.1".parse().unwrap()), Some(8.0)),
                        (3, Some("162.249.72.1".parse().unwrap()), Some(27.0)),
                        (4, None, None),
                    ])
                } else {
                    Ok(vec![
                        (1, Some("192.168.100.1".parse().unwrap()), Some(2.0)),
                        (2, Some("10.201.0.1".parse().unwrap()), Some(8.0)),
                        (3, Some(dest), Some(7.0)),
                    ])
                }
            }
            fn ping_once(&self, dest: IpAddr, _timeout_ms: u32) -> io::Result<Option<f32>> {
                self.pinged_ips.lock().unwrap().push(dest);
                if dest == self.icmp_blocked_ip {
                    Ok(None)
                } else if dest == "162.249.72.1".parse::<IpAddr>().unwrap() {
                    Ok(Some(27.0))
                } else if dest == "192.168.100.1".parse::<IpAddr>().unwrap() {
                    Ok(Some(2.0))
                } else {
                    Ok(Some(7.0))
                }
            }
        }
        impl AdapterAuditor for DynamicEndpointMock {
            fn audit_active_adapter(&self, _if_index: u32) -> io::Result<AdapterAudit> {
                Ok(default_adapter_audit())
            }
            fn benchmark_dns(&self, _candidates: &[IpAddr]) -> Vec<(IpAddr, Option<f32>)> {
                Vec::new()
            }
        }
        impl EtwTrafficSource for DynamicEndpointMock {
            fn start(&mut self) -> Result<(), EtwError> {
                Ok(())
            }
            fn snapshot_and_reset_rates(&mut self) -> Vec<ProcessBandwidth> {
                Vec::new()
            }
            fn recent_udp_endpoints(&self, _pid: u32) -> Vec<RemoteEndpoint> {
                self.udp_endpoints.lock().unwrap().clone()
            }
        }
        impl SystemMutator for DynamicEndpointMock {
            fn apply_active_qos(
                &self,
                _game_exe: &str,
                _throttle_exes: &[String],
            ) -> Result<QosApplyBackup, WinMutateError> {
                Ok(QosApplyBackup {
                    policy_names: Vec::new(),
                    previous_nla_value: None,
                })
            }
            fn clear_active_qos(
                &self,
                _policy_names: &[String],
                _previous_nla: Option<&str>,
            ) -> Result<(), WinMutateError> {
                Ok(())
            }
            fn pause_update_services(&self) -> Result<Vec<ServiceBackup>, WinMutateError> {
                Ok(Vec::new())
            }
            fn restore_services(&self, _backups: &[ServiceBackup]) -> Result<(), WinMutateError> {
                Ok(())
            }
            fn lower_process_priority(&self, _pid: u32) -> Result<(), WinMutateError> {
                Ok(())
            }
            fn suspend_process(
                &self,
                pid: u32,
                creation_time_100ns: u64,
                name: &str,
            ) -> Result<SuspendedProcessRecord, WinMutateError> {
                Ok(SuspendedProcessRecord {
                    pid,
                    creation_time_100ns,
                    image_name: name.to_string(),
                })
            }
            fn resume_process(&self, _rec: &SuspendedProcessRecord) -> Result<(), WinMutateError> {
                Ok(())
            }
            fn set_adapter_power_saving(
                &self,
                _if_luid: &str,
                _disable: bool,
            ) -> Result<Option<(String, String)>, WinMutateError> {
                Ok(None)
            }
            fn set_adapter_dns(
                &self,
                if_luid: &str,
                _dns_servers: &[IpAddr],
            ) -> Result<DnsBackup, WinMutateError> {
                Ok(DnsBackup {
                    interface_luid: if_luid.to_string(),
                    previous_ipv4_dns: Vec::new(),
                })
            }
            fn restore_adapter_dns(&self, _backup: &DnsBackup) -> Result<(), WinMutateError> {
                Ok(())
            }
        }
        impl PrivilegeManager for DynamicEndpointMock {
            fn is_elevated(&self) -> bool {
                true
            }
            fn install_autostart_task(&self, _exe_path: &Path) -> Result<(), WinMutateError> {
                Ok(())
            }
            fn remove_autostart_task(&self) -> Result<(), WinMutateError> {
                Ok(())
            }
            fn is_autostart_installed(&self) -> bool {
                false
            }
            fn dpapi_encrypt(&self, plain: &str) -> Result<String, WinMutateError> {
                Ok(plain.to_string())
            }
            fn dpapi_decrypt(&self, b64: &str) -> Result<String, WinMutateError> {
                Ok(b64.to_string())
            }
        }

        let root = make_temp_root("udp_upgrade");
        let paths = resolve_data_paths(&root);
        let blocked_match_ip: IpAddr = "198.51.100.77".parse().unwrap();
        let mock = DynamicEndpointMock {
            processes: Arc::new(Mutex::new(vec![LiveProcessInfo {
                pid: 3001,
                creation_time_100ns: 100,
                name: "VALORANT-Win64-Shipping.exe".to_string(),
                exe_path: None,
            }])),
            udp_endpoints: Arc::new(Mutex::new(Vec::new())),
            icmp_blocked_ip: blocked_match_ip,
            pinged_ips: Arc::new(Mutex::new(Vec::new())),
        };

        let mut engine = DpingEngine::new(
            AppConfig::default(),
            paths,
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
        );
        engine.startup_recover().unwrap();

        // Tick 0: Only TCP 443 lobby exists -> fallback 7 ms.
        engine.poll_tick_at(0).unwrap();
        let s0 = engine.status_snapshot();
        assert_eq!(s0.current_ping_ms, Some(7.0));

        // Player enters The Range / match -> ETW observes UDP server (ICMP blocked).
        *mock.udp_endpoints.lock().unwrap() = vec![RemoteEndpoint {
            pid: 3001,
            proto: TransportProto::Udp,
            remote_ip: blocked_match_ip,
            remote_port: 7001,
        }];
        engine.poll_tick_at(1000).unwrap();
        let s1 = engine.status_snapshot();
        assert_eq!(
            s1.current_ping_ms,
            Some(27.0),
            "engine must upgrade from TCP 443 lobby (7ms) to UDP match server border hop (27ms)"
        );
        let dir = s1
            .latest_report
            .as_ref()
            .and_then(|r| r.latest_bundle.as_ref())
            .map(|b| b.traffic_direction.clone())
            .unwrap_or_default();
        assert!(
            dir.contains("UDP") && dir.contains("blokir ICMP"),
            "traffic_direction must honestly report UDP border-hop fallback, got: {dir}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_engine_pauses_wifi_autoconf_rolls_back_and_surfaces_vpn_advice_without_false_red() {
        #[derive(Clone, Default)]
        struct WifiAndVpnMock {
            processes: Arc<Mutex<Vec<LiveProcessInfo>>>,
            gateway_rtt: Arc<Mutex<Option<f32>>>,
            wifi_calls: Arc<Mutex<Vec<(String, bool)>>>,
            wifi_restores: Arc<Mutex<Vec<WifiAutoconfBackup>>>,
            wifi_paused_state: Arc<Mutex<bool>>,
        }

        impl ProcessEnumerator for WifiAndVpnMock {
            fn list_processes(&self) -> io::Result<Vec<LiveProcessInfo>> {
                Ok(self.processes.lock().unwrap().clone())
            }
        }
        impl NetworkProber for WifiAndVpnMock {
            fn discover_tcp_endpoints(&self, pid: u32) -> io::Result<Vec<RemoteEndpoint>> {
                Ok(vec![RemoteEndpoint {
                    pid,
                    proto: TransportProto::Udp,
                    remote_ip: "151.106.248.1".parse().unwrap(),
                    remote_port: 7403,
                }])
            }
            fn best_interface_for(&self, _dest: IpAddr) -> io::Result<u32> {
                Ok(10)
            }
            fn bounded_traceroute(
                &self,
                dest: IpAddr,
                _max_ttl: u8,
            ) -> io::Result<Vec<(u8, Option<IpAddr>, Option<f32>)>> {
                Ok(vec![
                    (1, Some("192.168.100.1".parse().unwrap()), Some(2.0)),
                    (2, Some(dest), Some(26.0)),
                ])
            }
            fn ping_once(&self, dest: IpAddr, _timeout_ms: u32) -> io::Result<Option<f32>> {
                if dest == "192.168.100.1".parse::<IpAddr>().unwrap() {
                    Ok(*self.gateway_rtt.lock().unwrap())
                } else {
                    Ok(Some(26.0))
                }
            }
        }
        impl AdapterAuditor for WifiAndVpnMock {
            fn audit_active_adapter(&self, _if_index: u32) -> io::Result<AdapterAudit> {
                Ok(AdapterAudit {
                    interface_name: "Wi-Fi".to_string(),
                    link_type: LinkType::WiFi,
                    wifi_band_ghz: Some(5.0),
                    signal_percent: Some(64),
                    link_speed_mbps: 720,
                    power_saving_enabled: Some(true),
                    dns_servers: vec!["1.1.1.1".to_string()],
                    dns_probe_ms: Some(9.0),
                    wifi_interface_guid: Some("{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}".to_string()),
                    active_vpns: vec!["ProtonVPN Tunnel (adapter VPN/tunnel aktif)".to_string()],
                })
            }
            fn benchmark_dns(&self, _candidates: &[IpAddr]) -> Vec<(IpAddr, Option<f32>)> {
                Vec::new()
            }
        }
        impl EtwTrafficSource for WifiAndVpnMock {
            fn start(&mut self) -> Result<(), EtwError> {
                Ok(())
            }
            fn snapshot_and_reset_rates(&mut self) -> Vec<ProcessBandwidth> {
                Vec::new()
            }
            fn recent_udp_endpoints(&self, _pid: u32) -> Vec<RemoteEndpoint> {
                Vec::new()
            }
        }
        impl SystemMutator for WifiAndVpnMock {
            fn apply_active_qos(
                &self,
                _game_exe: &str,
                _throttle_exes: &[String],
            ) -> Result<QosApplyBackup, WinMutateError> {
                Ok(QosApplyBackup {
                    policy_names: Vec::new(),
                    previous_nla_value: None,
                })
            }
            fn clear_active_qos(
                &self,
                _policy_names: &[String],
                _previous_nla: Option<&str>,
            ) -> Result<(), WinMutateError> {
                Ok(())
            }
            fn pause_update_services(&self) -> Result<Vec<ServiceBackup>, WinMutateError> {
                Ok(Vec::new())
            }
            fn restore_services(&self, _backups: &[ServiceBackup]) -> Result<(), WinMutateError> {
                Ok(())
            }
            fn lower_process_priority(&self, _pid: u32) -> Result<(), WinMutateError> {
                Ok(())
            }
            fn suspend_process(
                &self,
                pid: u32,
                creation_time_100ns: u64,
                name: &str,
            ) -> Result<SuspendedProcessRecord, WinMutateError> {
                Ok(SuspendedProcessRecord {
                    pid,
                    creation_time_100ns,
                    image_name: name.to_string(),
                })
            }
            fn resume_process(&self, _rec: &SuspendedProcessRecord) -> Result<(), WinMutateError> {
                Ok(())
            }
            fn set_adapter_power_saving(
                &self,
                _if_luid: &str,
                _disable: bool,
            ) -> Result<Option<(String, String)>, WinMutateError> {
                Ok(None)
            }
            fn set_adapter_dns(
                &self,
                if_luid: &str,
                _dns_servers: &[IpAddr],
            ) -> Result<DnsBackup, WinMutateError> {
                Ok(DnsBackup {
                    interface_luid: if_luid.to_string(),
                    previous_ipv4_dns: Vec::new(),
                })
            }
            fn restore_adapter_dns(&self, _backup: &DnsBackup) -> Result<(), WinMutateError> {
                Ok(())
            }
            fn set_wifi_autoconf(
                &self,
                interface_guid: &str,
                enabled: bool,
            ) -> Result<Option<WifiAutoconfBackup>, WinMutateError> {
                self.wifi_calls
                    .lock()
                    .unwrap()
                    .push((interface_guid.to_string(), enabled));
                let prev = !*self.wifi_paused_state.lock().unwrap();
                *self.wifi_paused_state.lock().unwrap() = !enabled;
                Ok(Some(WifiAutoconfBackup {
                    interface_guid: interface_guid.to_string(),
                    previous_enabled: prev,
                }))
            }
            fn restore_wifi_autoconf(
                &self,
                backup: &WifiAutoconfBackup,
            ) -> Result<(), WinMutateError> {
                self.wifi_restores.lock().unwrap().push(backup.clone());
                *self.wifi_paused_state.lock().unwrap() = !backup.previous_enabled;
                Ok(())
            }
        }
        impl PrivilegeManager for WifiAndVpnMock {
            fn is_elevated(&self) -> bool {
                true
            }
            fn install_autostart_task(&self, _exe_path: &Path) -> Result<(), WinMutateError> {
                Ok(())
            }
            fn remove_autostart_task(&self) -> Result<(), WinMutateError> {
                Ok(())
            }
            fn is_autostart_installed(&self) -> bool {
                false
            }
            fn dpapi_encrypt(&self, plain: &str) -> Result<String, WinMutateError> {
                Ok(plain.to_string())
            }
            fn dpapi_decrypt(&self, b64: &str) -> Result<String, WinMutateError> {
                Ok(b64.to_string())
            }
        }

        let root = make_temp_root("wifi_autoconf_vpn");
        let paths = resolve_data_paths(&root);
        let mock = WifiAndVpnMock {
            processes: Arc::new(Mutex::new(vec![
                LiveProcessInfo {
                    pid: 4001,
                    creation_time_100ns: 1,
                    name: "VALORANT-Win64-Shipping.exe".to_string(),
                    exe_path: None,
                },
                LiveProcessInfo {
                    pid: 4002,
                    creation_time_100ns: 1,
                    name: "Tailscaled.exe".to_string(),
                    exe_path: None,
                },
            ])),
            gateway_rtt: Arc::new(Mutex::new(Some(2.0))),
            ..Default::default()
        };

        let mut engine = DpingEngine::new(
            AppConfig::default(),
            paths.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
        );
        engine.startup_recover().unwrap();
        engine.poll_tick_at(0).unwrap();

        let snap = engine.status_snapshot();
        // Healthy ping + advice must stay GuardingGreen (no false red "Gangguan rute ISP")
        assert_eq!(snap.tray, TrayIndicator::GuardingGreen);
        assert!(snap.wifi_scan_paused);
        assert_eq!(
            *mock.wifi_calls.lock().unwrap(),
            vec![("{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}".to_string(), false)]
        );
        assert!(
            snap.recommended_actions
                .iter()
                .any(|a| a.contains("ProtonVPN")),
            "expected VPN adapter advice, got: {:?}",
            snap.recommended_actions
        );
        assert!(
            snap.recommended_actions
                .iter()
                .any(|a| a.contains("Tailscaled.exe")),
            "expected VPN process advice, got: {:?}",
            snap.recommended_actions
        );

        // Snapshot on disk must record wifi_autoconf_backup for crash recovery.
        let disk_snap = load_snapshot(&paths.snapshot_path).unwrap().unwrap();
        assert!(disk_snap.wifi_autoconf_backup.is_some());

        // Game exits -> WLAN AutoConfig MUST be restored!
        mock.processes.lock().unwrap().clear();
        engine.poll_tick_at(2000).unwrap();
        assert_eq!(mock.wifi_restores.lock().unwrap().len(), 1);
        assert!(engine.status_snapshot().rollback_clean);
        assert!(!engine.status_snapshot().wifi_scan_paused);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_engine_disable_and_restore_vpn_tunnels_while_idle_and_skips_safelist() {
        #[derive(Clone, Default)]
        struct VpnCtlMock {
            procs: Arc<Mutex<Vec<LiveProcessInfo>>>,
            running_services: Arc<Mutex<Vec<crate::win::RunningServiceInfo>>>,
            stopped_services: Arc<Mutex<Vec<String>>>,
            restored_services: Arc<Mutex<Vec<String>>>,
            suspended: Arc<Mutex<Vec<u32>>>,
            resumed: Arc<Mutex<Vec<u32>>>,
        }

        impl ProcessEnumerator for VpnCtlMock {
            fn list_processes(&self) -> io::Result<Vec<LiveProcessInfo>> {
                Ok(self.procs.lock().unwrap().clone())
            }
        }
        impl NetworkProber for VpnCtlMock {
            fn discover_tcp_endpoints(&self, _pid: u32) -> io::Result<Vec<RemoteEndpoint>> {
                Ok(Vec::new())
            }
            fn best_interface_for(&self, _dest: IpAddr) -> io::Result<u32> {
                Ok(10)
            }
            fn bounded_traceroute(
                &self,
                _dest: IpAddr,
                _max_ttl: u8,
            ) -> io::Result<Vec<(u8, Option<IpAddr>, Option<f32>)>> {
                Ok(Vec::new())
            }
            fn ping_once(&self, _dest: IpAddr, _timeout_ms: u32) -> io::Result<Option<f32>> {
                Ok(None)
            }
        }
        impl AdapterAuditor for VpnCtlMock {
            fn audit_active_adapter(&self, _if_index: u32) -> io::Result<AdapterAudit> {
                Ok(default_adapter_audit())
            }
            fn benchmark_dns(&self, _candidates: &[IpAddr]) -> Vec<(IpAddr, Option<f32>)> {
                Vec::new()
            }
        }
        impl EtwTrafficSource for VpnCtlMock {
            fn start(&mut self) -> Result<(), EtwError> {
                Ok(())
            }
            fn snapshot_and_reset_rates(&mut self) -> Vec<ProcessBandwidth> {
                Vec::new()
            }
            fn recent_udp_endpoints(&self, _pid: u32) -> Vec<RemoteEndpoint> {
                Vec::new()
            }
        }
        impl SystemMutator for VpnCtlMock {
            fn apply_active_qos(
                &self,
                _game_exe: &str,
                _throttle_exes: &[String],
            ) -> Result<QosApplyBackup, WinMutateError> {
                Ok(QosApplyBackup {
                    policy_names: Vec::new(),
                    previous_nla_value: None,
                })
            }
            fn clear_active_qos(
                &self,
                _policy_names: &[String],
                _previous_nla: Option<&str>,
            ) -> Result<(), WinMutateError> {
                Ok(())
            }
            fn pause_update_services(&self) -> Result<Vec<ServiceBackup>, WinMutateError> {
                Ok(Vec::new())
            }
            fn restore_services(&self, backups: &[ServiceBackup]) -> Result<(), WinMutateError> {
                let mut r = self.restored_services.lock().unwrap();
                for b in backups {
                    r.push(b.name.clone());
                }
                Ok(())
            }
            fn list_running_services(
                &self,
            ) -> Result<Vec<crate::win::RunningServiceInfo>, WinMutateError> {
                Ok(self.running_services.lock().unwrap().clone())
            }
            fn stop_services_best_effort(
                &self,
                names: &[String],
            ) -> (Vec<ServiceBackup>, Vec<String>) {
                let mut ok = Vec::new();
                let mut stopped = self.stopped_services.lock().unwrap();
                for n in names {
                    stopped.push(n.clone());
                    ok.push(ServiceBackup {
                        name: n.clone(),
                        previous_state: "Running".to_string(),
                        previous_start_type: None,
                    });
                }
                (ok, Vec::new())
            }
            fn lower_process_priority(&self, _pid: u32) -> Result<(), WinMutateError> {
                Ok(())
            }
            fn suspend_process(
                &self,
                pid: u32,
                creation_time_100ns: u64,
                name: &str,
            ) -> Result<SuspendedProcessRecord, WinMutateError> {
                self.suspended.lock().unwrap().push(pid);
                Ok(SuspendedProcessRecord {
                    pid,
                    creation_time_100ns,
                    image_name: name.to_string(),
                })
            }
            fn resume_process(&self, rec: &SuspendedProcessRecord) -> Result<(), WinMutateError> {
                self.resumed.lock().unwrap().push(rec.pid);
                Ok(())
            }
            fn set_adapter_power_saving(
                &self,
                _if_luid: &str,
                _disable: bool,
            ) -> Result<Option<(String, String)>, WinMutateError> {
                Ok(None)
            }
            fn set_adapter_dns(
                &self,
                if_luid: &str,
                _dns_servers: &[IpAddr],
            ) -> Result<DnsBackup, WinMutateError> {
                Ok(DnsBackup {
                    interface_luid: if_luid.to_string(),
                    previous_ipv4_dns: Vec::new(),
                })
            }
            fn restore_adapter_dns(&self, _backup: &DnsBackup) -> Result<(), WinMutateError> {
                Ok(())
            }
        }
        impl PrivilegeManager for VpnCtlMock {
            fn is_elevated(&self) -> bool {
                true
            }
            fn install_autostart_task(&self, _exe_path: &Path) -> Result<(), WinMutateError> {
                Ok(())
            }
            fn remove_autostart_task(&self) -> Result<(), WinMutateError> {
                Ok(())
            }
            fn is_autostart_installed(&self) -> bool {
                false
            }
            fn dpapi_encrypt(&self, plain: &str) -> Result<String, WinMutateError> {
                Ok(plain.to_string())
            }
            fn dpapi_decrypt(&self, b64: &str) -> Result<String, WinMutateError> {
                Ok(b64.to_string())
            }
        }

        let root = make_temp_root("vpn_ctl");
        let paths = resolve_data_paths(&root);
        let mock = VpnCtlMock {
            procs: Arc::new(Mutex::new(vec![
                LiveProcessInfo {
                    pid: 2836,
                    creation_time_100ns: 10,
                    name: "netbird.exe".to_string(),
                    exe_path: None,
                },
                LiveProcessInfo {
                    pid: 5772,
                    creation_time_100ns: 20,
                    name: "RvControlSvc.exe".to_string(),
                    exe_path: None,
                },
                LiveProcessInfo {
                    pid: 8100,
                    creation_time_100ns: 30,
                    name: "clash.exe".to_string(),
                    exe_path: None,
                },
                LiveProcessInfo {
                    pid: 9001,
                    creation_time_100ns: 40,
                    name: "Discord.exe".to_string(),
                    exe_path: None,
                },
                LiveProcessInfo {
                    pid: 9002,
                    creation_time_100ns: 50,
                    name: "vgc.exe".to_string(),
                    exe_path: None,
                },
            ])),
            running_services: Arc::new(Mutex::new(vec![
                crate::win::RunningServiceInfo {
                    name: "Netbird".to_string(),
                    display_name: "Netbird".to_string(),
                    pid: 2836,
                },
                crate::win::RunningServiceInfo {
                    name: "RvControlSvc".to_string(),
                    display_name: "Radmin VPN Control Service".to_string(),
                    pid: 5772,
                },
                crate::win::RunningServiceInfo {
                    name: "vgc".to_string(),
                    display_name: "Vanguard".to_string(),
                    pid: 9002,
                },
            ])),
            ..Default::default()
        };

        let mut engine = DpingEngine::new(
            AppConfig::default(),
            paths.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
        );
        engine.startup_recover().unwrap();
        let msg = engine.disable_detected_vpn_tunnels().expect("disable should succeed");
        assert!(msg.contains("2 layanan"));
        assert_eq!(
            *mock.stopped_services.lock().unwrap(),
            vec!["Netbird".to_string(), "RvControlSvc".to_string()]
        );
        // Only non-service VPN process clash.exe (8100) suspended — NOT service PIDs or Discord/vgc!
        assert_eq!(*mock.suspended.lock().unwrap(), vec![8100]);
        assert!(paths.snapshot_path.exists());
        assert_eq!(engine.status_snapshot().vpn_disabled_names.len(), 3);

        let restore_msg = engine
            .restore_disabled_vpn_tunnels()
            .expect("restore should succeed");
        assert!(restore_msg.contains("2 layanan"));
        assert_eq!(
            *mock.restored_services.lock().unwrap(),
            vec!["Netbird".to_string(), "RvControlSvc".to_string()]
        );
        assert_eq!(*mock.resumed.lock().unwrap(), vec![8100]);
        assert!(engine.status_snapshot().vpn_disabled_names.is_empty());
        assert!(engine.status_snapshot().rollback_clean);
        assert!(!paths.snapshot_path.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_compute_latency_stats_percentiles_and_invalid_values() {
        let empty = compute_latency_stats(&[]);
        assert_eq!(empty.samples, 0);
        assert_eq!(empty.p50_ms, None);
        assert_eq!(empty.p95_ms, None);
        assert_eq!(empty.p99_ms, None);

        let invalid = vec![
            TimelinePoint {
                timestamp_ms: 1,
                anchor_rtt_ms: None,
                gateway_rtt_ms: Some(2.0),
                jitter_ms: 0.0,
                loss_pct: 0.0,
                event_note: None,
            },
            TimelinePoint {
                timestamp_ms: 2,
                anchor_rtt_ms: Some(f32::NAN),
                gateway_rtt_ms: None,
                jitter_ms: 0.0,
                loss_pct: 0.0,
                event_note: None,
            },
            TimelinePoint {
                timestamp_ms: 3,
                anchor_rtt_ms: Some(-5.0),
                gateway_rtt_ms: None,
                jitter_ms: 0.0,
                loss_pct: 0.0,
                event_note: None,
            },
        ];
        assert_eq!(compute_latency_stats(&invalid).samples, 0);

        let single = vec![TimelinePoint {
            timestamp_ms: 10,
            anchor_rtt_ms: Some(27.5),
            gateway_rtt_ms: None,
            jitter_ms: 0.0,
            loss_pct: 0.0,
            event_note: None,
        }];
        let s = compute_latency_stats(&single);
        assert_eq!(s.samples, 1);
        assert_eq!(s.p50_ms, Some(27.5));
        assert_eq!(s.p95_ms, Some(27.5));
        assert_eq!(s.p99_ms, Some(27.5));

        let mut hundred = Vec::new();
        for i in 1..=100 {
            hundred.push(TimelinePoint {
                timestamp_ms: i as u64,
                anchor_rtt_ms: Some(i as f32),
                gateway_rtt_ms: None,
                jitter_ms: 0.0,
                loss_pct: 0.0,
                event_note: None,
            });
        }
        let h = compute_latency_stats(&hundred);
        assert_eq!(h.samples, 100);
        assert_eq!(h.p50_ms, Some(50.0));
        assert_eq!(h.p95_ms, Some(95.0));
        assert_eq!(h.p99_ms, Some(99.0));
    }

    #[test]
    fn test_engine_apply_and_restore_dns_preserves_original_backup_across_switch() {
        #[derive(Clone, Default)]
        struct DnsMock {
            applied: Arc<Mutex<Vec<(String, Vec<String>)>>>,
            restored: Arc<Mutex<Vec<DnsBackup>>>,
            current_dns: Arc<Mutex<Vec<String>>>,
        }

        impl ProcessEnumerator for DnsMock {
            fn list_processes(&self) -> io::Result<Vec<LiveProcessInfo>> {
                Ok(Vec::new())
            }
        }
        impl NetworkProber for DnsMock {
            fn discover_tcp_endpoints(&self, _pid: u32) -> io::Result<Vec<RemoteEndpoint>> {
                Ok(Vec::new())
            }
            fn best_interface_for(&self, _dest: IpAddr) -> io::Result<u32> {
                Ok(12)
            }
            fn bounded_traceroute(
                &self,
                _dest: IpAddr,
                _max_ttl: u8,
            ) -> io::Result<Vec<(u8, Option<IpAddr>, Option<f32>)>> {
                Ok(Vec::new())
            }
            fn ping_once(&self, _dest: IpAddr, _timeout_ms: u32) -> io::Result<Option<f32>> {
                Ok(None)
            }
        }
        impl AdapterAuditor for DnsMock {
            fn audit_active_adapter(&self, _if_index: u32) -> io::Result<AdapterAudit> {
                Ok(AdapterAudit {
                    interface_name: "Wi-Fi".to_string(),
                    link_type: LinkType::WiFi,
                    wifi_band_ghz: Some(5.0),
                    signal_percent: Some(75),
                    link_speed_mbps: 866,
                    power_saving_enabled: Some(false),
                    dns_servers: self.current_dns.lock().unwrap().clone(),
                    dns_probe_ms: Some(8.0),
                    wifi_interface_guid: Some("{11111111-2222-3333-4444-555555555555}".to_string()),
                    active_vpns: Vec::new(),
                })
            }
            fn benchmark_dns(&self, _candidates: &[IpAddr]) -> Vec<(IpAddr, Option<f32>)> {
                Vec::new()
            }
        }
        impl EtwTrafficSource for DnsMock {
            fn start(&mut self) -> Result<(), EtwError> {
                Ok(())
            }
            fn snapshot_and_reset_rates(&mut self) -> Vec<ProcessBandwidth> {
                Vec::new()
            }
            fn recent_udp_endpoints(&self, _pid: u32) -> Vec<RemoteEndpoint> {
                Vec::new()
            }
        }
        impl SystemMutator for DnsMock {
            fn apply_active_qos(
                &self,
                _game_exe: &str,
                _throttle_exes: &[String],
            ) -> Result<QosApplyBackup, WinMutateError> {
                Ok(QosApplyBackup {
                    policy_names: Vec::new(),
                    previous_nla_value: None,
                })
            }
            fn clear_active_qos(
                &self,
                _policy_names: &[String],
                _previous_nla: Option<&str>,
            ) -> Result<(), WinMutateError> {
                Ok(())
            }
            fn pause_update_services(&self) -> Result<Vec<ServiceBackup>, WinMutateError> {
                Ok(Vec::new())
            }
            fn restore_services(&self, _backups: &[ServiceBackup]) -> Result<(), WinMutateError> {
                Ok(())
            }
            fn lower_process_priority(&self, _pid: u32) -> Result<(), WinMutateError> {
                Ok(())
            }
            fn suspend_process(
                &self,
                pid: u32,
                creation_time_100ns: u64,
                image_name: &str,
            ) -> Result<SuspendedProcessRecord, WinMutateError> {
                Ok(SuspendedProcessRecord {
                    pid,
                    creation_time_100ns,
                    image_name: image_name.to_string(),
                })
            }
            fn resume_process(&self, _record: &SuspendedProcessRecord) -> Result<(), WinMutateError> {
                Ok(())
            }
            fn set_adapter_power_saving(
                &self,
                _if_luid: &str,
                _enabled: bool,
            ) -> Result<Option<(String, String)>, WinMutateError> {
                Ok(None)
            }
            fn set_adapter_dns(
                &self,
                if_luid: &str,
                dns_servers: &[IpAddr],
            ) -> Result<DnsBackup, WinMutateError> {
                let mut cur = self.current_dns.lock().unwrap();
                let prev = cur.clone();
                let next: Vec<String> = dns_servers.iter().map(ToString::to_string).collect();
                *cur = next.clone();
                self.applied
                    .lock()
                    .unwrap()
                    .push((if_luid.to_string(), next));
                Ok(DnsBackup {
                    interface_luid: if_luid.to_string(),
                    previous_ipv4_dns: prev,
                })
            }
            fn restore_adapter_dns(&self, backup: &DnsBackup) -> Result<(), WinMutateError> {
                *self.current_dns.lock().unwrap() = backup.previous_ipv4_dns.clone();
                self.restored.lock().unwrap().push(backup.clone());
                Ok(())
            }
        }
        impl PrivilegeManager for DnsMock {
            fn is_elevated(&self) -> bool {
                true
            }
            fn dpapi_encrypt(&self, plaintext: &str) -> Result<String, WinMutateError> {
                Ok(plaintext.to_string())
            }
            fn dpapi_decrypt(&self, ciphertext_b64: &str) -> Result<String, WinMutateError> {
                Ok(ciphertext_b64.to_string())
            }
            fn install_autostart_task(&self, _exe_path: &Path) -> Result<(), WinMutateError> {
                Ok(())
            }
            fn remove_autostart_task(&self) -> Result<(), WinMutateError> {
                Ok(())
            }
            fn is_autostart_installed(&self) -> bool {
                false
            }
        }

        let root = std::env::temp_dir().join(format!(
            "dping_dns_override_{}_{}",
            std::process::id(),
            current_epoch_s()
        ));
        let paths = crate::storage::resolve_data_paths(&root);
        let mock = DnsMock {
            current_dns: Arc::new(Mutex::new(vec!["192.168.100.1".to_string()])),
            ..Default::default()
        };

        let mut engine = DpingEngine::new(
            AppConfig::default(),
            paths.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
            mock.clone(),
        );
        engine.startup_recover().unwrap();

        let msg1 = engine
            .apply_dns_override(&["9.9.9.9".to_string()])
            .expect("first apply should succeed");
        assert!(msg1.contains("9.9.9.9") && msg1.contains("Wi-Fi"));
        assert_eq!(
            engine.status_snapshot().active_dns_override,
            vec!["9.9.9.9".to_string()]
        );

        // Switching to 1.1.1.1 must preserve original backup `192.168.100.1`.
        let msg2 = engine
            .apply_dns_override(&["1.1.1.1".to_string()])
            .expect("second apply should succeed");
        assert!(msg2.contains("1.1.1.1"));
        assert!(paths.snapshot_path.exists());

        let restore_msg = engine.restore_dns_override().expect("restore should succeed");
        assert!(restore_msg.contains("Wi-Fi"));
        assert_eq!(
            *mock.current_dns.lock().unwrap(),
            vec!["192.168.100.1".to_string()]
        );
        assert!(engine.status_snapshot().active_dns_override.is_empty());
        assert!(engine.status_snapshot().rollback_clean);
        assert!(!paths.snapshot_path.exists());

        // Reject IPv6 / invalid inputs safely.
        assert!(engine.apply_dns_override(&["not-an-ip".to_string()]).is_err());
        assert!(engine.apply_dns_override(&["2606:4700:4700::1111".to_string()]).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_external_isp_timeout_copy_and_warp_entry_match() {
        assert_eq!(
            verdict_event_note(
                &DiagnosisVerdict::ExternalIspRouteShift {
                    border_hop_ms: 7.0,
                    anchor_ms: -1.0,
                },
                false,
            )
            .as_deref(),
            Some(
                "Gangguan rute ISP terdeteksi di hop perbatasan (7 ms) dan tujuan (timeout). Tidak ada perubahan lokal yang dilakukan."
            )
        );
        assert!(is_cloudflare_warp_entry(
            "CloudflareWARP",
            "Cloudflare WARP",
            Some("warp-svc.exe")
        ));
        assert!(!is_cloudflare_warp_entry(
            "RvControlSvc",
            "Radmin VPN Control Service",
            Some("RvControlSvc.exe")
        ));
    }
}
