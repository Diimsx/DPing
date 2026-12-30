use std::collections::HashMap;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use dping::config::AppConfig;
use dping::engine::{DpingEngine, EngineMode, TrayIndicator};
use dping::snapshot::load_snapshot;
use dping::storage::resolve_data_paths;
use dping::win::{
    AdapterAudit, AdapterAuditor, DnsBackup, EtwError, EtwTrafficSource, LinkType, LiveProcessInfo,
    NetworkProber, PrivilegeManager, ProcessBandwidth, ProcessEnumerator, QosApplyBackup,
    RemoteEndpoint, ServiceBackup, SuspendedProcessRecord, SystemMutator, TransportProto,
    WinMutateError,
};

fn make_temp_root(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "dping_engine_test_{tag}_{}_{}",
        std::process::id(),
        nanos
    ));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

#[derive(Default)]
struct MockState {
    processes: Vec<LiveProcessInfo>,
    tcp_endpoints: HashMap<u32, Vec<RemoteEndpoint>>,
    udp_endpoints: HashMap<u32, Vec<RemoteEndpoint>>,
    best_if_index: u32,
    traceroute_hops: Vec<(u8, Option<IpAddr>, Option<f32>)>,
    ping_rtts: HashMap<IpAddr, Option<f32>>,
    adapter_audit: Option<AdapterAudit>,
    traffic_rates: Vec<ProcessBandwidth>,
    elevated: bool,
    etw_started_calls: usize,
    fail_etw_on_start: bool,
    mutations: Vec<String>,
    suspended_calls: Vec<(u32, String)>,
    resumed_pids: Vec<u32>,
    qos_applied_count: usize,
    qos_cleared_count: usize,
    services_paused_count: usize,
    services_restored_count: usize,
}

impl MockState {
    fn new(elevated: bool) -> Self {
        Self {
            best_if_index: 7,
            elevated,
            adapter_audit: Some(AdapterAudit {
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
            }),
            ..Self::default()
        }
    }
}

#[derive(Clone)]
struct MockEnv {
    state: Arc<Mutex<MockState>>,
}

impl MockEnv {
    fn new(elevated: bool) -> Self {
        Self {
            state: Arc::new(Mutex::new(MockState::new(elevated))),
        }
    }
}

impl ProcessEnumerator for MockEnv {
    fn list_processes(&self) -> io::Result<Vec<LiveProcessInfo>> {
        Ok(self.state.lock().unwrap().processes.clone())
    }
}

impl NetworkProber for MockEnv {
    fn discover_tcp_endpoints(&self, pid: u32) -> io::Result<Vec<RemoteEndpoint>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .tcp_endpoints
            .get(&pid)
            .cloned()
            .unwrap_or_default())
    }

    fn best_interface_for(&self, _dest: IpAddr) -> io::Result<u32> {
        Ok(self.state.lock().unwrap().best_if_index)
    }

    fn bounded_traceroute(
        &self,
        _dest: IpAddr,
        _max_ttl: u8,
    ) -> io::Result<Vec<(u8, Option<IpAddr>, Option<f32>)>> {
        Ok(self.state.lock().unwrap().traceroute_hops.clone())
    }

    fn ping_once(&self, dest: IpAddr, _timeout_ms: u32) -> io::Result<Option<f32>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .ping_rtts
            .get(&dest)
            .copied()
            .unwrap_or(None))
    }
}

impl AdapterAuditor for MockEnv {
    fn audit_active_adapter(&self, _if_index: u32) -> io::Result<AdapterAudit> {
        self.state
            .lock()
            .unwrap()
            .adapter_audit
            .clone()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no adapter"))
    }

    fn benchmark_dns(&self, candidates: &[IpAddr]) -> Vec<(IpAddr, Option<f32>)> {
        candidates.iter().map(|ip| (*ip, Some(10.0))).collect()
    }
}

impl EtwTrafficSource for MockEnv {
    fn start(&mut self) -> Result<(), EtwError> {
        let mut st = self.state.lock().unwrap();
        st.etw_started_calls += 1;
        if st.fail_etw_on_start {
            return Err(EtwError::AccessDenied("mock denied".to_string()));
        }
        Ok(())
    }

    fn snapshot_and_reset_rates(&mut self) -> Vec<ProcessBandwidth> {
        self.state.lock().unwrap().traffic_rates.clone()
    }

    fn recent_udp_endpoints(&self, pid: u32) -> Vec<RemoteEndpoint> {
        self.state
            .lock()
            .unwrap()
            .udp_endpoints
            .get(&pid)
            .cloned()
            .unwrap_or_default()
    }
}

impl SystemMutator for MockEnv {
    fn apply_active_qos(
        &self,
        game_exe: &str,
        _throttle_exes: &[String],
    ) -> Result<QosApplyBackup, WinMutateError> {
        let mut st = self.state.lock().unwrap();
        st.qos_applied_count += 1;
        st.mutations.push(format!("apply_active_qos:{game_exe}"));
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
        let mut st = self.state.lock().unwrap();
        st.qos_cleared_count += 1;
        st.mutations.push("clear_active_qos".to_string());
        Ok(())
    }

    fn pause_update_services(&self) -> Result<Vec<ServiceBackup>, WinMutateError> {
        let mut st = self.state.lock().unwrap();
        st.services_paused_count += 1;
        st.mutations.push("pause_update_services".to_string());
        Ok(vec![ServiceBackup {
            name: "DoSvc".to_string(),
            previous_state: "Running".to_string(),
            previous_start_type: Some("Demand".to_string()),
        }])
    }

    fn restore_services(&self, _backups: &[ServiceBackup]) -> Result<(), WinMutateError> {
        let mut st = self.state.lock().unwrap();
        st.services_restored_count += 1;
        st.mutations.push("restore_services".to_string());
        Ok(())
    }

    fn lower_process_priority(&self, pid: u32) -> Result<(), WinMutateError> {
        let mut st = self.state.lock().unwrap();
        st.mutations.push(format!("lower_priority:{pid}"));
        Ok(())
    }

    fn suspend_process(
        &self,
        pid: u32,
        creation_time_100ns: u64,
        name: &str,
    ) -> Result<SuspendedProcessRecord, WinMutateError> {
        let mut st = self.state.lock().unwrap();
        st.suspended_calls.push((pid, name.to_string()));
        st.mutations.push(format!("suspend:{pid}:{name}"));
        Ok(SuspendedProcessRecord {
            pid,
            creation_time_100ns,
            image_name: name.to_string(),
        })
    }

    fn resume_process(&self, rec: &SuspendedProcessRecord) -> Result<(), WinMutateError> {
        let mut st = self.state.lock().unwrap();
        st.resumed_pids.push(rec.pid);
        st.mutations.push(format!("resume:{}", rec.pid));
        Ok(())
    }

    fn set_adapter_power_saving(
        &self,
        if_luid: &str,
        disable: bool,
    ) -> Result<Option<(String, String)>, WinMutateError> {
        let mut st = self.state.lock().unwrap();
        st.mutations
            .push(format!("set_power_saving:{if_luid}:{disable}"));
        Ok(None)
    }

    fn set_adapter_dns(
        &self,
        if_luid: &str,
        _dns_servers: &[IpAddr],
    ) -> Result<DnsBackup, WinMutateError> {
        let mut st = self.state.lock().unwrap();
        st.mutations.push(format!("set_dns:{if_luid}"));
        Ok(DnsBackup {
            interface_luid: if_luid.to_string(),
            previous_ipv4_dns: vec!["192.168.1.1".to_string()],
        })
    }

    fn restore_adapter_dns(&self, backup: &DnsBackup) -> Result<(), WinMutateError> {
        let mut st = self.state.lock().unwrap();
        st.mutations
            .push(format!("restore_dns:{}", backup.interface_luid));
        Ok(())
    }
}

impl PrivilegeManager for MockEnv {
    fn is_elevated(&self) -> bool {
        self.state.lock().unwrap().elevated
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

fn setup_standard_route(st: &mut MockState, game_pid: u32, anchor_ip: IpAddr) {
    let gw: IpAddr = "192.168.1.1".parse().unwrap();
    let hop2: IpAddr = "10.10.0.1".parse().unwrap();
    let border: IpAddr = "103.10.125.1".parse().unwrap();

    st.udp_endpoints.insert(
        game_pid,
        vec![RemoteEndpoint {
            pid: game_pid,
            proto: TransportProto::Udp,
            remote_ip: anchor_ip,
            remote_port: 7000,
        }],
    );
    st.traceroute_hops = vec![
        (1, Some(gw), Some(1.5)),
        (2, Some(hop2), Some(8.0)),
        (3, Some(border), Some(21.0)),
        (4, Some(anchor_ip), Some(24.0)),
    ];
    st.ping_rtts.insert(gw, Some(1.5));
    st.ping_rtts.insert(hop2, Some(8.0));
    st.ping_rtts.insert(border, Some(21.0));
    st.ping_rtts.insert(anchor_ip, Some(24.0));
}

#[test]
fn test_engine_full_lifecycle_mitigates_local_spike_and_rolls_back() {
    let root = make_temp_root("full_lifecycle");
    let paths = resolve_data_paths(&root);
    let env = MockEnv::new(true);

    let mut engine = DpingEngine::new(
        AppConfig::default(),
        paths.clone(),
        env.clone(),
        env.clone(),
        env.clone(),
        env.clone(),
        env.clone(),
        env.clone(),
    );

    engine.startup_recover().expect("startup_recover");
    assert_eq!(engine.status_snapshot().mode, EngineMode::FullAdmin);
    assert_eq!(engine.status_snapshot().tray, TrayIndicator::IdleGray);

    let anchor_ip: IpAddr = "203.0.113.50".parse().unwrap();
    {
        let mut st = env.state.lock().unwrap();
        st.processes = vec![
            LiveProcessInfo {
                pid: 5001,
                creation_time_100ns: 100_000,
                name: "VALORANT-Win64-Shipping.exe".to_string(),
                exe_path: Some(r"D:\Riot Games\VALORANT\VALORANT-Win64-Shipping.exe".to_string()),
            },
            LiveProcessInfo {
                pid: 6001,
                creation_time_100ns: 200_000,
                name: "OneDrive.exe".to_string(),
                exe_path: Some(r"C:\Program Files\Microsoft OneDrive\OneDrive.exe".to_string()),
            },
        ];
        setup_standard_route(&mut st, 5001, anchor_ip);
    }

    // Baseline ticks (Valorant launches -> snapshot.json must be written)
    for t in 0..3 {
        engine.poll_tick_at(t * 1000).expect("baseline tick");
    }
    assert!(
        paths.snapshot_path.exists(),
        "snapshot.json must exist while session is active"
    );
    assert_eq!(engine.status_snapshot().tray, TrayIndicator::GuardingGreen);
    assert_eq!(
        engine.status_snapshot().active_game.as_deref(),
        Some("Valorant")
    );

    // Inject spike with OneDrive.exe eating 2 MB/s
    {
        let mut st = env.state.lock().unwrap();
        let gw: IpAddr = "192.168.1.1".parse().unwrap();
        let hop2: IpAddr = "10.10.0.1".parse().unwrap();
        let border: IpAddr = "103.10.125.1".parse().unwrap();
        st.ping_rtts.insert(gw, Some(52.0));
        st.ping_rtts.insert(hop2, Some(60.0));
        st.ping_rtts.insert(border, Some(85.0));
        st.ping_rtts.insert(anchor_ip, Some(150.0));
        st.traffic_rates = vec![ProcessBandwidth {
            pid: 6001,
            name: "OneDrive.exe".to_string(),
            tx_bytes_per_sec: 2 * 1024 * 1024,
            rx_bytes_per_sec: 32 * 1024,
        }];
    }

    engine.poll_tick_at(3_000).expect("spike tick");

    {
        let st = env.state.lock().unwrap();
        assert_eq!(st.services_paused_count, 1, "pause_update_services must be called");
        assert_eq!(st.qos_applied_count, 1, "apply_active_qos must be called");
        assert!(
            st.suspended_calls
                .iter()
                .any(|(pid, name)| *pid == 6001 && name.eq_ignore_ascii_case("OneDrive.exe")),
            "suspend_process(OneDrive.exe) must be called, got: {:?}",
            st.suspended_calls
        );
    }
    assert_eq!(
        engine.status_snapshot().tray,
        TrayIndicator::MitigatedYellow
    );

    let snap = load_snapshot(&paths.snapshot_path)
        .expect("load snapshot")
        .expect("snapshot present");
    assert!(snap.suspended_processes.iter().any(|r| r.pid == 6001));
    assert!(!snap.qos_policies_created.is_empty());
    assert!(!snap.services.is_empty());

    // Ping returns to baseline over 6 seconds
    {
        let mut st = env.state.lock().unwrap();
        let gw: IpAddr = "192.168.1.1".parse().unwrap();
        let hop2: IpAddr = "10.10.0.1".parse().unwrap();
        let border: IpAddr = "103.10.125.1".parse().unwrap();
        st.ping_rtts.insert(gw, Some(1.5));
        st.ping_rtts.insert(hop2, Some(8.0));
        st.ping_rtts.insert(border, Some(21.0));
        st.ping_rtts.insert(anchor_ip, Some(24.0));
        st.traffic_rates.clear();
    }
    for t in [4_000, 6_000, 9_000] {
        engine.poll_tick_at(t).expect("recovery tick");
    }
    assert_eq!(engine.status_snapshot().tray, TrayIndicator::GuardingGreen);

    // Valorant exits
    {
        let mut st = env.state.lock().unwrap();
        st.processes.retain(|p| p.pid != 5001);
    }
    engine.poll_tick_at(10_000).expect("exit tick");

    {
        let st = env.state.lock().unwrap();
        assert!(
            st.resumed_pids.contains(&6001),
            "resume_process must be called for 6001, got: {:?}",
            st.resumed_pids
        );
        assert_eq!(st.qos_cleared_count, 1, "clear_active_qos must be called");
        assert_eq!(st.services_restored_count, 1, "restore_services must be called");
    }
    assert!(!paths.snapshot_path.exists(), "snapshot.json should be cleared after rollback");
    let status = engine.status_snapshot();
    assert_eq!(status.tray, TrayIndicator::IdleGray);
    assert!(status.rollback_clean);
    let report = status.latest_report.expect("latest_report present");
    assert!(report.rollback_verified);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_engine_never_suspends_safelist_or_active_launcher() {
    let root = make_temp_root("safelist_launcher");
    let paths = resolve_data_paths(&root);
    let env = MockEnv::new(true);

    let mut cfg = AppConfig::default();
    // Mistakenly add steam.exe and Discord.exe to auto_suspend_opt_in
    cfg.auto_suspend_opt_in.push("steam.exe".to_string());
    cfg.auto_suspend_opt_in.push("Discord.exe".to_string());

    let mut engine = DpingEngine::new(
        cfg,
        paths,
        env.clone(),
        env.clone(),
        env.clone(),
        env.clone(),
        env.clone(),
        env.clone(),
    );
    engine.startup_recover().expect("startup_recover");

    let anchor_ip: IpAddr = "198.51.100.70".parse().unwrap();
    {
        let mut st = env.state.lock().unwrap();
        st.processes = vec![
            LiveProcessInfo {
                pid: 7001,
                creation_time_100ns: 111,
                name: "cs2.exe".to_string(),
                exe_path: Some(r"D:\Steam\steamapps\common\Counter-Strike Global Offensive\game\bin\win64\cs2.exe".to_string()),
            },
            LiveProcessInfo {
                pid: 7002,
                creation_time_100ns: 222,
                name: "steam.exe".to_string(),
                exe_path: Some(r"D:\Steam\steam.exe".to_string()),
            },
            LiveProcessInfo {
                pid: 7003,
                creation_time_100ns: 333,
                name: "Discord.exe".to_string(),
                exe_path: Some(r"C:\Users\Player\AppData\Local\Discord\Discord.exe".to_string()),
            },
        ];
        setup_standard_route(&mut st, 7001, anchor_ip);
    }

    for t in 0..3 {
        engine.poll_tick_at(t * 1000).expect("baseline tick");
    }

    // Spike while steam.exe and Discord.exe are sending heavy traffic
    {
        let mut st = env.state.lock().unwrap();
        let gw: IpAddr = "192.168.1.1".parse().unwrap();
        let hop2: IpAddr = "10.10.0.1".parse().unwrap();
        let border: IpAddr = "103.10.125.1".parse().unwrap();
        st.ping_rtts.insert(gw, Some(50.0));
        st.ping_rtts.insert(hop2, Some(60.0));
        st.ping_rtts.insert(border, Some(80.0));
        st.ping_rtts.insert(anchor_ip, Some(140.0));
        st.traffic_rates = vec![
            ProcessBandwidth {
                pid: 7002,
                name: "steam.exe".to_string(),
                tx_bytes_per_sec: 1_500_000,
                rx_bytes_per_sec: 500_000,
            },
            ProcessBandwidth {
                pid: 7003,
                name: "Discord.exe".to_string(),
                tx_bytes_per_sec: 300_000,
                rx_bytes_per_sec: 300_000,
            },
        ];
    }

    engine.poll_tick_at(3_000).expect("spike tick");

    let st = env.state.lock().unwrap();
    assert!(
        !st.suspended_calls
            .iter()
            .any(|(_, name)| name.eq_ignore_ascii_case("steam.exe")
                || name.eq_ignore_ascii_case("Discord.exe")),
        "steam.exe and Discord.exe must NEVER be suspended, got: {:?}",
        st.suspended_calls
    );

    drop(st);
    engine.shutdown_rollback().expect("shutdown_rollback");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_engine_external_isp_route_shift_makes_zero_local_mutations() {
    let root = make_temp_root("external_isp_shift");
    let paths = resolve_data_paths(&root);
    let env = MockEnv::new(true);

    let mut engine = DpingEngine::new(
        AppConfig::default(),
        paths,
        env.clone(),
        env.clone(),
        env.clone(),
        env.clone(),
        env.clone(),
        env.clone(),
    );
    engine.startup_recover().expect("startup_recover");

    let anchor_ip: IpAddr = "203.0.113.88".parse().unwrap();
    {
        let mut st = env.state.lock().unwrap();
        st.processes = vec![LiveProcessInfo {
            pid: 8001,
            creation_time_100ns: 444,
            name: "VALORANT-Win64-Shipping.exe".to_string(),
            exe_path: None,
        }];
        setup_standard_route(&mut st, 8001, anchor_ip);
    }

    for t in 0..3 {
        engine.poll_tick_at(t * 1000).expect("baseline tick");
    }

    // Border hop & anchor jump from 24 ms to 120 ms with <10 KB/s local PC bandwidth
    {
        let mut st = env.state.lock().unwrap();
        let border: IpAddr = "103.10.125.1".parse().unwrap();
        st.ping_rtts.insert(border, Some(115.0));
        st.ping_rtts.insert(anchor_ip, Some(120.0));
        st.traffic_rates = vec![ProcessBandwidth {
            pid: 8002,
            name: "chrome.exe".to_string(),
            tx_bytes_per_sec: 3_000,
            rx_bytes_per_sec: 5_000,
        }];
    }

    // 3 consecutive ticks confirm ExternalIspRouteShift
    for t in 3..6 {
        engine.poll_tick_at(t * 1000).expect("external shift tick");
    }

    let status = engine.status_snapshot();
    assert_eq!(status.tray, TrayIndicator::ExternalOrActionRed);
    let report = status.latest_report.expect("latest_report present");
    assert!(report.external_fault_detected);

    {
        let st = env.state.lock().unwrap();
        assert_eq!(st.qos_applied_count, 0);
        assert_eq!(st.services_paused_count, 0);
        assert!(st.suspended_calls.is_empty());
        assert!(
            st.mutations.is_empty(),
            "external ISP shift must cause zero local mutations, got: {:?}",
            st.mutations
        );
    }

    engine.shutdown_rollback().expect("shutdown_rollback");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_engine_limited_mode_skips_etw_and_system_mutations() {
    let root = make_temp_root("limited_mode");
    let paths = resolve_data_paths(&root);
    let env = MockEnv::new(false);
    {
        let mut st = env.state.lock().unwrap();
        st.fail_etw_on_start = true;
    }

    let mut engine = DpingEngine::new(
        AppConfig::default(),
        paths,
        env.clone(),
        env.clone(),
        env.clone(),
        env.clone(),
        env.clone(),
        env.clone(),
    );

    engine
        .startup_recover()
        .expect("startup_recover must not fail in LimitedUserMode");
    assert_eq!(engine.status_snapshot().mode, EngineMode::LimitedUserMode);

    let anchor_ip: IpAddr = "203.0.113.99".parse().unwrap();
    {
        let mut st = env.state.lock().unwrap();
        st.processes = vec![
            LiveProcessInfo {
                pid: 9001,
                creation_time_100ns: 555,
                name: "VALORANT-Win64-Shipping.exe".to_string(),
                exe_path: None,
            },
            LiveProcessInfo {
                pid: 9002,
                creation_time_100ns: 666,
                name: "OneDrive.exe".to_string(),
                exe_path: None,
            },
        ];
        setup_standard_route(&mut st, 9001, anchor_ip);
        st.traffic_rates = vec![ProcessBandwidth {
            pid: 9002,
            name: "OneDrive.exe".to_string(),
            tx_bytes_per_sec: 2_000_000,
            rx_bytes_per_sec: 0,
        }];
    }

    for t in 0..4 {
        engine.poll_tick_at(t * 1000).expect("limited mode tick");
    }

    engine.shutdown_rollback().expect("shutdown_rollback");

    let st = env.state.lock().unwrap();
    assert_eq!(
        st.etw_started_calls, 0,
        "ETW start() must not be called in LimitedUserMode"
    );
    assert!(
        st.mutations.is_empty(),
        "SystemMutator must never be called in LimitedUserMode, got: {:?}",
        st.mutations
    );

    drop(st);
    let _ = fs::remove_dir_all(&root);
}
