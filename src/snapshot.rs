use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::storage::write_atomic;

/// Live Windows process descriptor used to verify PID identity before crash recovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveProcessInfo {
    pub pid: u32,
    pub creation_time_100ns: u64,
    pub name: String,
    pub exe_path: Option<String>,
}

/// Saved Windows service state prior to temporary pause during a match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceBackup {
    pub name: String,
    pub previous_state: String,
    pub previous_start_type: Option<String>,
}

/// Saved adapter IPv4 DNS settings prior to temporary override.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsBackup {
    pub interface_luid: String,
    pub previous_ipv4_dns: Vec<String>,
}

/// Saved Windows WLAN AutoConfig state prior to pausing Wi-Fi background scans during a match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WifiAutoconfBackup {
    pub interface_guid: String,
    pub previous_enabled: bool,
}

/// Saved Windows Power Plan and `NetworkThrottlingIndex` prior to Focus Mode activation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FocusModeBackup {
    pub previous_power_scheme_guid: Option<String>,
    pub previous_network_throttling_index: Option<u32>,
    pub had_network_throttling_value: bool,
}

/// Identity tuple for a suspended background process, guarding against Windows PID reuse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuspendedProcessRecord {
    pub pid: u32,
    pub creation_time_100ns: u64,
    pub image_name: String,
}

/// Atomic crash-recovery ledger persisted before any system mutation is applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemSnapshot {
    pub session_active: bool,
    pub session_id: String,
    pub created_at_epoch_s: u64,
    pub qos_policies_created: Vec<String>,
    pub previous_nla_value: Option<String>,
    pub services: Vec<ServiceBackup>,
    pub suspended_processes: Vec<SuspendedProcessRecord>,
    pub adapter_power_tweak: Option<(String, String)>,
    pub dns_backup: Option<DnsBackup>,
    #[serde(default)]
    pub wifi_autoconf_backup: Option<WifiAutoconfBackup>,
    #[serde(default)]
    pub focus_mode_backup: Option<FocusModeBackup>,
    #[serde(default)]
    pub vpn_services: Vec<ServiceBackup>,
    #[serde(default)]
    pub suspended_vpn_processes: Vec<SuspendedProcessRecord>,
}

/// Deterministic recovery actions computed from a persisted snapshot and live process table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryPlan {
    pub resume_pids: Vec<u32>,
    pub resume_vpn_pids: Vec<u32>,
    pub skipped_recycled_pids: Vec<u32>,
    pub services_to_restore: Vec<ServiceBackup>,
    pub vpn_services_to_restore: Vec<ServiceBackup>,
    pub dns_to_restore: Option<DnsBackup>,
    pub wifi_autoconf_to_restore: Option<WifiAutoconfBackup>,
    #[serde(default)]
    pub focus_mode_to_restore: Option<FocusModeBackup>,
    pub clear_qos: bool,
}

/// Non-fatal errors returned when loading `snapshot.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotLoadStatus {
    CorruptedQuarantined(PathBuf),
    IoError(String),
}

impl fmt::Display for SnapshotLoadStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CorruptedQuarantined(path) => {
                write!(f, "corrupt snapshot quarantined to {}", path.display())
            }
            Self::IoError(msg) => write!(f, "snapshot I/O error: {msg}"),
        }
    }
}

impl std::error::Error for SnapshotLoadStatus {}

fn exe_basename(name: &str) -> &str {
    name.trim().rsplit(['\\', '/']).next().unwrap_or(name).trim()
}

fn current_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn build_quarantine_path(path: &Path) -> PathBuf {
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("snapshot");
    let ts = current_epoch_s();
    let candidate = path.with_file_name(format!("{stem}.{ts}.corrupt"));
    if !candidate.exists() {
        return candidate;
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    path.with_file_name(format!("{stem}.{ts}.{nanos}.corrupt"))
}

/// Loads `snapshot.json` if present, quarantining corrupt JSON aside without panicking.
pub fn load_snapshot(path: &Path) -> Result<Option<SystemSnapshot>, SnapshotLoadStatus> {
    let bytes = match fs::read(path) {
        Ok(data) => data,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(SnapshotLoadStatus::IoError(err.to_string())),
    };

    match serde_json::from_slice::<SystemSnapshot>(&bytes) {
        Ok(snapshot) => Ok(Some(snapshot)),
        Err(_) => {
            let quarantine_path = build_quarantine_path(path);
            fs::rename(path, &quarantine_path)
                .map_err(|err| SnapshotLoadStatus::IoError(err.to_string()))?;
            Err(SnapshotLoadStatus::CorruptedQuarantined(quarantine_path))
        }
    }
}

/// Atomically persists `snap` to `path` via temp-write, `sync_all`, and `MoveFileExW`.
pub fn save_snapshot_atomic(path: &Path, snap: &SystemSnapshot) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(snap)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    write_atomic(path, &bytes)
}

/// Removes `snapshot.json` if present after a verified rollback.
pub fn clear_snapshot(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// Plans crash recovery while guarding against PID recycling by checking exact
/// `pid + creation_time_100ns + image_name.eq_ignore_ascii_case`.
pub fn plan_crash_recovery(snap: &SystemSnapshot, live: &[LiveProcessInfo]) -> RecoveryPlan {
    let mut resume_pids = Vec::new();
    let mut resume_vpn_pids = Vec::new();
    let mut skipped_recycled_pids = Vec::new();

    for rec in &snap.suspended_processes {
        let target_name = exe_basename(&rec.image_name);
        let exact_match = live.iter().any(|proc_info| {
            proc_info.pid == rec.pid
                && proc_info.creation_time_100ns == rec.creation_time_100ns
                && exe_basename(&proc_info.name).eq_ignore_ascii_case(target_name)
        });

        if exact_match {
            resume_pids.push(rec.pid);
        } else {
            skipped_recycled_pids.push(rec.pid);
        }
    }

    for rec in &snap.suspended_vpn_processes {
        let target_name = exe_basename(&rec.image_name);
        let exact_match = live.iter().any(|proc_info| {
            proc_info.pid == rec.pid
                && proc_info.creation_time_100ns == rec.creation_time_100ns
                && exe_basename(&proc_info.name).eq_ignore_ascii_case(target_name)
        });

        if exact_match {
            resume_vpn_pids.push(rec.pid);
        } else {
            skipped_recycled_pids.push(rec.pid);
        }
    }

    RecoveryPlan {
        resume_pids,
        resume_vpn_pids,
        skipped_recycled_pids,
        services_to_restore: snap.services.clone(),
        vpn_services_to_restore: snap.vpn_services.clone(),
        dns_to_restore: snap.dns_backup.clone(),
        wifi_autoconf_to_restore: snap.wifi_autoconf_backup.clone(),
        focus_mode_to_restore: snap.focus_mode_backup.clone(),
        clear_qos: !snap.qos_policies_created.is_empty() || snap.previous_nla_value.is_some(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_temp_test_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "dping_snapshot_{tag}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn test_crash_recovery_skips_recycled_pid_with_different_creation_time() {
        let snap = SystemSnapshot {
            session_active: true,
            session_id: "sess-1".to_string(),
            created_at_epoch_s: 1_700_000_000,
            qos_policies_created: vec!["DPing_Game_High".to_string()],
            previous_nla_value: Some("0".to_string()),
            services: vec![ServiceBackup {
                name: "DoSvc".to_string(),
                previous_state: "Running".to_string(),
                previous_start_type: None,
            }],
            suspended_processes: vec![
                SuspendedProcessRecord {
                    pid: 4120,
                    creation_time_100ns: 1000,
                    image_name: "OneDrive.exe".to_string(),
                },
                SuspendedProcessRecord {
                    pid: 5200,
                    creation_time_100ns: 2000,
                    image_name: "Updater.exe".to_string(),
                },
            ],
            adapter_power_tweak: None,
            dns_backup: Some(DnsBackup {
                interface_luid: "eth0".to_string(),
                previous_ipv4_dns: vec!["192.168.1.1".to_string()],
            }),
            wifi_autoconf_backup: None,
            focus_mode_backup: None,
            vpn_services: Vec::new(),
            suspended_vpn_processes: Vec::new(),
        };

        let live = vec![
            LiveProcessInfo {
                pid: 4120,
                creation_time_100ns: 9999,
                name: "svchost.exe".to_string(),
                exe_path: Some("C:\\Windows\\System32\\svchost.exe".to_string()),
            },
            LiveProcessInfo {
                pid: 5200,
                creation_time_100ns: 2000,
                name: "updater.exe".to_string(),
                exe_path: None,
            },
        ];

        let plan = plan_crash_recovery(&snap, &live);
        assert_eq!(plan.resume_pids, vec![5200]);
        assert_eq!(plan.skipped_recycled_pids, vec![4120]);
        assert!(plan.clear_qos);
        assert_eq!(plan.services_to_restore.len(), 1);
        assert!(plan.dns_to_restore.is_some());

        let snap_only_recycled = SystemSnapshot {
            suspended_processes: vec![SuspendedProcessRecord {
                pid: 4120,
                creation_time_100ns: 1000,
                image_name: "OneDrive.exe".to_string(),
            }],
            ..snap
        };
        let plan2 = plan_crash_recovery(&snap_only_recycled, &live[..1]);
        assert!(plan2.resume_pids.is_empty());
        assert_eq!(plan2.skipped_recycled_pids, vec![4120]);
    }

    #[test]
    fn test_load_snapshot_quarantines_corrupt_json_without_panic() {
        let dir = make_temp_test_dir("corrupt");
        let snap_path = dir.join("snapshot.json");
        fs::write(&snap_path, "{corrupt").expect("write corrupt json");

        let result = load_snapshot(&snap_path);
        match result {
            Err(SnapshotLoadStatus::CorruptedQuarantined(quarantined)) => {
                assert!(
                    !snap_path.exists(),
                    "original broken file should be moved aside"
                );
                assert!(quarantined.exists(), "quarantined file should exist");
                assert!(
                    quarantined
                        .file_name()
                        .unwrap()
                        .to_string_lossy()
                        .ends_with(".corrupt"),
                    "quarantined file should end with .corrupt: {:?}",
                    quarantined
                );
            }
            other => panic!("expected CorruptedQuarantined, got {other:?}"),
        }

        assert_eq!(load_snapshot(&snap_path), Ok(None));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_save_and_load_snapshot_roundtrip_and_clear() {
        let dir = make_temp_test_dir("roundtrip");
        let snap_path = dir.join("snapshot.json");

        let snap = SystemSnapshot {
            session_active: true,
            session_id: "sess-rt".to_string(),
            created_at_epoch_s: 1_700_000_123,
            qos_policies_created: vec!["DPing_Test".to_string()],
            previous_nla_value: None,
            services: vec![],
            suspended_processes: vec![],
            adapter_power_tweak: Some(("eth0".to_string(), "1".to_string())),
            dns_backup: None,
            wifi_autoconf_backup: None,
            focus_mode_backup: None,
            vpn_services: Vec::new(),
            suspended_vpn_processes: Vec::new(),
        };

        save_snapshot_atomic(&snap_path, &snap).expect("save snapshot");
        let loaded = load_snapshot(&snap_path).expect("load snapshot");
        assert_eq!(loaded, Some(snap));

        clear_snapshot(&snap_path).expect("clear snapshot");
        assert_eq!(load_snapshot(&snap_path), Ok(None));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_crash_recovery_plans_wifi_autoconf_restore_and_serde_backward_compat() {
        let old_json = r#"{
            "session_active": true,
            "session_id": "legacy",
            "created_at_epoch_s": 1,
            "qos_policies_created": [],
            "previous_nla_value": null,
            "services": [],
            "suspended_processes": [],
            "adapter_power_tweak": null,
            "dns_backup": null
        }"#;
        let parsed: SystemSnapshot =
            serde_json::from_str(old_json).expect("legacy snapshot without wifi field must parse");
        assert!(parsed.wifi_autoconf_backup.is_none());

        let backup = WifiAutoconfBackup {
            interface_guid: "{12345678-1234-1234-1234-1234567890AB}".to_string(),
            previous_enabled: true,
        };
        let snap = SystemSnapshot {
            wifi_autoconf_backup: Some(backup.clone()),
            ..parsed
        };
        let plan = plan_crash_recovery(&snap, &[]);
        assert_eq!(plan.wifi_autoconf_to_restore, Some(backup));
    }

    #[test]
    fn test_crash_recovery_includes_vpn_services_and_suspended_vpn_processes() {
        let old_json = r#"{
            "session_active": false,
            "session_id": "vpn-legacy",
            "created_at_epoch_s": 1,
            "qos_policies_created": [],
            "previous_nla_value": null,
            "services": [],
            "suspended_processes": [],
            "adapter_power_tweak": null,
            "dns_backup": null
        }"#;
        let legacy: SystemSnapshot = serde_json::from_str(old_json).unwrap();
        assert!(legacy.vpn_services.is_empty());
        assert!(legacy.suspended_vpn_processes.is_empty());

        let snap = SystemSnapshot {
            vpn_services: vec![ServiceBackup {
                name: "RvControlSvc".to_string(),
                previous_state: "Running".to_string(),
                previous_start_type: None,
            }],
            suspended_vpn_processes: vec![
                SuspendedProcessRecord {
                    pid: 7001,
                    creation_time_100ns: 55,
                    image_name: "clash.exe".to_string(),
                },
                SuspendedProcessRecord {
                    pid: 7002,
                    creation_time_100ns: 66,
                    image_name: "protonvpn.exe".to_string(),
                },
            ],
            ..legacy
        };
        let live = vec![
            LiveProcessInfo {
                pid: 7001,
                creation_time_100ns: 55,
                name: "clash.exe".to_string(),
                exe_path: None,
            },
            LiveProcessInfo {
                pid: 7002,
                creation_time_100ns: 999,
                name: "Discord.exe".to_string(),
                exe_path: None,
            },
        ];
        let plan = plan_crash_recovery(&snap, &live);
        assert_eq!(plan.vpn_services_to_restore.len(), 1);
        assert_eq!(plan.vpn_services_to_restore[0].name, "RvControlSvc");
        assert_eq!(plan.resume_vpn_pids, vec![7001]);
        assert!(plan.skipped_recycled_pids.contains(&7002));
    }
}
