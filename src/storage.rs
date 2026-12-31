use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use windows::core::PCWSTR;
use windows::Win32::Storage::FileSystem::{
    MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Resolved filesystem locations for DPing configuration, crash-recovery snapshot, and logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataPaths {
    pub base_dir: PathBuf,
    pub config_path: PathBuf,
    pub snapshot_path: PathBuf,
    pub logs_dir: PathBuf,
}

fn next_unique_suffix() -> (u128, u64) {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    (nanos, seq)
}

fn is_dir_writable(dir: &Path) -> bool {
    if fs::create_dir_all(dir).is_err() {
        return false;
    }
    let (nanos, seq) = next_unique_suffix();
    let probe = dir.join(format!(
        ".dping_probe_{}_{}_{}",
        std::process::id(),
        nanos,
        seq
    ));
    match OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(file) => {
            drop(file);
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

fn normalize_dir_for_prefix(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('/', "\\");
    raw.trim_end_matches('\\').to_ascii_lowercase()
}

/// Returns `true` when `path` is equal to or inside `%ProgramFiles%` or `%ProgramFiles(x86)%`.
pub fn is_under_program_files(path: &Path, pf: Option<&Path>, pf_x86: Option<&Path>) -> bool {
    let candidate = normalize_dir_for_prefix(path);
    if candidate.is_empty() {
        return false;
    }
    for root in [pf, pf_x86].into_iter().flatten() {
        let base = normalize_dir_for_prefix(root);
        if base.is_empty() {
            continue;
        }
        if candidate == base {
            return true;
        }
        if let Some(rest) = candidate.strip_prefix(&base) {
            if rest.starts_with('\\') {
                return true;
            }
        }
    }
    false
}

/// Resolves DPing's data directory using explicit environment directories (unit-testable).
///
/// Installs under `Program Files` always share `%LOCALAPPDATA%\DPing` so an elevated daemon
/// and an unprivileged UI never split `config.json`, `snapshot.json`, or logs.
pub fn resolve_data_paths_with_env(
    portable_root: &Path,
    pf: Option<&Path>,
    pf_x86: Option<&Path>,
    local_appdata: Option<&Path>,
) -> DataPaths {
    let fallback = || {
        local_appdata
            .filter(|v| !v.as_os_str().is_empty())
            .map(|v| v.join("DPing"))
            .unwrap_or_else(|| std::env::temp_dir().join("DPing"))
    };

    let base_dir = if is_under_program_files(portable_root, pf, pf_x86) {
        fallback()
    } else {
        let portable_data = portable_root.join("data");
        if is_dir_writable(&portable_data) {
            portable_data
        } else {
            fallback()
        }
    };

    DataPaths {
        config_path: base_dir.join("config.json"),
        snapshot_path: base_dir.join("snapshot.json"),
        logs_dir: base_dir.join("logs"),
        base_dir,
    }
}

/// Resolves DPing's data directory, preferring `<portable_root>\data` when writable outside
/// `Program Files`, and falling back to `%LOCALAPPDATA%\DPing`.
pub fn resolve_data_paths(portable_root: &Path) -> DataPaths {
    let pf = std::env::var_os("ProgramFiles").map(PathBuf::from);
    let pf_x86 = std::env::var_os("ProgramFiles(x86)").map(PathBuf::from);
    let local_appdata = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    resolve_data_paths_with_env(
        portable_root,
        pf.as_deref(),
        pf_x86.as_deref(),
        local_appdata.as_deref(),
    )
}

fn to_wide_null(path: &Path) -> Vec<u16> {
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Writes `bytes` to `path` atomically by writing a sibling `.tmp` file, flushing it to disk
/// via `sync_all()`, and atomically replacing the target with Win32 `MoveFileExW`.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let file_stem = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("dping");
    let (nanos, seq) = next_unique_suffix();
    let tmp_name = format!(
        ".{file_stem}.{}.{}.{}.tmp",
        std::process::id(),
        nanos,
        seq
    );
    let tmp_path = path.with_file_name(tmp_name);

    {
        let mut tmp_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        tmp_file.write_all(bytes)?;
        tmp_file.sync_all()?;
    }

    let tmp_wide = to_wide_null(&tmp_path);
    let dst_wide = to_wide_null(path);

    let move_res = unsafe {
        MoveFileExW(
            PCWSTR(tmp_wide.as_ptr()),
            PCWSTR(dst_wide.as_ptr()),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };

    if let Err(err) = move_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(io::Error::other(format!(
            "MoveFileExW failed replacing {}: {err}",
            path.display()
        )));
    }

    Ok(())
}

/// Appends a single JSONL line to `<dir>\<prefix>.jsonl`, rotating numbered archives
/// (`<prefix>.1.jsonl`, ...) when `max_bytes` would be exceeded and capping total files to `max_files`.
pub fn append_rotating_jsonl(
    dir: &Path,
    prefix: &str,
    line: &str,
    max_bytes: u64,
    max_files: usize,
) -> io::Result<()> {
    fs::create_dir_all(dir)?;

    let trimmed = line.trim_end_matches(['\r', '\n']);
    let mut payload = String::with_capacity(trimmed.len() + 1);
    payload.push_str(trimmed);
    payload.push('\n');

    let active_path = dir.join(format!("{prefix}.jsonl"));
    let current_size = fs::metadata(&active_path).map(|m| m.len()).unwrap_or(0);
    let effective_max_files = max_files.max(1);

    if current_size > 0 && current_size.saturating_add(payload.len() as u64) > max_bytes {
        if effective_max_files == 1 {
            if let Err(err) = fs::remove_file(&active_path) {
                if err.kind() != io::ErrorKind::NotFound {
                    return Err(err);
                }
            }
        } else {
            let max_archive_idx = effective_max_files - 1;
            let oldest = dir.join(format!("{prefix}.{max_archive_idx}.jsonl"));
            if let Err(err) = fs::remove_file(&oldest) {
                if err.kind() != io::ErrorKind::NotFound {
                    return Err(err);
                }
            }

            for idx in (1..max_archive_idx).rev() {
                let src = dir.join(format!("{prefix}.{idx}.jsonl"));
                let dst = dir.join(format!("{prefix}.{}.jsonl", idx + 1));
                if src.exists() {
                    fs::rename(&src, &dst)?;
                }
            }

            if active_path.exists() {
                let first_archive = dir.join(format!("{prefix}.1.jsonl"));
                fs::rename(&active_path, &first_archive)?;
            }
        }
    }

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&active_path)?;
    file.write_all(payload.as_bytes())?;
    file.flush()?;
    Ok(())
}

/// Compact summary of one persisted session log entry for UI display and AI context.
#[derive(Debug, Clone, PartialEq)]
pub struct SessionLogSummary {
    pub game_name: String,
    pub started_at_epoch_s: u64,
    pub sample_count: usize,
    pub max_gateway_ms: Option<f32>,
    pub max_anchor_ms: Option<f32>,
    pub external_fault: bool,
    pub diagnosis_summary: String,
}

fn collect_session_log_files(logs_dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(logs_dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("sessions") && n.ends_with(".jsonl"))
        })
        .collect();
    files.sort();
    files
}

/// Loads up to `limit` newest sanitized session summaries from `logs_dir`.
pub fn load_recent_session_summaries(logs_dir: &Path, limit: usize) -> Vec<SessionLogSummary> {
    let mut out = Vec::new();
    for path in collect_session_log_files(logs_dir) {
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) else {
                continue;
            };
            let timeline = v.get("timeline").and_then(|t| t.as_array());
            let sample_count = timeline.map_or(0, Vec::len);
            let max_gw = timeline.and_then(|arr| {
                arr.iter()
                    .filter_map(|p| p.get("gateway_rtt_ms").and_then(|x| x.as_f64()))
                    .map(|x| x as f32)
                    .reduce(f32::max)
            });
            let max_an = timeline.and_then(|arr| {
                arr.iter()
                    .filter_map(|p| p.get("anchor_rtt_ms").and_then(|x| x.as_f64()))
                    .map(|x| x as f32)
                    .reduce(f32::max)
            });
            out.push(SessionLogSummary {
                game_name: v
                    .get("game_name")
                    .and_then(|x| x.as_str())
                    .unwrap_or("Tidak diketahui")
                    .to_string(),
                started_at_epoch_s: v
                    .get("started_at_epoch_s")
                    .and_then(|x| x.as_u64())
                    .unwrap_or(0),
                sample_count,
                max_gateway_ms: max_gw,
                max_anchor_ms: max_an,
                external_fault: v
                    .get("external_fault_detected")
                    .and_then(|x| x.as_bool())
                    .unwrap_or(false),
                diagnosis_summary: v
                    .get("latest_bundle")
                    .and_then(|b| b.get("diagnosis_summary"))
                    .and_then(|s| s.as_str())
                    .unwrap_or("-")
                    .to_string(),
            });
        }
    }
    out.sort_by_key(|s| std::cmp::Reverse(s.started_at_epoch_s));
    out.truncate(limit);
    out
}

/// Formats recent session logs into a compact plain-text digest suitable for AI analysis.
pub fn format_session_logs_for_ai(logs_dir: &Path, limit: usize) -> String {
    let items = load_recent_session_summaries(logs_dir, limit);
    if items.is_empty() {
        return String::new();
    }
    let mut text = String::from("Riwayat sesi tersimpan (terbaru):\n");
    for s in items {
        let gw = s
            .max_gateway_ms
            .map(|v| format!("{v:.0} ms"))
            .unwrap_or_else(|| "-".to_string());
        let an = s
            .max_anchor_ms
            .map(|v| format!("{v:.0} ms"))
            .unwrap_or_else(|| "-".to_string());
        text.push_str(&format!(
            "- {} | {} sampel | Router max: {} | Server max: {} | ISP shift: {} | {}\n",
            s.game_name,
            s.sample_count,
            gw,
            an,
            if s.external_fault { "ya" } else { "tidak" },
            s.diagnosis_summary
        ));
    }
    text
}

/// Exports all valid JSONL session log records in `logs_dir` into a single pretty JSON array file.
pub fn export_session_logs_json(logs_dir: &Path, dest: &Path) -> io::Result<usize> {
    let mut records: Vec<serde_json::Value> = Vec::new();
    for path in collect_session_log_files(logs_dir) {
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
                records.push(v);
            }
        }
    }
    let count = records.len();
    let bytes = serde_json::to_vec_pretty(&records)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    write_atomic(dest, &bytes)?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_temp_test_dir(tag: &str) -> PathBuf {
        let (nanos, seq) = next_unique_suffix();
        let dir = std::env::temp_dir().join(format!(
            "dping_storage_{tag}_{}_{}_{}",
            std::process::id(),
            nanos,
            seq
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn test_write_atomic_and_rotating_jsonl_caps_files() {
        let root = make_temp_test_dir("atomic_rotate");
        let paths = resolve_data_paths(&root);
        assert!(paths.base_dir.starts_with(&root));
        assert_eq!(paths.config_path, paths.base_dir.join("config.json"));
        assert_eq!(paths.snapshot_path, paths.base_dir.join("snapshot.json"));
        assert_eq!(paths.logs_dir, paths.base_dir.join("logs"));

        // Write atomically twice to verify creation + overwrite
        write_atomic(&paths.config_path, b"{\"v\":1}").expect("first write_atomic");
        write_atomic(&paths.config_path, b"{\"v\":2}").expect("overwrite write_atomic");
        let content = fs::read_to_string(&paths.config_path).expect("read config");
        assert_eq!(content, "{\"v\":2}");

        // Write lines past max_bytes and verify rotated file count <= max_files
        let max_bytes = 120;
        let max_files = 3;
        for i in 0..25 {
            let line = format!("{{\"tick\":{i},\"payload\":\"latency_sample_data_0123456789\"}}");
            append_rotating_jsonl(&paths.logs_dir, "sessions", &line, max_bytes, max_files)
                .expect("append_rotating_jsonl");
        }

        let files: Vec<String> = fs::read_dir(&paths.logs_dir)
            .expect("read logs_dir")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("sessions") && name.ends_with(".jsonl"))
            .collect();

        assert!(
            files.len() <= max_files && !files.is_empty(),
            "expected 1..={max_files} log files, got {}: {:?}",
            files.len(),
            files
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_resolve_data_paths_falls_back_when_portable_data_unwritable() {
        let root = make_temp_test_dir("fallback");
        // Occupy `<root>/data` with a regular file so creating `<root>/data` directory fails
        let blocker = root.join("data");
        fs::write(&blocker, b"not-a-directory").expect("write blocker file");

        let paths = resolve_data_paths(&root);
        assert_ne!(paths.base_dir, blocker);
        assert_eq!(paths.base_dir.file_name().and_then(|s| s.to_str()), Some("DPing"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_is_under_program_files_respects_boundaries_and_case() {
        let pf = Path::new(r"C:\Program Files");
        let pf86 = Path::new(r"C:\Program Files (x86)");
        assert!(is_under_program_files(
            Path::new(r"C:\Program Files\DPing"),
            Some(pf),
            Some(pf86),
        ));
        assert!(is_under_program_files(
            Path::new(r"c:\program files (x86)\DPing\"),
            Some(pf),
            Some(pf86),
        ));
        assert!(is_under_program_files(
            Path::new(r"C:\Program Files"),
            Some(pf),
            Some(pf86),
        ));
        assert!(!is_under_program_files(
            Path::new(r"C:\Program Files Extra\DPing"),
            Some(pf),
            Some(pf86),
        ));
        assert!(!is_under_program_files(
            Path::new(r"D:\Project\DPing"),
            Some(pf),
            Some(pf86),
        ));

        let local = Path::new(r"D:\temp\fake_localappdata");
        let paths = resolve_data_paths_with_env(
            Path::new(r"C:\Program Files\DPing"),
            Some(pf),
            Some(pf86),
            Some(local),
        );
        assert_eq!(paths.base_dir, local.join("DPing"));
    }

    #[test]
    fn test_session_log_summaries_and_export_json() {
        let root = make_temp_test_dir("export_logs");
        let logs_dir = root.join("logs");
        let entry = r#"{"game_name":"Valorant","started_at_epoch_s":100,"external_fault_detected":true,"timeline":[{"gateway_rtt_ms":42.0,"anchor_rtt_ms":120.0}],"latest_bundle":{"diagnosis_summary":"Router spike"}}"#;
        append_rotating_jsonl(&logs_dir, "sessions", entry, 10_000, 3).unwrap();

        let summaries = load_recent_session_summaries(&logs_dir, 5);
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].game_name, "Valorant");
        assert_eq!(summaries[0].max_gateway_ms, Some(42.0));
        assert_eq!(summaries[0].max_anchor_ms, Some(120.0));
        assert!(summaries[0].external_fault);

        let ai_digest = format_session_logs_for_ai(&logs_dir, 5);
        assert!(ai_digest.contains("Valorant") && ai_digest.contains("Router spike"));

        let out_file = root.join("export.json");
        let count = export_session_logs_json(&logs_dir, &out_file).unwrap();
        assert_eq!(count, 1);
        let parsed: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&out_file).unwrap()).unwrap();
        assert_eq!(parsed.as_array().unwrap().len(), 1);

        let _ = fs::remove_dir_all(&root);
    }
}
