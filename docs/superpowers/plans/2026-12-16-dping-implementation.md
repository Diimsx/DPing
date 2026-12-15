# DPing Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build DPing, a lightweight Windows 10/11 (x64) Full Rust gaming latency companion and automated safe local optimizer with crash-safe rollback, optional read-only AI consultation, and sanitized admin telemetry.

**Architecture:** Single binary `dping.exe` running in two isolated process modes: an ultra-lightweight Win32 tray/analyzer daemon (`dping.exe`) with zero GUI/GPU crate overhead during matches, and a lazy-spawned `eframe`/`egui` UI child process (`dping.exe --ui`) communicating over a local Windows Named Pipe. Core inspection relies on official Windows APIs (`NtQuerySystemInformation`, ETW `Microsoft-Windows-Kernel-Network`, `IcmpSendEcho2`, `Wlanapi`, `ActiveStore` WMI QoS, `DoSvc`/`UsoSvc`/`BITS`/`wuauserv` pause, and opt-in `NtSuspendProcess`) with no custom kernel drivers and zero handles opened on game/anti-cheat processes.

**Tech Stack:** Rust (MSVC toolchain installed exclusively on `D:\`), `windows` crate (pre-generated Win32/WDK/WinHTTP bindings, zero C/CMake/LLVM crates), `serde` + `serde_json`, `tray-icon`, `eframe` + `egui_plot`.

**Spec:** `d:\Project\DPing\docs\superpowers\specs\2026-12-16-dping-design.md`

---

## Global Constraints

- Target platform is Windows 10 / 11 (x64); all gamer-facing copy, verdicts, and status labels are in clear Indonesian.
- Drive `C:\` has ~0.56 GB free; `D:\` has ~183.24 GB free. `RUSTUP_HOME`, `CARGO_HOME`, `CARGO_TARGET_DIR`, `TEMP`, `TMP`, and the project workspace MUST reside on `D:\` (reusing existing MSVC `14.51.36231` on `D:\Software\Visual Studio Build` and Windows 11 SDK `10.0.26100.0`).
- Zero C/CMake/LLVM build dependencies in `Cargo.toml` (NO `bindgen`, `openssl-sys`, `libsqlite3-sys`, `aws-lc-rs`, or `ring`/`rustls` requiring NASM/CMake); use `windows` (`WinHttp`, `Win32`, `Wdk`) and pure-Rust crates only.
- Zero custom kernel drivers (`WinDivert` / custom WFP) and zero DLL injection, memory reads, or `OpenProcess` handles against game executables or Riot Vanguard (`vgc.exe`/`vgk`).
- Process split: `dping.exe` daemon runs without `eframe`/`wgpu`/`glow` GPU context; `dping.exe --ui` exits completely when closed. Silent mode during active matches (no pop-ups, sounds, or overlays).
- Atomic `snapshot.json` writes (`ReplaceFileW`/`MoveFileExW`), `ActiveStore` QoS policies, `PID + creation_time` validation before `NtResumeProcess`, and strict safelist protection (`Discord`, `OBS Studio`, `TeamSpeak`, `vgc`/`vgk`, OS critical services, and active game's own launcher; Steam/Epic protected by default unless opted in while playing an unrelated game).
- Strict PII sanitization (public IPv4, global IPv6, MAC, router BSSID, Hostname/ComputerName, Windows username, user-profile paths including inside custom `.exe` paths, Wi-Fi SSID) before AI export or admin webhook submission.

## Review Focus

- **Recycled Windows PID on crash recovery:** Windows reuses a previously suspended PID for an unrelated process (`svchost.exe`/`Discord.exe`) after crash/reboot; `snapshot::plan_crash_recovery` must compare `pid`, `creation_time_100ns`, and `image_name`, skipping mismatched processes instead of resuming them. (Pinned in Task 2)
- **ISP router ICMP rate-limiting false positive:** Hop 2 delays/drops ICMP pings while Hop 3/border hop and regional anchor remain low and lossless; `analyzer` must apply the downstream-propagation rule and ignore isolated Hop 2 anomalies. (Pinned in Task 3)
- **Active game's launcher & Safelist immunity:** Even if `steam.exe` or `EpicGamesLauncher.exe` is toggled in `auto_suspend_apps`, launching a game owned by that launcher (plus Discord/OBS/Vanguard) must mark it strictly protected and refuse suspension. (Pinned in Task 1 & Task 5)
- **PII leakage inside custom `.exe` paths, IPv6, BSSID, and Hostname:** Custom paths like `C:\Users\Budi\Games\Game.exe` plus IPv6 prefixes, BSSIDs, hostnames, and SSIDs must be completely scrubbed from `SanitizedBundle` and copyable AI text. (Pinned in Task 2 & Task 6)
- **Corrupted `snapshot.json` & unprivileged `LimitedUserMode`:** Truncated/corrupt snapshot JSON must quarantine safely without panic, and non-admin execution must switch cleanly to `LimitedUserMode` without calling ETW or system mutators. (Pinned in Task 2 & Task 5)

---

## File Structure

- `.cargo/config.toml` — Pins `target-dir` to `D:\Project\DPing\target` and Windows build flags.
- `.gitignore` — Excludes `target/`, runtime snapshots/logs, and local secrets.
- `Cargo.toml` — Crate manifest (`dping` lib + bin, zero C-toolchain dependencies).
- `src/lib.rs` — Exposes library modules for unit and integration tests.
- `src/config.rs` — Domain configuration (`AppConfig`, game presets, safelist, opt-in auto-suspend rules, AI/admin/update settings, launcher protection logic).
- `src/storage.rs` — `D:\`-friendly data path resolution, atomic file writes, rotating JSONL session logger.
- `src/snapshot.rs` — Atomic `snapshot.json` persistence, crash-recovery planning with `PID + creation_time` guard, corrupt-file quarantine.
- `src/pii.rs` — PII scrubber for IPv4/IPv6/MAC/BSSID/Hostname/username/user paths/SSID.
- `src/analyzer.rs` — Pure 4-step diagnostic logic, downstream-propagation rule, local vs bufferbloat vs `ExternalIspRouteShift` classifier, 5–10s re-evaluation loop, unknown-issue detector.
- `src/win/mod.rs` — Trait abstractions (`ProcessEnumerator`, `NetworkProber`, `AdapterAuditor`, `EtwTrafficSource`, `SystemMutator`, `PrivilegeManager`) and Win32 wiring.
- `src/win/process.rs` — `NtQuerySystemInformation(SystemProcessInformation)`, `creation_time`, `SetPriorityClass` + `NtSetInformationProcess(IoPriorityHintVeryLow)`, `NtSuspendProcess`/`NtResumeProcess`.
- `src/win/probe.rs` — `GetBestInterfaceEx`, `GetExtendedTcpTable`, bounded-TTL initial traceroute, `IcmpSendEcho2` parallel probing.
- `src/win/adapter.rs` — `GetAdaptersAddresses`, `Wlanapi` Wi-Fi audit, NIC power-saving/EEE audit, DNS benchmark/toggle.
- `src/win/etw.rs` — `Microsoft-Windows-Kernel-Network` ETW session for UDP remote endpoints and per-PID rx/tx throughput.
- `src/win/remediate.rs` — WMI `MSFT_NetQosPolicySettingData` (`ActiveStore`), `Do not use NLA`, `DoSvc`/`UsoSvc`/`BITS`/`wuauserv` control.
- `src/win/privilege.rs` — UAC elevation check, 1x UAC Scheduled Task (`HighestAvailable`) manager, DPAPI (`CryptProtectData`/`CryptUnprotectData`).
- `src/engine.rs` — Main orchestrator tying traits, `analyzer`, `snapshot`, and `storage` into Pre-Game / Live / Re-eval / Post-Game Rollback state machine.
- `src/ipc.rs` — Local Named Pipe server/client (`\\.\pipe\DPingDaemon`) and status/command DTOs.
- `src/integrations.rs` — Pure `WinHTTP` HTTPS client, copyable AI diagnostic formatter, BYO-API read-only AI client, admin proxy ticket uploader, GitHub Releases checker.
- `src/tray.rs` — Win32 tray host (`tray-icon`), color-coded state icons, silent match behavior, lazy `dping.exe --ui` launcher.
- `src/ui/mod.rs` — `eframe` shell & Named Pipe state client (invoked only under `--ui`).
- `src/ui/dashboard.rs` — Timeline chart (`egui_plot`), status/verdict cards, Limited Mode banner.
- `src/ui/diagnostics.rs` — 4-step inspection tables, rollback audit, Copyable AI Bundle & AI read-only panel.
- `src/ui/settings.rs` — Game list, safelist, opt-in auto-suspend toggles, 1x UAC auto-start toggle, DPAPI AI key, admin telemetry opt-in + preview.
- `src/main.rs` — Entry point routing `TrayDaemon` vs `UiWindow` (isolating `ui` invocation cleanly).
- `tests/integration_engine.rs` — End-to-end state-machine tests with deterministic mocked Windows traits.

---

### Task 1: `D:\` Rust Toolchain Setup, Git Repo Initialization, and Core Configuration (`src/config.rs`)

**Files:**
- Create: `.gitignore`
- Create: `.cargo/config.toml`
- Create: `Cargo.toml`
- Create: `src/lib.rs`
- Create: `src/config.rs`

**Interfaces:**
- Produces:
  - `pub struct GameEntry { pub id: String, pub display_name: String, pub exe_name: String, pub owned_by_launcher: Option<String>, pub enabled: bool }`
  - `pub enum AiProvider { OpenAiCompatible, Gemini }`
  - `pub struct AiConfig { pub enabled: bool, pub provider: AiProvider, pub endpoint_url: String, pub model: String, pub encrypted_api_key_b64: Option<String> }`
  - `pub struct AdminLogConfig { pub opt_in_auto_send: bool, pub endpoint_url: String }`
  - `pub struct AppConfig { pub games: Vec<GameEntry>, pub strict_safelist: Vec<String>, pub auto_suspend_opt_in: Vec<String>, pub auto_start_enabled: bool, pub ai: AiConfig, pub admin_log: AdminLogConfig, pub github_release_repo: String }`
  - `impl Default for AppConfig`
  - `pub fn resolve_protection_decision(process_name: &str, active_game: Option<&GameEntry>, cfg: &AppConfig) -> ProcessActionPolicy` (`StrictProtected` | `OptInSuspendAllowed` | `ThrottleUploadAndPriority`)

- [ ] **Step 1: Initialize Git on `D:\Project\DPing`, commit approved spec, and install Rust toolchain strictly onto `D:\`**

Run in PowerShell (persisting user environment variables so `C:\` is untouched):
```powershell
[Environment]::SetEnvironmentVariable("RUSTUP_HOME", "D:\Software\Rust\rustup", "User")
[Environment]::SetEnvironmentVariable("CARGO_HOME", "D:\Software\Rust\cargo", "User")
[Environment]::SetEnvironmentVariable("TEMP", "D:\temp", "User")
[Environment]::SetEnvironmentVariable("TMP", "D:\temp", "User")
$env:RUSTUP_HOME = "D:\Software\Rust\rustup"
$env:CARGO_HOME  = "D:\Software\Rust\cargo"
$env:TEMP        = "D:\temp"
$env:TMP         = "D:\temp"
New-Item -ItemType Directory -Force -Path "D:\Software\Rust\rustup","D:\Software\Rust\cargo","D:\temp" | Out-Null
Invoke-WebRequest -Uri "https://win.rustup.rs/x86_64" -OutFile "D:\temp\rustup-init.exe"
& "D:\temp\rustup-init.exe" -y --default-toolchain stable-x86_64-pc-windows-msvc --no-modify-path
$oldPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($oldPath -notlike "*D:\Software\Rust\cargo\bin*") {
  [Environment]::SetEnvironmentVariable("Path", "D:\Software\Rust\cargo\bin;$oldPath", "User")
}
$env:Path = "D:\Software\Rust\cargo\bin;$env:Path"
git init "d:\Project\DPing"
git -C "d:\Project\DPing" add -- "docs/superpowers/specs/2026-12-16-dping-design.md"
git -C "d:\Project\DPing" commit -m "docs: add approved DPing design spec" -- "docs/superpowers/specs/2026-12-16-dping-design.md"
rustc --version; cargo --version; Get-PSDrive C,D
```
Expected: `rustc` and `cargo` report `stable-x86_64-pc-windows-msvc`, `D:\Software\Rust` exists, `C:\` free space remains ~0.5 GB (not filled).

- [ ] **Step 2: Create `.gitignore`, `.cargo/config.toml`, `Cargo.toml`, and `src/lib.rs` stub**

Create `.cargo/config.toml` pinning `target-dir = "D:/Project/DPing/target"` and verify pure-Rust `Cargo.toml` dependencies (`windows`, `serde`, `serde_json`, `tray-icon`, `eframe`, `egui_plot`) with **zero** C/CMake/LLVM build crates. Keep `src/lib.rs` declaring `pub mod config;`.

- [ ] **Step 3: Write the failing unit tests in `src/config.rs`**

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config_contains_valorant_and_safelist() {
        let cfg = AppConfig::default();
        assert!(cfg.games.iter().any(|g| g.exe_name.eq_ignore_ascii_case("VALORANT-Win64-Shipping.exe")));
        for must_protect in ["Discord.exe", "obs64.exe", "vgc.exe", "svchost.exe"] {
            assert!(cfg.strict_safelist.iter().any(|s| s.eq_ignore_ascii_case(must_protect)));
        }
        assert!(!cfg.admin_log.opt_in_auto_send);
    }

    #[test]
    fn test_active_game_launcher_cannot_be_suspended() {
        let mut cfg = AppConfig::default();
        cfg.auto_suspend_opt_in.push("steam.exe".into());
        let cs2 = GameEntry {
            id: "cs2".into(),
            display_name: "Counter-Strike 2".into(),
            exe_name: "cs2.exe".into(),
            owned_by_launcher: Some("steam.exe".into()),
            enabled: true,
        };
        assert_eq!(
            resolve_protection_decision("steam.exe", Some(&cs2), &cfg),
            ProcessActionPolicy::StrictProtected
        );
        let valorant = cfg.games.iter().find(|g| g.id == "valorant").unwrap();
        assert_eq!(
            resolve_protection_decision("steam.exe", Some(valorant), &cfg),
            ProcessActionPolicy::OptInSuspendAllowed
        );
    }
}
```

- [ ] **Step 4: Run test to verify it fails**

Run: `$env:RUSTUP_HOME="D:\Software\Rust\rustup"; $env:CARGO_HOME="D:\Software\Rust\cargo"; $env:TEMP="D:\temp"; $env:TMP="D:\temp"; cargo test --lib config::tests`
Expected: FAIL with unresolved types/functions in `src/config.rs`.

- [ ] **Step 5: Implement `src/config.rs` to pass all tests**

Implement `AppConfig`, default presets (`valorant`, `cs2`, `dota2`), `strict_safelist` (`Discord.exe`, `obs64.exe`, `ts3client_win64.exe`, `vgc.exe`, `RiotClientServices.exe`, `svchost.exe`, `explorer.exe`, `dping.exe`), default opt-in updater presets (`OneDrive.exe`), and `resolve_protection_decision` enforcing `StrictProtected` over `auto_suspend_opt_in` whenever a process is in `strict_safelist` OR matches `active_game.owned_by_launcher`.

- [ ] **Step 6: Run tests and verify pass, verifying zero C-toolchain crates in lockfile**

Run: `cargo test --lib config::tests && Select-String -Path Cargo.lock -Pattern 'openssl-sys|bindgen|libsqlite3-sys|aws-lc-rs'`
Expected: `test result: ok. 2 passed; 0 failed` and empty `Select-String` output.

- [ ] **Step 7: Commit**

```bash
git add .gitignore .cargo/config.toml Cargo.toml Cargo.lock src/lib.rs src/config.rs
git commit -m "feat: initialize D-drive Rust toolchain and domain config module"
```

---

### Task 2: Storage, Atomic Crash-Safe Snapshot Ledger, and PII Scrubber (`src/storage.rs`, `src/snapshot.rs`, `src/pii.rs`)

**Files:**
- Create: `src/storage.rs`
- Create: `src/snapshot.rs`
- Create: `src/pii.rs`
- Modify: `src/lib.rs`

**Interfaces:**
- Consumes: `AppConfig` (`src/config.rs`)
- Produces:
  - `src/storage.rs`: `DataPaths { base_dir: PathBuf, config_path: PathBuf, snapshot_path: PathBuf, logs_dir: PathBuf }`, `resolve_data_paths(portable_root: &Path) -> DataPaths`, `write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()>`, `append_rotating_jsonl(dir: &Path, prefix: &str, line: &str, max_bytes: u64, max_files: usize) -> io::Result<()>`
  - `src/snapshot.rs`: `ServiceBackup { name: String, previous_state: String, previous_start_type: Option<String> }`, `DnsBackup { interface_luid: String, previous_ipv4_dns: Vec<String> }`, `SuspendedProcessRecord { pid: u32, creation_time_100ns: u64, image_name: String }`, `SystemSnapshot { session_active: bool, session_id: String, created_at_epoch_s: u64, qos_policies_created: Vec<String>, previous_nla_value: Option<String>, services: Vec<ServiceBackup>, suspended_processes: Vec<SuspendedProcessRecord>, adapter_power_tweak: Option<(String, String)>, dns_backup: Option<DnsBackup> }`, `RecoveryPlan { resume_pids: Vec<u32>, skipped_recycled_pids: Vec<u32>, services_to_restore: Vec<ServiceBackup>, dns_to_restore: Option<DnsBackup>, clear_qos: bool }`, `load_snapshot(path: &Path) -> Result<Option<SystemSnapshot>, SnapshotLoadStatus>`, `save_snapshot_atomic(path: &Path, snap: &SystemSnapshot) -> io::Result<()>`, `plan_crash_recovery(snap: &SystemSnapshot, live: &[LiveProcessInfo]) -> RecoveryPlan`
  - `src/pii.rs`: `PiiContext { local_username: String, hostname: String, local_macs: Vec<String>, bssids: Vec<String>, ssids: Vec<String> }`, `RawDiagnosticContext`, `SanitizedBundle`, `UnknownIssueTicket { pub app_version: String, pub issue_signature: String, pub created_at_epoch_s: u64, pub bundle: SanitizedBundle, pub ai_summary: Option<String> }`, `sanitize_diagnostic_bundle(raw: &RawDiagnosticContext, pii: &PiiContext) -> SanitizedBundle`

- [ ] **Step 1: Write the failing tests for `storage`, `snapshot`, and `pii`**

Add tests in `src/storage.rs`, `src/snapshot.rs`, and `src/pii.rs`:
- `test_write_atomic_and_rotating_jsonl_caps_files`: writes lines past `max_bytes`, verifies rotated file count `<= max_files`.
- `test_crash_recovery_skips_recycled_pid_with_different_creation_time`: snapshot has `SuspendedProcessRecord { pid: 4120, creation_time_100ns: 1000, image_name: "OneDrive.exe" }`; live process list has `pid: 4120` with `creation_time_100ns: 9999, name: "svchost.exe"` -> asserts `resume_pids.is_empty()` and `skipped_recycled_pids == vec![4120]`.
- `test_load_snapshot_quarantines_corrupt_json_without_panic`: writes `{corrupt` to `snapshot.json`, calls `load_snapshot`, asserts `Err(SnapshotLoadStatus::CorruptedQuarantined(_))` and original broken file moved aside (`*.corrupt`).
- `test_pii_scrubbing_masks_ipv6_bssid_hostname_and_custom_exe_user_path`: passes `C:\Users\BudiSantoso\Games\MyGame.exe`, public IPv4 `203.0.113.45`, global IPv6 `2001:db8:85a3::8a2e:370:7334`, MAC `AA:BB:CC:11:22:33`, BSSID `00:11:22:33:44:55`, hostname `DESKTOP-GAMING99`, SSID `RumahBudi_5G`; asserts NONE of those raw substrings appear anywhere in serialized JSON of `SanitizedBundle`, while loopback/local hop indices and process basenames (`MyGame.exe`, `Chrome.exe`) remain preserved.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test --lib storage::tests snapshot::tests pii::tests`
Expected: FAIL (modules not defined).

- [ ] **Step 3: Implement `src/storage.rs`, `src/snapshot.rs`, and `src/pii.rs`**

- `storage.rs`: `write_atomic` writes `*.tmp`, `sync_all()`, calls Win32 `MoveFileExW(..., MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` (or `ReplaceFileW` when destination exists). `resolve_data_paths` defaults to `<exe_dir>\data` when writable (keeping data on `D:` when run from `D:\Project\DPing`), falling back to `%LOCALAPPDATA%\DPing`.
- `snapshot.rs`: `load_snapshot` returns `Ok(None)` if missing, quarantines invalid JSON to `snapshot.<ts>.corrupt`, and `plan_crash_recovery` verifies exact `pid + creation_time_100ns + image_name.eq_ignore_ascii_case` match before scheduling `NtResumeProcess`.
- `pii.rs`: scrubs IPv4 (except RFC1918/CGNAT/loopback or masks public host octets), global IPv6, MAC/BSSID patterns, exact hostname/username tokens (case-insensitive), `\Users\<name>\` path prefixes, and exact SSIDs.

- [ ] **Step 4: Run tests to verify pass**

Run: `cargo test --lib storage::tests snapshot::tests pii::tests`
Expected: `PASS` on all tests.

- [ ] **Step 5: Commit**

```bash
git add src/lib.rs src/storage.rs src/snapshot.rs src/pii.rs
git commit -m "feat: add D-drive storage, atomic snapshot crash recovery, and PII scrubber"
```

---

### Task 3: 4-Step Diagnostic Engine & Loop State Machine (`src/analyzer.rs`)

**Files:**
- Create: `src/analyzer.rs`
- Modify: `src/lib.rs`

**Interfaces:**
- Consumes: `AppConfig` (`src/config.rs`)
- Produces:
  - `pub struct HopLatency { pub ttl: u8, pub ip_label: String, pub rtt_ms: Option<f32>, pub lost: bool }`
  - `pub struct ProbeSample { pub timestamp_ms: u64, pub gateway_rtt_ms: Option<f32>, pub isp_hop2_rtt_ms: Option<f32>, pub border_hop_rtt_ms: Option<f32>, pub anchor_rtt_ms: Option<f32>, pub gateway_lost: bool, pub anchor_lost: bool }`
  - `pub struct ProcessBandwidth { pub pid: u32, pub name: String, pub tx_bytes_per_sec: u64, pub rx_bytes_per_sec: u64 }`
  - `pub struct AdapterAudit { pub interface_name: String, pub link_type: LinkType, pub wifi_band_ghz: Option<f32>, pub signal_percent: Option<u32>, pub link_speed_mbps: u64, pub power_saving_enabled: Option<bool>, pub dns_servers: Vec<String>, pub dns_probe_ms: Option<f32> }`
  - `pub enum DiagnosisVerdict { Healthy, LocalProcessCongestion { offenders: Vec<ProcessBandwidth> }, LocalBufferbloatOrWifi { detail: String }, AdapterConfigSuboptimal { findings: Vec<String> }, ExternalIspRouteShift { border_hop_ms: f32, anchor_ms: f32 }, UnknownRecurringIssue { signature: String } }`
  - `pub struct AnalyzerStateMachine` with `evaluate_tick(&mut self, sample: &ProbeSample, traffic: &[ProcessBandwidth], audit: &AdapterAudit, cfg: &AppConfig, active_game: Option<&GameEntry>) -> TickDecision` and `evaluate_remediation_outcome(&mut self, post_samples: &[ProbeSample]) -> RemediationOutcome` (`Recovered` | `PersistsNeedsEscalation`)

- [ ] **Step 1: Write failing unit tests in `src/analyzer.rs`**

Include these exact assertions:
- `test_hop2_spike_without_downstream_propagation_is_ignored`: baseline anchor `22.0 ms`, `gateway = 1.5 ms`, `isp_hop2 = 180.0 ms` (ICMP rate limit), `border_hop = 21.5 ms`, `anchor = 22.4 ms` -> verdict MUST be `DiagnosisVerdict::Healthy` (Review Focus #2).
- `test_external_isp_route_shift_detected_when_downstream_jumps_and_pc_quiet`: baseline anchor `24.0 ms`, `gateway = 1.8 ms`, `border_hop = 112.0 ms`, `anchor = 115.0 ms` stably for >=3 ticks, all PC process bandwidth `< 20 KB/s` -> verdict is `DiagnosisVerdict::ExternalIspRouteShift`.
- `test_local_process_congestion_identifies_offender_and_respects_safelist`: `anchor = 145.0 ms`, `gateway = 48.0 ms`, `Discord.exe` sending `80 KB/s` and `OneDrive.exe` sending `1.8 MB/s` -> `LocalProcessCongestion` lists `OneDrive.exe`, ignores `Discord.exe`.
- `test_local_bufferbloat_flagged_when_gateway_jumps_with_quiet_pc`: `gateway = 95.0 ms`, `anchor = 130.0 ms`, all local PC processes `< 15 KB/s` -> `DiagnosisVerdict::LocalBufferbloatOrWifi`.
- `test_remediation_eval_triggers_unknown_recurring_issue_when_spike_persists`: local fix applied, followed by 5s–10s evaluation window where `anchor` stays `> 2x` baseline with no identified process hog -> `RemediationOutcome::PersistsNeedsEscalation` and verdict transitions to `UnknownRecurringIssue`.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test --lib analyzer::tests`
Expected: FAIL (`analyzer` module not defined).

- [ ] **Step 3: Implement `src/analyzer.rs`**

Implement sliding baseline calculation (median of first stable samples), spike detection threshold (`rtt > baseline * 1.6 + 20.0` or `lost`), downstream propagation verification (`isp_hop2` fault requires `border_hop` or `anchor` degradation), local vs home-LAN bufferbloat separation, adapter audit flags (`power_saving_enabled == Some(true)` or 2.4 GHz Wi-Fi weak signal `< 60%`), and 5–10s post-fix evaluation timer.

- [ ] **Step 4: Run tests to verify pass**

Run: `cargo test --lib analyzer::tests`
Expected: `PASS` (5 passed; 0 failed).

- [ ] **Step 5: Commit**

```bash
git add src/lib.rs src/analyzer.rs
git commit -m "feat: implement 4-step latency analyzer and downstream-propagation logic"
```

---

### Task 4: Windows Native Adapters (`src/win/*`)

**Files:**
- Create: `src/win/mod.rs`
- Create: `src/win/process.rs`
- Create: `src/win/probe.rs`
- Create: `src/win/adapter.rs`
- Create: `src/win/etw.rs`
- Create: `src/win/remediate.rs`
- Create: `src/win/privilege.rs`
- Modify: `src/lib.rs`

**Interfaces:**
- Consumes: `SystemSnapshot`, `ServiceBackup`, `DnsBackup`, `SuspendedProcessRecord` (`src/snapshot.rs`), `AdapterAudit`, `ProbeSample`, `ProcessBandwidth` (`src/analyzer.rs`)
- Produces:
  - `pub struct LiveProcessInfo { pub pid: u32, pub creation_time_100ns: u64, pub name: String, pub exe_path: Option<String> }`
  - `pub struct RemoteEndpoint { pub pid: u32, pub proto: TransportProto, pub remote_ip: IpAddr, pub remote_port: u16 }`
  - Traits in `src/win/mod.rs`:
    - `ProcessEnumerator`: `list_processes(&self) -> io::Result<Vec<LiveProcessInfo>>`
    - `NetworkProber`: `discover_tcp_endpoints(&self, pid: u32) -> io::Result<Vec<RemoteEndpoint>>`, `best_interface_for(&self, dest: IpAddr) -> io::Result<u32>`, `bounded_traceroute(&self, dest: IpAddr, max_ttl: u8) -> io::Result<Vec<(u8, Option<IpAddr>, Option<f32>)>>`, `ping_once(&self, dest: IpAddr, timeout_ms: u32) -> io::Result<Option<f32>>`
    - `AdapterAuditor`: `audit_active_adapter(&self, if_index: u32) -> io::Result<AdapterAudit>`, `benchmark_dns(&self, candidates: &[IpAddr]) -> Vec<(IpAddr, Option<f32>)>`
    - `EtwTrafficSource`: `start(&mut self) -> Result<(), EtwError>`, `snapshot_and_reset_rates(&mut self) -> Vec<ProcessBandwidth>`, `recent_udp_endpoints(&self, pid: u32) -> Vec<RemoteEndpoint>`
    - `SystemMutator`: `apply_active_qos(&self, game_exe: &str, throttle_exes: &[String]) -> Result<Vec<String>, WinMutateError>`, `clear_active_qos(&self, policy_names: &[String]) -> Result<(), WinMutateError>`, `pause_update_services(&self) -> Result<Vec<ServiceBackup>, WinMutateError>`, `restore_services(&self, backups: &[ServiceBackup]) -> Result<(), WinMutateError>`, `lower_process_priority(&self, pid: u32) -> Result<(), WinMutateError>`, `suspend_process(&self, pid: u32, creation_time_100ns: u64, name: &str) -> Result<SuspendedProcessRecord, WinMutateError>`, `resume_process(&self, rec: &SuspendedProcessRecord) -> Result<(), WinMutateError>`, `set_adapter_power_saving(&self, if_luid: &str, disable: bool) -> Result<Option<(String, String)>, WinMutateError>`, `set_adapter_dns(&self, if_luid: &str, dns_servers: &[IpAddr]) -> Result<DnsBackup, WinMutateError>`, `restore_adapter_dns(&self, backup: &DnsBackup) -> Result<(), WinMutateError>`
    - `PrivilegeManager`: `is_elevated(&self) -> bool`, `install_autostart_task(&self, exe_path: &Path) -> Result<(), WinMutateError>`, `remove_autostart_task(&self) -> Result<(), WinMutateError>`, `is_autostart_installed(&self) -> bool`, `dpapi_encrypt(&self, plain: &str) -> Result<String, WinMutateError>`, `dpapi_decrypt(&self, b64: &str) -> Result<String, WinMutateError>`

- [ ] **Step 1: Write failing tests for safe Windows primitives & parsers**

Add tests across `src/win/`:
- `process::tests::test_passive_process_enum_finds_current_pid`: calls `WinProcessEnumerator.list_processes()` and verifies `std::process::id()` is found with non-zero `creation_time_100ns` and zero handles opened to other games.
- `probe::tests::test_icmp_ping_loopback_and_best_interface`: calls `ping_once("127.0.0.1".parse().unwrap(), 1000)` -> asserts `Ok(Some(rtt))` where `rtt < 100.0`; calls `best_interface_for("1.1.1.1".parse().unwrap())` -> asserts `Ok(idx)`.
- `etw::tests::test_etw_ipv4_udp_event_parser_decodes_pid_and_remote_addr`: unit tests binary ETW `Microsoft-Windows-Kernel-Network` UDP event payload parser with synthetic bytes -> asserts extracted `RemoteEndpoint` and byte counter delta.
- `privilege::tests::test_dpapi_encrypt_decrypt_roundtrip`: encrypts `"test-api-key-123"` via `CryptProtectData` and decrypts via `CryptUnprotectData` -> asserts equality and non-plaintext ciphertext.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test --lib win::`
Expected: FAIL (`win` module not defined).

- [ ] **Step 3: Implement `src/win/*`**

- `process.rs`: `NtQuerySystemInformation(SystemProcessInformation)` buffer walker; `SetPriorityClass` + `NtSetInformationProcess(ProcessIoPriority = IoPriorityHintVeryLow)`; `NtSuspendProcess` / `NtResumeProcess` checking `GetProcessTimes` (`creation_time_100ns`) before calling.
- `probe.rs`: `IcmpSendEcho2` (user-mode IP Helper), `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)`, `GetBestInterfaceEx`, bounded-TTL hop sweep (TTL 1..=8).
- `adapter.rs`: `GetAdaptersAddresses`, `WlanOpenHandle`/`WlanEnumInterfaces`/`WlanQueryInterface` (band/RSSI/roaming), PowerShell-free WMI/Registry adapter power-saving read/toggle, UDP/TCP DNS latency check (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`).
- `etw.rs`: `StartTraceW` + `EnableTraceEx2` on `Microsoft-Windows-Kernel-Network` (`{7dd42a49-5329-4832-8dfd-43d979153a88}`) in a dedicated background reader thread (`ProcessTrace`), mapping `PID -> RemoteEndpoint` and accumulating rx/tx byte counters; returns graceful `EtwError::AccessDenied` if unprivileged.
- `remediate.rs`: WMI COM call to `root\StandardCimv2` `MSFT_NetQosPolicySettingData` with `PolicyStore = "ActiveStore"` and `NetworkProfile = 7` (All), plus `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\QoS\Do not use NLA` backup/set; `OpenSCManagerW` + `ControlService(SERVICE_CONTROL_PAUSE)`/`StartServiceW` for `DoSvc`, `UsoSvc`, `BITS`, `wuauserv`.
- `privilege.rs`: `GetTokenInformation(TokenElevation)`, Windows Task Scheduler COM `ITaskService` (`TASK_RUNLEVEL_HIGHEST`) registration for silent logon auto-start, DPAPI `CryptProtectData`/`CryptUnprotectData`.

- [ ] **Step 4: Run tests to verify pass**

Run: `cargo test --lib win::`
Expected: `PASS` on all unit & safe loopback/DPAPI tests.

- [ ] **Step 5: Commit**

```bash
git add src/lib.rs src/win/
git commit -m "feat: implement Windows native network, ETW, QoS ActiveStore, and DPAPI adapters"
```

---

### Task 5: Orchestrator Engine & Integration State-Machine Tests (`src/engine.rs`, `tests/integration_engine.rs`)

**Files:**
- Create: `src/engine.rs`
- Create: `tests/integration_engine.rs`
- Modify: `src/lib.rs`

**Interfaces:**
- Consumes: `AppConfig` (`src/config.rs`), `DataPaths`/`SystemSnapshot`/`plan_crash_recovery` (`src/storage.rs`, `src/snapshot.rs`), `AnalyzerStateMachine` (`src/analyzer.rs`), all traits in `src/win/mod.rs`, `sanitize_diagnostic_bundle` (`src/pii.rs`)
- Produces:
  - `pub enum EngineMode { FullAdmin, LimitedUserMode }`
  - `pub enum TrayIndicator { IdleGray, GuardingGreen, MitigatedYellow, ExternalOrActionRed }`
  - `pub struct TimelinePoint { pub timestamp_ms: u64, pub anchor_rtt_ms: Option<f32>, pub gateway_rtt_ms: Option<f32>, pub jitter_ms: f32, pub loss_pct: f32, pub event_note: Option<String> }`
  - `pub struct SessionReport { pub session_id: String, pub game_name: String, pub started_at_epoch_s: u64, pub ended_at_epoch_s: Option<u64>, pub timeline: Vec<TimelinePoint>, pub actions_taken: Vec<String>, pub external_fault_detected: bool, pub rollback_verified: bool, pub unknown_issue_ticket: Option<UnknownIssueTicket>, pub latest_bundle: Option<SanitizedBundle> }`
  - `pub struct EngineStatusSnapshot { pub mode: EngineMode, pub tray: TrayIndicator, pub active_game: Option<String>, pub current_ping_ms: Option<f32>, pub current_jitter_ms: f32, pub current_loss_pct: f32, pub rollback_clean: bool, pub latest_report: Option<SessionReport> }`
  - `pub struct DpingEngine<P, N, A, E, M, U>` with `startup_recover()`, `poll_tick()`, `shutdown_rollback()`, `status_snapshot()`, `update_config(cfg: AppConfig)`

- [ ] **Step 1: Write failing integration tests in `tests/integration_engine.rs`**

Write 4 deterministic tests using mock implementations of `ProcessEnumerator`, `NetworkProber`, `AdapterAuditor`, `EtwTrafficSource`, `SystemMutator`, and `PrivilegeManager`:
1. `test_engine_full_lifecycle_mitigates_local_spike_and_rolls_back`: launches `VALORANT-Win64-Shipping.exe` -> verifies `snapshot.json` written -> injects spike with `OneDrive.exe` (opt-in) eating `2 MB/s` -> verifies `pause_update_services`, `apply_active_qos`, and `suspend_process(OneDrive.exe)` called + `TrayIndicator::MitigatedYellow` -> ping returns to baseline -> Valorant exits -> verifies `resume_process`, `clear_active_qos`, `restore_services`, and `rollback_verified == true`.
2. `test_engine_never_suspends_safelist_or_active_launcher`: runs `cs2.exe` (`owned_by_launcher: Some("steam.exe")`) with `steam.exe` mistakenly in `auto_suspend_opt_in` + `Discord.exe` sending traffic -> asserts `suspend_process` is NEVER called on `steam.exe` or `Discord.exe` (Review Focus #3).
3. `test_engine_external_isp_route_shift_makes_zero_local_mutations`: baseline `24 ms` jumps to `120 ms` at border hop & anchor with `<10 KB/s` PC bandwidth -> asserts `TrayIndicator::ExternalOrActionRed`, `external_fault_detected == true`, and zero QoS/service/suspend mutations.
4. `test_engine_limited_mode_skips_etw_and_system_mutations`: `PrivilegeManager.is_elevated() == false` -> asserts `EngineMode::LimitedUserMode`, `EtwTrafficSource.start()` not failed-crashed, and zero `SystemMutator` calls (Review Focus #5).

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test --test integration_engine`
Expected: FAIL (`engine` module not defined).

- [ ] **Step 3: Implement `src/engine.rs`**

Connect `startup_recover` (loads `snapshot.json`, runs `plan_crash_recovery`, executes safe resumes/restores, clears snapshot), Pre-Game setup (discovers game endpoint via ETW/TCP, finds best interface, runs initial bounded-TTL traceroute + adapter audit), Live tick loop (probes gateway/ISP/border/anchor, reads ETW bandwidth, runs `AnalyzerStateMachine`, applies safe remediations atomically updating `snapshot.json` first, builds `UnknownIssueTicket` when `PersistsNeedsEscalation`), and Post-Game rollback + JSONL session persistence.

- [ ] **Step 4: Run tests to verify pass**

Run: `cargo test --test integration_engine`
Expected: `PASS` (4 passed; 0 failed).

- [ ] **Step 5: Commit**

```bash
git add src/lib.rs src/engine.rs tests/integration_engine.rs
git commit -m "feat: implement DPing orchestrator engine and crash-safe rollback integration tests"
```

---

### Task 6: Named Pipe IPC & WinHTTP Integrations (`src/ipc.rs`, `src/integrations.rs`)

**Files:**
- Create: `src/ipc.rs`
- Create: `src/integrations.rs`
- Modify: `src/lib.rs`

**Interfaces:**
- Consumes: `AppConfig`, `EngineStatusSnapshot`, `SanitizedBundle`, `UnknownIssueTicket`
- Produces:
  - `src/ipc.rs`: `pub const DPING_PIPE_NAME: &str = r"\\.\pipe\DPingDaemon";`, `pub enum IpcRequest { GetStatus, UpdateConfig(AppConfig), SubmitAdminTicket, RequestAiConsult { prompt_note: Option<String> }, ToggleAutostart(bool), ShutdownDaemon }`, `pub enum IpcResponse { Status(EngineStatusSnapshot), ConfigUpdated, AiReply(String), TicketSubmitted, AutostartUpdated(bool), Error(String), Ack }`, `start_pipe_server(...)`, `send_pipe_request(pipe_name: &str, req: &IpcRequest) -> Result<IpcResponse, IpcError>`
  - `src/integrations.rs`: `format_copyable_ai_prompt(bundle: &SanitizedBundle) -> String`, `consult_ai_readonly(cfg: &AiConfig, api_key: &str, bundle: &SanitizedBundle, user_note: Option<&str>) -> Result<String, IntegrationError>`, `submit_admin_ticket(endpoint_url: &str, ticket: &UnknownIssueTicket) -> Result<(), IntegrationError>`, `check_latest_release(endpoint_or_repo: &str, current_version: &str) -> Result<Option<ReleaseInfo>, IntegrationError>`, `is_newer_semver(current: &str, latest: &str) -> bool`

- [ ] **Step 1: Write failing tests for IPC & HTTP integrations**

Add tests in `src/ipc.rs` and `src/integrations.rs`:
- `ipc::tests::test_named_pipe_roundtrip_status_and_shutdown`: starts pipe server on unique test pipe name `\\.\pipe\DPingTest_<pid>`, sends `IpcRequest::GetStatus` and `IpcRequest::ShutdownDaemon`, asserts typed `IpcResponse::Status` and clean shutdown.
- `integrations::tests::test_copyable_ai_prompt_is_indonesian_and_pii_free`: feeds a `SanitizedBundle` produced from `RawDiagnosticContext` containing `203.0.113.45`, `DESKTOP-TEST99`, `Rumah_5G`, and `C:\Users\Andi\Games\Game.exe`; asserts returned prompt contains `"Ringkasan Diagnosa DPing"`, `"Arah Trafik"`, `"Aplikasi Jaringan"`, and asserts `!prompt.contains("203.0.113.45") && !prompt.contains("DESKTOP-TEST99") && !prompt.contains("Rumah_5G") && !prompt.contains("Andi")`.
- `integrations::tests::test_submit_admin_ticket_and_release_check_against_local_tcp_mock`: binds `127.0.0.1:0`, serves mock HTTP JSON for admin ticket POST (200 OK & 429 rate-limit error path) and GitHub Releases JSON (`tag_name: "v0.2.0"` vs `"0.1.0"`), asserts `submit_admin_ticket` POSTs valid JSON and `check_latest_release` returns `Some(ReleaseInfo { version: "0.2.0", .. })`.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test --lib ipc::tests integrations::tests`
Expected: FAIL (`ipc` and `integrations` not defined).

- [ ] **Step 3: Implement `src/ipc.rs` and `src/integrations.rs`**

- `ipc.rs`: Length-prefixed or newline-delimited JSON messages over Windows Named Pipes (`CreateNamedPipeW`, `ConnectNamedPipe`, `CreateFileW`) restricting pipe DACL to current user/admin.
- `integrations.rs`: Pure Win32 **WinHTTP** (`WinHttpOpen`, `WinHttpConnect`, `WinHttpOpenRequest`, `WinHttpSendRequest`, `WinHttpReceiveResponse`, `WinHttpReadData`) supporting both `http://` (for local unit tests) and `https://` via Windows Schannel without any TLS crate; formats read-only AI prompt for OpenAI-compatible & Gemini REST APIs; builds GitHub Releases `https://api.github.com/repos/<owner>/<repo>/releases/latest` version check.

- [ ] **Step 4: Run tests to verify pass**

Run: `cargo test --lib ipc::tests integrations::tests`
Expected: `PASS`.

- [ ] **Step 5: Commit**

```bash
git add src/lib.rs src/ipc.rs src/integrations.rs
git commit -m "feat: add Named Pipe IPC and WinHTTP AI/admin/release integrations"
```

---

### Task 7: Dual-Mode Binary (`dping.exe` Tray Daemon & `dping.exe --ui` Lazy UI) (`src/main.rs`, `src/tray.rs`, `src/ui/*`)

**Files:**
- Create: `src/tray.rs`
- Create: `src/ui/mod.rs`
- Create: `src/ui/dashboard.rs`
- Create: `src/ui/diagnostics.rs`
- Create: `src/ui/settings.rs`
- Create: `src/main.rs`
- Modify: `src/lib.rs`

**Interfaces:**
- Consumes: `DpingEngine`, `EngineStatusSnapshot`, `TrayIndicator`, `IpcRequest`, `IpcResponse`, `format_copyable_ai_prompt`, `WinProcessEnumerator`, etc.
- Produces:
  - `pub enum LaunchMode { TrayDaemon, UiWindow }`
  - `pub fn parse_launch_mode(args: &[String]) -> LaunchMode`
  - `tray::run_tray_daemon(data_paths: DataPaths) -> Result<(), Box<dyn Error>>` (Win32 message pump + `tray-icon` + engine loop + single-instance mutex + spawns `current_exe() --ui` on menu/click)
  - `ui::run_ui_window(data_paths: DataPaths) -> Result<(), Box<dyn Error>>` (`eframe` native window polling `DPING_PIPE_NAME`, `egui_plot` ping/jitter/loss graph, 4-step inspection, Copyable AI Bundle button, DPAPI AI consultation, Settings + Admin JSON preview, exits cleanly on window close).

- [ ] **Step 1: Write failing tests for launch mode parsing & UI view-model formatting**

Add concrete tests in `src/main.rs`, `src/tray.rs`, and `src/ui/mod.rs`:
- `main::tests::test_parse_launch_mode_routes_ui_flag`: asserts `parse_launch_mode(&["dping.exe".into()]) == LaunchMode::TrayDaemon` and `parse_launch_mode(&["dping.exe".into(), "--ui".into()]) == LaunchMode::UiWindow`.
- `tray::tests::test_tray_indicator_icon_rgba_and_tooltip_indonesian`: generates RGBA bytes for `IdleGray`, `GuardingGreen`, `MitigatedYellow`, and `ExternalOrActionRed`; asserts buffers are `32 * 32 * 4` bytes, each state produces a distinct primary RGB value, and `tray_tooltip(TrayIndicator::ExternalOrActionRed)` contains `"Gangguan rute ISP"`.
- `ui::tests::test_dashboard_status_copy_shows_limited_mode_banner_and_rollback_badge`: calls `format_status_badges(&EngineStatusSnapshot { mode: EngineMode::LimitedUserMode, rollback_clean: true, .. })`; asserts banner includes `"Mode Terbatas"` and rollback badge includes `"Semua setelan kembali normal"`.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test parse_launch_mode tray::tests ui::tests`
Expected: FAIL.

- [ ] **Step 3: Implement `src/tray.rs`, `src/ui/*`, and `src/main.rs`**

- `tray.rs`: Generates 16x16/32x32 RGBA status dot icons in memory (zero external icon assets required), mounts `tray-icon` menu (`Buka Dasbor DPing`, `Status: ...`, `Salin Paket Diagnosa`, `Keluar`), enforces single-instance Windows Mutex (`Local\DPingDaemonMutex`), runs engine poll loop on worker thread (`500ms–1000ms` cadence), spawns `std::env::current_exe()` with `--ui` when clicked (bringing existing `--ui` window forward if already open), and triggers `shutdown_rollback()` cleanly on `Quit` or `WM_QUERYENDSESSION`/`WM_ENDSESSION`.
- `ui/`: Clean Indonesian interface split into 3 tabs (`Dasbor & Grafik`, `Detail 4-Langkah & AI`, `Pengaturan & Log Admin`):
  - `dashboard.rs`: Live Ping/Jitter/Loss metrics, `egui_plot` timeline with spike event markers, Mode Terbatas warning + 1-click elevate CTA if unprivileged, rollback confirmation pill.
  - `diagnostics.rs`: Active game endpoint hops, per-process tx/rx table, adapter/Wi-Fi audit card, "Salin Paket Diagnosa" clipboard button + optional DPAPI AI key read-only query viewer.
  - `settings.rs`: Custom game `.exe` editor, strict safelist viewer/editor, opt-in auto-suspend list (`OneDrive.exe`, etc., warning for Steam/Epic), "Auto-Start 1x Izin Admin" toggle, DPAPI AI key & provider inputs, Admin telemetry opt-in toggle + full sanitized JSON preview + "Kirim ke Admin" button + "Cek Versi Terbaru" button.
- `main.rs`: Uses `#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]` so no console window flashes during gaming; dispatches `LaunchMode::TrayDaemon` vs `LaunchMode::UiWindow`.

- [ ] **Step 4: Run full test suite & release build on `D:\`**

Run: `cargo test && cargo build --release`
Expected: All unit + integration tests PASS (`0 failed`), and `D:\Project\DPing\target\release\dping.exe` builds cleanly with zero errors.

- [ ] **Step 5: Verify daemon + `--ui` process launch manually & inspect resource footprint**

Run a quick smoke launch test (`Start-Process "D:\Project\DPing\target\release\dping.exe" -ArgumentList "--ui"` or inspect processes, verify window launches cleanly and closes cleanly without leaving leftover mutations or writing files to `C:\`).

- [ ] **Step 6: Commit**

```bash
git add src/main.rs src/tray.rs src/ui/ src/lib.rs
git commit -m "feat: add dual-mode silent tray daemon and lazy egui diagnostics UI"
```

---

## Self-Review Checklist (Executed Before Handoff)

- **Spec coverage:** Every section of `docs/superpowers/specs/2026-12-16-dping-design.md` (1B auto-suspend, 2A 1x UAC Scheduled Task + Limited fallback, 1-binary 2-mode process split, ETW UDP + downstream propagation, ActiveStore QoS + `DoSvc`/`UsoSvc`/`BITS`/`wuauserv`, atomic snapshot + `PID+creation_time`, PII scrubbing, copyable AI + BYO key DPAPI, proxy admin endpoint, GitHub release check, `D:\`-only toolchain) maps directly to Tasks 1–7.
- **Zero C-toolchain compliance:** Cargo stack uses `windows` (Win32/WDK/WinHTTP/Schannel), `serde`, `serde_json`, `tray-icon`, `eframe`, `egui_plot` — Task 1 Step 6 explicitly asserts `Cargo.lock` contains none of `openssl-sys`, `bindgen`, `libsqlite3-sys`, `aws-lc-rs`.
- **Type consistency:** `AppConfig`, `GameEntry`, `SystemSnapshot`, `RecoveryPlan`, `SanitizedBundle`, `DiagnosisVerdict`, `EngineStatusSnapshot`, `IpcRequest`/`IpcResponse`, and `LaunchMode` match identically across task Interfaces blocks.
- **Review Focus tests pinned:** All 5 failure modes in `## Review Focus` are directly verified by named failing->passing tests inside Tasks 1, 2, 3, 5, and 6.
