# DPing v0.2 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver DPing v0.2 with LightSpeed-inspired safe diagnostics, an anti-AI-slop `egui` redesign guided by `gpui-kit` Design Guides, Program Files shared data handling + auto-daemon interactive launch, WiX v5 `.msi` + portable `.exe` GitHub Actions release pipeline, and a live `v0.2.0` release on `Diimsx/DPing`.

**Architecture:** Keep DPing's pure-Rust single-binary (`dping.exe`) two-process architecture (silent Win32 tray daemon + lazy `eframe`/`egui` UI over Named Pipe `\\.\pipe\DPingDaemon`). Extend core modules minimally with backward-compatible `#[serde(default)]` fields, centralize all visual tokens in `src/ui/theme.rs`, split the UI into 4 awam-friendly tabs (`Beranda`, `Cek Koneksi`, `Game & Aplikasi`, `Detail & Pengaturan`), and ship WiX v5 `.msi` + portable `.exe` + `SHA256SUMS.txt` via `.github/workflows/release.yml` on `windows-latest`.

**Tech Stack:** Rust 1.100 (edition 2024), `windows 0.101`, `eframe 0.38`, `egui_plot 0.39`, `tray-icon 0.28`, `serde`/`serde_json`, WiX v5 (`dotnet tool` in GitHub Actions).

**Spec:** `docs/superpowers/specs/2026-12-31-dping-v02-ux-lightspeed-release-design.md`

## Global Constraints

- Zero C/CMake/LLVM dependencies; keep `dping.exe` pure Rust and self-contained.
- Always set `RUSTUP_HOME=D:\Software\Rust\rustup`, `CARGO_HOME=D:\Software\Rust\cargo`, `TEMP=D:\temp`, `TMP=D:\temp`, and prepend `D:\Software\Rust\cargo\bin` to `Path` for every local Rust command.
- Do not install WiX, Inno Setup, or CMake onto local drive `C:\`.
- No kernel drivers (`WinDivert`, WFP), no DLL injection, no game packet interception, no mutation of Cloudflare WARP state, no auto-saturating bandwidth test.
- Preserve `strict_safelist`, anti-cheat protections (`vgc`/`vgk`, Riot Client, active game/launcher), and `snapshot.json` crash recovery invariants.
- Maintain full serde backward compatibility for `config.json`, `snapshot.json`, and `SessionReport` via `#[serde(default)]`.
- Zero emoji icons in UI; use geometric dots/indicators, 1px hairline borders, 4pt spacing grid, max 1 primary button per screen, calm plain Indonesian copy.
- Target version `0.2.0`, public repo `Diimsx/DPing`, MIT license.

## Review Focus

1. `is_under_program_files` must match directory boundaries (`C:\Program Files` and `C:\Program Files\DPing` match; `C:\Program Files Extra\DPing` must NOT match) and handle mixed case / trailing slashes.
2. `compute_latency_stats` must safely ignore `None`, `NaN`, infinite, and negative RTT values without panicking on empty or 1-element inputs.
3. `classify_bufferbloat` must handle exact thresholds (`29.9` → `Normal`, `30.0` → `Moderate`, `100.0` → `Moderate`, `100.1` → `Severe`) and negative deltas (`loaded < idle` → `Normal`, delta clamped to `0.0`).
4. `parse_warp_status_output` must handle `"Status update: Connecting"` vs `"Connected"`, `"Disconnecting"` vs `"Disconnected"` (order matters so `"disconnecting"` isn't matched as `"connected"`), and unknown/empty text.
5. `builtin_game_catalog` must have unique IDs, non-empty exe names, include the 3 default games (`valorant`, `cs2`, `dota2`), and toggling catalog games must never erase custom user entries or `strict_safelist`.

---

### Task 1: Program Files Shared Data Path & Interactive First-Launch

**Files:**
- Modify: `src/storage.rs`
- Modify: `src/ui/mod.rs`

**Interfaces:**
- Produces: `pub fn is_under_program_files(path: &Path, pf: Option<&Path>, pf_x86: Option<&Path>) -> bool` and `pub fn resolve_data_paths_with_env(portable_root: &Path, pf: Option<&Path>, pf_x86: Option<&Path>, local_appdata: Option<&Path>) -> DataPaths` in `src/storage.rs`.
- Produces: `ensure_daemon_running()` helper invoked at the start of `run_ui_window()` in `src/ui/mod.rs` (spawns detached sibling `dping.exe` with no args if `!is_daemon_running()`, waits briefly up to 800 ms for pipe readiness; leaves `DPingAutoStart` Scheduled Task unchanged).

- [ ] **Step 1: Write failing tests in `src/storage.rs`**
  Add `test_is_under_program_files_respects_boundaries_and_case` verifying:
  - `C:\Program Files\DPing` and `c:\program files (x86)\DPing\` return `true`.
  - `C:\Program Files Extra\DPing` and `D:\Project\DPing` return `false`.
  - `resolve_data_paths_with_env` returns `%LOCALAPPDATA%\DPing` even if portable dir exists when under `Program Files`.
- [ ] **Step 2: Run `cargo test storage::tests` and verify FAIL**
- [ ] **Step 3: Implement `is_under_program_files` and `resolve_data_paths_with_env` in `src/storage.rs`; wire `resolve_data_paths` to it**
- [ ] **Step 4: Add `ensure_daemon_running()` (hidden spawn of sibling `dping.exe` via `Command::new(exe)` with `CREATE_NO_WINDOW`) in `src/ui/mod.rs`, called inside `run_ui_window()`**
- [ ] **Step 5: Run `cargo test storage::tests` and verify PASS; commit**

### Task 2: Built-in 22-Game Catalog & Default Release Repo

**Files:**
- Modify: `src/config.rs`

**Interfaces:**
- Produces: `pub const DEFAULT_GITHUB_RELEASE_REPO: &str = "Diimsx/DPing";`
- Produces: `pub fn builtin_game_catalog() -> Vec<GameEntry>` (22 popular games with verified launcher/exe names; core 3 enabled by default, others `enabled: false` in catalog template).
- Updates `AppConfig::default().github_release_repo` to `DEFAULT_GITHUB_RELEASE_REPO.to_string()` with `#[serde(default = "default_release_repo")]` for backward compatibility.

- [ ] **Step 1: Write failing test `test_builtin_game_catalog_unique_and_complete` in `src/config.rs`**
  Asserts length >= 20, unique `id`, non-empty `display_name` & `exe_name`, contains `valorant`, `cs2`, `dota2`, `lol`, `apex`, `fortnite`, `roblox`, `minecraft`, `genshin`, `rust`, and default `github_release_repo == "Diimsx/DPing"`.
- [ ] **Step 2: Run `cargo test config::tests` and verify FAIL**
- [ ] **Step 3: Implement `DEFAULT_GITHUB_RELEASE_REPO`, `default_release_repo()`, and `builtin_game_catalog()` in `src/config.rs`**
- [ ] **Step 4: Run `cargo test config::tests` and verify PASS; commit**

### Task 3: Session Percentiles, Bufferbloat Grader & Passive WARP Detector

**Files:**
- Modify: `src/engine.rs`
- Modify: `src/win/adapter.rs`
- Modify: `src/ui/mod.rs` (update `EngineStatusSnapshot` test literals if needed — none if `latency_stats` lives on `SessionReport`)

**Interfaces:**
- Produces in `src/engine.rs`:
  - `pub struct LatencyStats { pub samples: usize, pub p50_ms: Option<f32>, pub p95_ms: Option<f32>, pub p99_ms: Option<f32> }`
  - `pub fn compute_latency_stats(timeline: &[TimelinePoint]) -> LatencyStats`
  - `#[serde(default)] pub latency_stats: LatencyStats` on `SessionReport`, populated in `ActiveSessionState::to_report`.
- Produces in `src/win/adapter.rs`:
  - `pub enum BufferbloatGrade { Normal, Moderate, Severe }`
  - `pub fn classify_bufferbloat(idle_p50_ms: f32, loaded_p50_ms: f32) -> (BufferbloatGrade, f32)` (returns grade and clamped non-negative `delta_ms`).
  - `pub fn measure_burst_p50(target: IpAddr, count: usize) -> Option<f32>` (uses `WinNetworkProber::ping_once` with 150 ms sleep between probes, returns median of valid replies).
  - `pub enum WarpState { NotInstalled, Connected, Connecting, Disconnected, Disconnecting, Unknown(String) }`
  - `pub fn parse_warp_status_output(output: &str) -> WarpState`
  - `pub fn detect_warp_status() -> WarpState` (checks standard Program Files paths for `warp-cli.exe`, runs `--no-paginate --no-ansi status` with `CREATE_NO_WINDOW`).

- [ ] **Step 1: Write failing tests in `src/engine.rs` and `src/win/adapter.rs`**
  - `test_compute_latency_stats_percentiles_and_invalid_values` (empty, None/NaN/negative, 1 sample, 100-sample distribution).
  - `test_classify_bufferbloat_boundaries_and_negative_delta` (`29.9`, `30.0`, `100.0`, `100.1`, `loaded < idle`).
  - `test_parse_warp_status_output_order_and_cases` (`Disconnecting`, `Disconnected`, `Connecting`, `Connected`, unknown/empty).
- [ ] **Step 2: Run targeted tests and verify FAIL**
- [ ] **Step 3: Implement `LatencyStats` + `compute_latency_stats` in `src/engine.rs`, and Bufferbloat + WARP helpers in `src/win/adapter.rs`**
- [ ] **Step 4: Run `cargo test engine::tests::test_compute_latency_stats adapter::tests` and verify PASS; commit**

### Task 4: Design System Theme & Complete Anti-AI-Slop `egui` Redesign

**Files:**
- Create: `src/ui/theme.rs`
- Create: `src/ui/checks.rs`
- Create: `src/ui/games.rs`
- Modify: `src/ui/mod.rs`
- Modify: `src/ui/dashboard.rs`
- Modify: `src/ui/settings.rs`
- Delete: `src/ui/diagnostics.rs` (functionality split cleanly into `checks.rs` and `settings.rs`)

**Interfaces:**
- `src/ui/theme.rs`: palette tokens (`BG`, `SURFACE`, `SURFACE_RAISED`, `BORDER`, `TEXT`, `TEXT_MUTED`, `ACCENT`, `OK`, `WARN`, `BAD`, `INFO`), 4pt spacing constants (`SP_XS..SP_2XL`), 6-step type scale (`FS_CAPTION..FS_DISPLAY`), `apply_theme(ctx: &egui::Context)`, `card_frame()`, `callout_frame(accent: Color32)`, `status_pill(ui, color, text)`, `metric_cell(ui, label, value, sub)`, `primary_button(ui, text)`, `secondary_button(ui, text)`, `section_header(ui, title, subtitle)`. Zero emojis.
- `src/ui/mod.rs`: 4-tab shell (`Beranda`, `Cek Koneksi`, `Game & Aplikasi`, `Detail & Pengaturan`), fixed top & bottom bars with 1px hairline border, single scrolling body, background runners for DNS benchmark, Bufferbloat idle/loaded bursts, and read-only WARP status probe. Also updates `format_status_badges` test assertions cleanly.
- `src/ui/dashboard.rs`: Limited-mode banner, Hero Status Card (giant plain verdict + semantic pill), 3-node path strip (`PC → Router → Server Game`), 4 equal metric cards (`Game`, `Ping Server` + `p50 / p95`, `Jitter`, `Packet Loss`), themed `egui_plot` timeline with `Reset Zoom`, contextual VPN/advice panel (`Matikan Semua VPN/Tunnel` / `Nyalakan Kembali VPN/Tunnel (N)`), Session Summary (`p50 / p95 / p99`).
- `src/ui/checks.rs`: DNS benchmark ranked list with visual latency bar, guided Bufferbloat check (Step 1 Idle → Step 2 Beban → grade & SQM/CAKE tip), read-only Cloudflare WARP status card, 3-row honest troubleshooting table.
- `src/ui/games.rs`: Search filter + 22-game catalog checkboxes (merged with `config.games` without overwriting custom games), collapsible manual game form, `Safelist Ketat` & `Aplikasi Boleh Dijeda` chips, single primary `Simpan Pengaturan` button.
- `src/ui/settings.rs`: Auto-start & Wi-Fi AutoConfig toggles, Technical Session Details (traceroute hop grid, per-app ETW bandwidth grid, sanitized target probe), AI consult (copyable sanitized prompt + read-only API consult + DPAPI key config), Admin webhook ticket, GitHub Release update checker.

- [ ] **Step 1: Create `src/ui/theme.rs`, `src/ui/checks.rs`, `src/ui/games.rs` and refactor `src/ui/dashboard.rs`, `src/ui/settings.rs`, `src/ui/mod.rs`; remove `src/ui/diagnostics.rs`**
  Include pure unit test `test_merge_catalog_preserves_custom_and_toggles_cleanly` in `src/ui/games.rs` and `test_build_path_strip_reflects_gateway_and_anchor_health` in `src/ui/dashboard.rs`.
- [ ] **Step 2: Run full `cargo test` and verify 0 failures and 0 warnings**
- [ ] **Step 3: Commit UI redesign**

### Task 5: Packaging (`v0.2.0`), License, README & GitHub Actions WiX v5 Release

**Files:**
- Modify: `Cargo.toml` (version `0.1.0` → `0.2.0`)
- Create: `LICENSE` (MIT, Copyright 2026 Diimsx)
- Create: `README.md` (clear Indonesian overview, anti-cheat safety, honest scope, installer `.msi` vs portable `.exe`, SmartScreen note, build from source)
- Create: `packaging/wix/dping.wxs` (WiX v5 XML, stable `UpgradeCode`, `MajorUpgrade`, `ProgramFiles64Folder\DPing\dping.exe`, Start Menu shortcut targeting `dping.exe --ui`, clean uninstall)
- Create: `.github/workflows/release.yml` (runs on `v*` tags & `workflow_dispatch` on `windows-latest`: `cargo test`, `cargo build --release`, installs WiX v5 via `dotnet tool install --global wix --version 5.*`, builds `DPing-${TAG}-x64.msi`, copies `dping-${TAG}-windows-x64-portable.exe`, writes `SHA256SUMS.txt`, creates GitHub Release with Indonesian release notes)

- [ ] **Step 1: Update `Cargo.toml` and write `LICENSE`, `README.md`, `packaging/wix/dping.wxs`, and `.github/workflows/release.yml`**
- [ ] **Step 2: Verify YAML & WiX XML parse cleanly via PowerShell (`[xml]` check on `dping.wxs`) and run `cargo test` + `cargo build --release`**
- [ ] **Step 3: Commit packaging & docs**

### Task 6: Create `Diimsx/DPing` Repo, Push, Tag `v0.2.0` & Verify Live Release

- [ ] **Step 1: Verify `git status` is clean and no running `dping.exe` locks target**
- [ ] **Step 2: Create public GitHub repo `Diimsx/DPing` and push `main` (`gh repo create Diimsx/DPing --public --source . --remote origin --push`)**
- [ ] **Step 3: Tag `v0.2.0` and push tag (`git tag -a v0.2.0 -m "DPing v0.2.0" && git push origin v0.2.0`)**
- [ ] **Step 4: Watch `.github/workflows/release.yml` run to completion (`gh run watch`), verify release assets (`DPing-v0.2.0-x64.msi`, `dping-v0.2.0-windows-x64-portable.exe`, `SHA256SUMS.txt`) via `gh release view v0.2.0`, fix workflow if anything fails in CI**
