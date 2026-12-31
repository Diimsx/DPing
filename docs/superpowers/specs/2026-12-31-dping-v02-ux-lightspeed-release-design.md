# DPing v0.2 — LightSpeed-Inspired Diagnostics, Anti-AI-Slop GUI Redesign, and Windows Installer Release

**Date:** 2026-12-31
**Status:** Ready for final approval (incorporates builder check & user decisions)
**Target version:** `0.2.0`
**Repository:** `https://github.com/Diimsx/DPing` (public — to be created on push)

## Intent & Why

DPing already runs as a safe, zero-driver Windows gaming latency daemon (`dping.exe`) with ETW UDP flow tracking, Wi-Fi AutoConfig pause/rollback, generic VPN/tunnel detection, 1-click VPN/tunnel disable/restore, DNS benchmarking, and `snapshot.json` crash recovery.

However, three gaps keep it from feeling ready for everyday (non-technical / *awam*) gamers to download and use:

1. **Diagnostics & guidance feel technical:** Users need a direct, honest verdict (*PC vs Wi-Fi/Router vs ISP*), session percentiles (`p50/p95/p99`), a safe bufferbloat check, passive Cloudflare WARP awareness, and a built-in catalog of popular games so they do not have to type `.exe` names manually.
2. **Stock `egui` visuals feel unfinished:** Default `egui` spacing, unstyled widgets, heavy filled warning boxes, and technical jargon on the main screen hurt readability and trust.
3. **Distribution is not release-ready:** There is no GitHub remote, no README, no `.msi` installer, and no automated release pipeline. Also, `storage.rs` currently prefers `<exe_dir>\data` when writable, which would split data between an elevated daemon (writable under `Program Files`) and a non-elevated UI (falls back to `%LOCALAPPDATA%\DPing`).

## Goals

- **LightSpeed-inspired capabilities (100% original code; concepts only — LightSpeed is proprietary Non-Commercial):**
  - Plain-language status verdict and honest scope (*what DPing can and cannot fix*).
  - Session latency percentile stats (`p50`, `p95`, `p99`, sample count) derived from timeline samples.
  - Safe, user-guided **Bufferbloat check** (idle burst vs loaded burst comparison to Gateway and `1.1.1.1`, graded `<30 ms` Aman, `30–100 ms` Sedang, `>100 ms` Parah, with concise SQM/CAKE router advice).
  - Read-only **Cloudflare WARP status detection** (`Terhubung`, `Terputus`, `Tidak terpasang`) using `warp-cli --no-paginate --no-ansi status` at standard install paths, without mutating WARP state.
  - Built-in **catalog of 20+ popular games** (existing 3 enabled by default; additional titles toggleable in 1 click without typing `.exe`).
- **Complete `egui` GUI redesign (Option B):**
  - Apply `gpui-kit` Design Guides (clarity before personality, tokens before values, desktop hierarchy, visible interaction states, accessible color+text status, restrained single primary action per view) and LightSpeed `client-gui/DESIGN.md` structural discipline (scroll-body shell, 4pt spacing grid, 6-step type scale, 1px hairline borders, neutral dark surfaces, no emoji icons).
  - Organize into 4 awam-friendly tabs: **Beranda**, **Cek Koneksi**, **Game & Aplikasi**, **Detail & Pengaturan**.
  - Add a **3-node path strip** on **Beranda** (`PC → Router → Server Game`) showing live health and ms per segment.
- **Installer & GitHub Release pipeline:**
  - Fix `src/storage.rs` so executables installed under `Program Files` / `Program Files (x86)` always store `config.json`, `snapshot.json`, and `logs` in `%LOCALAPPDATA%\DPing`.
  - Add `packaging/wix/dping.wxs` (WiX v5 per-machine MSI installing to `Program Files\DPing\dping.exe`, Start Menu shortcut, clean upgrade/uninstall).
  - Add `.github/workflows/release.yml` to build & verify on `windows-latest`, produce `DPing-vX.Y.Z-x64.msi`, `dping-vX.Y.Z-windows-x64-portable.exe`, and `SHA256SUMS.txt`, and publish them to GitHub Releases on `v*` tags.
  - Add concise Indonesian/English-friendly `README.md` and `LICENSE` (MIT), bump version to `0.2.0`, push to `Diimsx/DPing`, tag `v0.2.0`, and confirm the release assets are published.

## Non-Goals

- No kernel drivers (`WinDivert`, WFP, NDIS filters), no packet interception, no UDP proxy/relay servers, and no DLL injection.
- No migration to the `gpui-kit` Rust runtime crate (Option B was explicitly chosen).
- No copying code, assets, fonts, or registry endpoints from LightSpeed.
- No auto-saturating bandwidth download test inside DPing (user runs their own download/speedtest during the guided "Loaded" step).
- No auto-connecting or auto-disconnecting Cloudflare WARP.
- No paid Authenticode code-signing certificate (README and release notes will transparently note Windows SmartScreen for unsigned open-source builds).
- No installing WiX, Inno Setup, or CMake onto local drive `C:\` (only ~2.9 GB free).

## Anti-Goals

- **AI-slop visuals:** neon gradients, glowing multi-layer cards, emoji icons as UI glyphs, multiple competing filled primary buttons, or raw jargon (`ETW`, `TTL`, `SCM`, JSON) dominating **Beranda**.
- **Silent safety regression:** relaxing `strict_safelist`, anti-cheat protections (`vgc`/`vgk`, Riot Client, active game/launcher), or `snapshot.json` rollback/crash-recovery invariants.
- **Breaking legacy state:** `config.json`, `snapshot.json`, and `SessionReport` JSON must remain backward compatible via `#[serde(default)]`.

## Constraints

- **Pure Rust + pre-generated `windows 0.101` bindings:** keep zero C/CMake dependencies and single self-contained `dping.exe` (~8–9 MB).
- **Local build environment:** all Rust commands must keep `RUSTUP_HOME=D:\Software\Rust\rustup`, `CARGO_HOME=D:\Software\Rust\cargo`, `TEMP=D:\temp`, `TMP=D:\temp`, and `D:\Software\Rust\cargo\bin` on `Path`.
- **Single-threaded engine ownership:** daemon keeps `DpingEngine` on one thread; UI communicates exclusively over Named Pipe `\\.\pipe\DPingDaemon` (with passive read-only tools like DNS benchmark, Bufferbloat probe, and WARP status run off the UI thread).
- **Platform:** Windows 10/11 x64 only.
- **GitHub account:** active `gh` account is `Diimsx`.

## Approaches Considered

### GUI Framework
1. **Option A — Migrate to `gpui-kit` (`1.2.0`) crate:** True Zed GPUI runtime and Lucide icons, but adds hundreds of crates, dual `windows` major versions (`0.62` + `0.101`), potential `cmake` requirement (not installed locally), larger compile time/binary size, and higher Windows build risk.
2. **Option B — Keep `eframe`/`egui` + full redesign using `gpui-kit` Design Guides & LightSpeed `DESIGN.md` tokens *(Selected by user)*:** Retains pure-Rust ~8–9 MB single binary, zero C toolchain risk, fast rebuilds, and clean calm visual quality with strict design tokens and awam-friendly UX.

### Installer Delivery
1. **Local Inno Setup / WiX installation:** Would download SDKs onto `C:\` (only ~2.9 GB free).
2. **GitHub Actions WiX v5 `.msi` + portable `.exe` + `SHA256SUMS.txt` *(Chosen)*:** Zero local `C:\` footprint, reproducible cloud builds on `windows-latest`, gives users both a real native `.msi` installer (Start Menu shortcut + Add/Remove Programs + upgrade path) and a zero-install portable `.exe`.

## Detailed Design

### 1. Storage Fix & Interactive First-Launch (`src/storage.rs`, `src/ui/mod.rs`)
- Add helper `is_under_program_files(path: &Path) -> bool` checking `%ProgramFiles%` and `%ProgramFiles(x86)%` prefixes (case-insensitive on Windows).
- In `resolve_data_paths(portable_root)`: if `is_under_program_files(portable_root)`, skip the portable write probe and always return `%LOCALAPPDATA%\DPing` (with `temp_dir` fallback if unset).
- Ensures an elevated daemon and non-elevated UI launched from `C:\Program Files\DPing\dping.exe` always share the same `config.json`, `snapshot.json`, and `logs`.
- Unit test verifies prefix matching with a pure `resolve_data_paths_with_env` helper.
- **First-launch interactive UX (User decision #1):**
  - When `dping.exe --ui` starts and `is_daemon_running()` is `false`, automatically spawn the sibling `dping.exe` (no args, detached background process) before polling IPC so **Beranda** connects right away.
  - If an elevated daemon (e.g., from `DPingAutoStart`) is already running, `--ui` simply connects to it without spawning a duplicate.
  - `DPingAutoStart` Scheduled Task keeps empty arguments `""`, so Windows logon remains silent in the system tray.
  - WiX Start Menu (and optional Desktop) shortcuts invoke `dping.exe --ui`.

### 2. Built-in Game Catalog (`src/config.rs`)
- Define `pub fn builtin_game_catalog() -> Vec<GameEntry>` with ~22–24 popular multiplayer games (Valorant, Counter-Strike 2, Dota 2, League of Legends, Apex Legends, Fortnite, PUBG: Battlegrounds, Overwatch 2, Rust, Rocket League, Rainbow Six Siege, Dead by Daylight, Hunt: Showdown, Genshin Impact, Roblox, Minecraft, Project Zomboid, World of Tanks, Bodycam, CS:GO Legacy, MapleStory, War Thunder).
- `AppConfig::default().games` remains the default-enabled core trio (`Valorant`, `Counter-Strike 2`, `Dota 2`) so existing behavior and tests stay unchanged.
- In **Game & Aplikasi**, users see the full built-in catalog merged with their configured games: toggling a catalog game ON adds it (with `enabled: true`) to `config.games`; toggling OFF disables it. Custom exe form is collapsed inside a quiet toggleable section.

### 3. LightSpeed-Inspired Diagnostics & Metrics
- **Session percentiles (`src/engine.rs`):**
  - Add `#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)] pub struct LatencyStats { pub samples: usize, pub p50_ms: Option<f32>, pub p95_ms: Option<f32>, pub p99_ms: Option<f32> }`.
  - Add `#[serde(default)] pub latency_stats: LatencyStats` to `SessionReport`, computed cleanly via sorted linear/nearest-rank percentile helper from valid `anchor_rtt_ms` timeline values (ignoring `None` / non-finite / negative values).
- **Safe Bufferbloat Probe (`src/win/adapter.rs` & `src/ui/diagnostics.rs`):**
  - Pure grade function `classify_bufferbloat(idle_p50_ms: f32, loaded_p50_ms: f32) -> BufferbloatGrade` (`Normal` `<30 ms`, `Moderate` `30–100 ms`, `Severe` `>100 ms`).
  - Passive burst runner `measure_burst_p50(target: IpAddr, count: usize)` using existing `WinNetworkProber::ping_once` (default 8 probes, 150 ms spacing, targeting active gateway or `1.1.1.1`).
  - UI workflow in **Cek Koneksi**:
    - Step 1 button: **Ukur Ping Santai** (captures baseline `idle_p50`).
    - Step 2 instruction + button: user opens a download/speedtest if desired, clicks **Ukur Ping Saat Beban** (captures `loaded_p50`).
    - Shows delta (`+X ms`), plain Indonesian verdict, and concise SQM/CAKE router advice when Moderate/Severe.
- **Read-Only Cloudflare WARP Detection (`src/win/adapter.rs`):**
  - `pub enum WarpState { NotInstalled, Connected, Connecting, Disconnected, Disconnecting, Unknown(String) }`.
  - Pure parser `parse_warp_status_output(output: &str) -> WarpState`.
  - `detect_warp_status() -> WarpState` checks standard Windows paths (`%ProgramFiles%\Cloudflare\Cloudflare WARP\warp-cli.exe` and x86 variant) and executes `--no-paginate --no-ansi status` with hidden window (`CREATE_NO_WINDOW`) only if the binary exists. Never mutates WARP state.
  - Shown as a calm informational row in **Cek Koneksi** with an honest note that WARP sometimes improves bad ISP peering and sometimes adds latency — test before relying on it.

### 4. Anti-AI-Slop GUI Redesign (`src/ui/`)
- **Central Theme Module (`src/ui/theme.rs`):**
  - Spacing constants (`SP_XS=4`, `SP_SM=8`, `SP_MD=12`, `SP_LG=16`, `SP_XL=24`, `SP_2XL=32`).
  - Type scale (`CAPTION=11`, `LABEL=12`, `BODY=13`, `EMPHASIS=15`, `HEADING=20`, `DISPLAY=28–32`).
  - Palette tokens (neutral dark surfaces, hairline 1px borders, 1 restrained accent, 3 semantic states):
    - `BG = #0D0F14` (window canvas)
    - `SURFACE = #14171F` (cards & top/bottom bars)
    - `SURFACE_RAISED = #1C202B` (hover / active control)
    - `BORDER = #262B38` (1px structural hairlines)
    - `TEXT = #ECEFF4` (primary)
    - `TEXT_MUTED = #8B93A7` (secondary metadata)
    - `ACCENT = #4C8BF5` (sole primary action & active indicator)
    - `OK = #22C55E`, `WARN = #EAB308`, `BAD = #EF4444`, `INFO = #60A5FA`
  - `apply_theme(ctx: &egui::Context)` configures `Visuals`, `Spacing`, button rounding (`6px`), card rounding (`8px`), stroke widths, scrollbar sizing, and selection tint globally — zero stock `egui` chrome leaking through.
  - Reusable minimal widgets: `card_frame()`, `status_pill(ui, color, label)`, `metric_cell(ui, label, value, sub)`, `primary_button(ui, label)`, `secondary_button(ui, label)`, `section_header(ui, title, subtitle)`.
  - **No emoji icons anywhere**; geometric dots/indicators only.
- **Navigation Shell (`src/ui/mod.rs`):**
  - Top bar (fixed, hairline bottom border): `DPing` wordmark + 4 tabs (**Beranda**, **Cek Koneksi**, **Game & Aplikasi**, **Detail & Pengaturan**) + quiet `v0.2.0` + subtle mode pill (`Admin` / `Terbatas`).
  - Bottom bar (fixed, hairline top border): toast feedback OR quiet rollback/readiness indicator.
  - Central body: single `ScrollArea::vertical()`, max content readability width with balanced padding.
  - Window default size `[960.0, 680.0]`, min `[760.0, 520.0]`.
- **Tab 1 — Beranda (`src/ui/dashboard.rs`):**
  - Limited-mode callout (only when `LimitedUserMode`): calm amber-bordered row with 1 primary action `Aktifkan Mode Penuh (1x UAC)`.
  - **Hero Status Card:** Giant plain-language headline (`Siaga — Belum Ada Game`, `Koneksi Stabil`, `Gangguan Wi-Fi / Router`, `Gangguan Jalur ISP`, etc.) + 1-line honest explanation + right-aligned semantic status pill (`Normal`, `Sesi aktif`, `N VPN dijeda`, or `Perlu cek`).
  - **3-Node Path Strip** (`PC` → `Router` → `Server Game`): clean horizontal row showing each leg with colored dot + concise status (`PC: Terjaga`, `Router: 3 ms`, `Server: 27 ms`).
  - **Key Metrics Row** (4 equal cards, hairline border): `Game`, `Ping Server` (with `p50 / p95` sub-label when available), `Jitter`, `Packet Loss`.
  - **Latency Timeline Plot:** Styled to match `SURFACE` / `BORDER` tokens, clean legend, `Reset Zoom` quiet button, clear waiting state before first sample.
  - **Contextual Action Panel** (only when advice exists or VPNs are paused by DPing): bullet advice in plain Indonesian + `Matikan Semua VPN/Tunnel` (primary only when actionable) and `Nyalakan Kembali VPN/Tunnel (N)` (outline secondary).
  - **Session Summary:** Concise list of actions taken + `p50 / p95 / p99` summary when report exists.
- **Tab 2 — Cek Koneksi (`src/ui/checks.rs` or evolved `src/ui/diagnostics.rs`):**
  - **Uji DNS Terbaik** (ranks DNS candidates with ms bar indicator, marks fastest).
  - **Uji Bufferbloat (Sederhana & Aman)** (Step 1 Idle → Step 2 Beban → grade & SQM/CAKE tip).
  - **Status Cloudflare WARP (Read-Only)** (1-click check button + plain explanation).
  - **Panduan Singkat:** 3-row table (*Ping santai tinggi*, *Ping naik saat download*, *Ping bagus tapi putus-putus*) explaining honestly what DPing can and cannot fix.
- **Tab 3 — Game & Aplikasi (`src/ui/games.rs`):**
  - Search filter box + **Katalog Game Populer** (checkbox cards/rows for the 22+ built-in games; no `.exe` typing required).
  - Collapsible **Tambah Game Manual** section.
  - Clean chip lists for **Safelist Ketat (Selalu Aman)** and **Aplikasi Boleh Dijeda**.
  - Single primary button **Simpan Pengaturan** when changes exist (or always accessible cleanly at top/bottom of tab).
- **Tab 4 — Detail & Pengaturan (`src/ui/settings.rs` + technical tables from `diagnostics.rs`):**
  - **Auto-Start & Wi-Fi:** concise checkboxes with plain tooltips.
  - **Detail Teknis Sesi:** traceroute hop table (sanitized), per-app ETW bandwidth table, sanitized target probe line.
  - **Konsultasi AI (Read-Only):** provider/model/DPAPI key + copyable sanitized prompt.
  - **Log Admin & Pembaruan:** admin webhook ticket + GitHub Release repo (`Diimsx/DPing` default in `AppConfig`?) + `Cek Pembaruan`.
  - Note: setting `github_release_repo` default to `"Diimsx/DPing"` lets downloaded builds check updates automatically out of the box (builder call: yes, leave editable in Settings).

### 5. Packaging, GitHub Repo & Release (`packaging/wix/dping.wxs`, `.github/workflows/release.yml`)
- `Cargo.toml`: bump `version = "0.2.0"`.
- `LICENSE`: standard MIT license for DPing.
- `README.md`: crisp Indonesian + key badges overview covering what DPing does/doesn't do, download options (`.msi` installer vs portable `.exe`), SmartScreen note for unsigned open-source builds, anti-cheat safety, and building from source.
- `packaging/wix/dping.wxs` (WiX v5 schema `http://wixtoolset.org/schemas/v4/wxs`):
  - Per-machine `InstallScope="perMachine"`, `ProgramFiles64Folder\DPing\dping.exe`.
  - Fixed stable `UpgradeCode` GUID, `MajorUpgrade` for seamless upgrades.
  - Start Menu shortcut (`DPing`) launching `dping.exe` with `Arguments="--ui"` (so clicking DPing opens **Beranda** immediately and auto-spawns the background tray daemon if absent).
  - Clean uninstall removes exe & shortcuts (leaves user `%LOCALAPPDATA%\DPing` config intact or standard Windows behavior).
- `.github/workflows/release.yml`:
  - Trigger on tag push `v*` (and manual `workflow_dispatch`).
  - Runs on `windows-latest`:
    1. Checkout + Rust stable toolchain.
    2. `cargo test`.
    3. `cargo build --release`.
    4. Install WiX tool (`dotnet tool install --global wix --version 5.*` + UI extension if used).
    5. Build `DPing-${TAG}-x64.msi` from `packaging/wix/dping.wxs` passing `-d Version=${VER}` and `-d BinPath=target\release\dping.exe`.
    6. Copy portable binary to `dping-${TAG}-windows-x64-portable.exe`.
    7. Generate `SHA256SUMS.txt`.
    8. Publish GitHub Release via `softprops/action-gh-release@v2` (or `gh release create`) with clear Indonesian release notes.
- Note: Keep `src/config.rs` `github_release_repo` defaulting to `"Diimsx/DPing"` (only if existing config doesn't specify one? Keep `#[serde(default)]` safe so existing `config.json` still loads!).
- **Publishing flow:**
  1. Verify all unit + integration tests and `cargo build --release` pass locally.
  2. Commit changes cleanly to `main`.
  3. Create public repo `Diimsx/DPing` via `gh repo create Diimsx/DPing --public --source . --remote origin --push`.
  4. Tag `v0.2.0` and push tag (`git tag v0.2.0 && git push origin v0.2.0`).
  5. Watch GitHub Actions `release.yml` succeed and verify the GitHub Release page exposes `.msi`, portable `.exe`, and `SHA256SUMS.txt`.

## Left to the Builder

- Exact pixel widths/heights inside the 4pt grid and subtle hover color offsets in `src/ui/theme.rs`.
- Exact helper layout for splitting `diagnostics.rs` into `checks.rs` / `games.rs` / `settings.rs` while keeping `src/ui/mod.rs` clean.
- Whether `WixUI_Minimal` or basic MSI UI is cleaner in WiX v5 (prefer minimal with zero extra brittle dialog overrides, guaranteed to build on `windows-latest`).
- Exact phrasing of Indonesian microcopy provided it obeys plain-language, object+verb, no-emoji rules.
- Keeping `src/engine.rs` / `src/ui/` unit tests covering new helpers (`is_under_program_files`, `builtin_game_catalog`, `compute_latency_stats`, `classify_bufferbloat`, `parse_warp_status_output`).
