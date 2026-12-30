#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::error::Error;
use std::path::PathBuf;

use dping::storage::resolve_data_paths;

/// Execution mode selected at process startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchMode {
    TrayDaemon,
    UiWindow,
}

/// Routes `dping.exe` to the silent tray daemon or the lazy `eframe` UI process.
pub fn parse_launch_mode(args: &[String]) -> LaunchMode {
    if args.iter().skip(1).any(|arg| arg == "--ui") {
        LaunchMode::UiWindow
    } else {
        LaunchMode::TrayDaemon
    }
}

fn portable_root() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().collect();
    let data_paths = resolve_data_paths(&portable_root());

    match parse_launch_mode(&args) {
        LaunchMode::TrayDaemon => dping::tray::run_tray_daemon(data_paths),
        LaunchMode::UiWindow => dping::ui::run_ui_window(data_paths),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_launch_mode_routes_ui_flag() {
        assert_eq!(parse_launch_mode(&["dping.exe".into()]), LaunchMode::TrayDaemon);
        assert_eq!(
            parse_launch_mode(&["dping.exe".into(), "--ui".into()]),
            LaunchMode::UiWindow
        );
    }
}
