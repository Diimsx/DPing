use eframe::egui::{self, Color32, RichText};

use crate::config::{AiProvider, GameEntry};
use crate::win::{PrivilegeManager, WinPrivilegeManager};

use super::DpingUiState;

pub(crate) enum SettingsAction {
    None,
    SaveConfig,
    ToggleAutostart(bool),
    SubmitAdminTicket,
    CheckRelease,
}

pub(crate) fn render(ui: &mut egui::Ui, state: &mut DpingUiState) -> SettingsAction {
    let mut action = SettingsAction::None;

    ui.heading("Pengaturan & Log Admin");
    ui.add_space(8.0);

    // 1. Auto-Start 1x UAC
    let mut autostart = state.config.auto_start_enabled;
    if ui
        .checkbox(
            &mut autostart,
            "Auto-Start Hening (1x Izin Admin lewat Windows Scheduled Task)",
        )
        .changed()
    {
        action = SettingsAction::ToggleAutostart(autostart);
    }
    ui.checkbox(
        &mut state.config.auto_pause_wifi_scan,
        "Jeda sementara background scan Wi-Fi (WLAN AutoConfig) saat game aktif (otomatis pulih)",
    );

    ui.add_space(10.0);
    ui.separator();
    ui.heading("Daftar Game yang Dipantau");
    let mut remove_game_idx = None;
    for (idx, game) in state.config.games.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            ui.checkbox(&mut game.enabled, &game.display_name);
            ui.label(RichText::new(format!("({})", game.exe_name)).color(Color32::GRAY));
            if let Some(launcher) = &game.owned_by_launcher {
                ui.label(
                    RichText::new(format!("[launcher dilindungi: {launcher}]"))
                        .color(Color32::from_rgb(100, 181, 246))
                        .small(),
                );
            }
            if ui.small_button("Hapus").clicked() {
                remove_game_idx = Some(idx);
            }
        });
    }
    if let Some(idx) = remove_game_idx {
        state.config.games.remove(idx);
    }
    ui.horizontal(|ui| {
        ui.label("Nama:");
        ui.text_edit_singleline(&mut state.new_game_name);
        ui.label("Exe:");
        ui.text_edit_singleline(&mut state.new_game_exe);
        ui.label("Launcher:");
        ui.text_edit_singleline(&mut state.new_game_launcher);
        if ui.button("Tambah Game").clicked() {
            let name = state.new_game_name.trim();
            let exe = state.new_game_exe.trim();
            if !name.is_empty() && !exe.is_empty() {
                let id = name.to_ascii_lowercase().replace(' ', "_");
                let launcher = state.new_game_launcher.trim();
                state.config.games.push(GameEntry {
                    id,
                    display_name: name.to_string(),
                    exe_name: exe.to_string(),
                    owned_by_launcher: if launcher.is_empty() {
                        None
                    } else {
                        Some(launcher.to_string())
                    },
                    enabled: true,
                });
                state.new_game_name.clear();
                state.new_game_exe.clear();
                state.new_game_launcher.clear();
            }
        }
    });

    ui.add_space(10.0);
    ui.separator();
    ui.heading("Safelist Ketat (Tidak Pernah Dibekukan/Dicekik)");
    let mut remove_safe_idx = None;
    ui.horizontal_wrapped(|ui| {
        for (idx, item) in state.config.strict_safelist.iter().enumerate() {
            if ui.button(format!("{item} ✕")).clicked() {
                remove_safe_idx = Some(idx);
            }
        }
    });
    if let Some(idx) = remove_safe_idx {
        state.config.strict_safelist.remove(idx);
    }
    ui.horizontal(|ui| {
        ui.text_edit_singleline(&mut state.new_safelist_exe);
        if ui.button("Tambah Safelist").clicked() {
            let exe = state.new_safelist_exe.trim();
            if !exe.is_empty()
                && !state
                    .config
                    .strict_safelist
                    .iter()
                    .any(|s| s.eq_ignore_ascii_case(exe))
            {
                state.config.strict_safelist.push(exe.to_string());
                state.new_safelist_exe.clear();
            }
        }
    });

    ui.add_space(10.0);
    ui.separator();
    ui.heading("Daftar Auto-Suspend Terbatas (Opt-In Unduhan)");
    ui.label(
        RichText::new("Peringatan: Menambahkan steam.exe atau EpicGamesLauncher.exe hanya boleh dilakukan untuk menghentikan unduhan saat memainkan game DI LUAR launcher tersebut. Launcher milik game yang sedang aktif tetap dilindungi otomatis.")
            .color(Color32::from_rgb(241, 196, 15))
            .small(),
    );
    let mut remove_sus_idx = None;
    ui.horizontal_wrapped(|ui| {
        for (idx, item) in state.config.auto_suspend_opt_in.iter().enumerate() {
            if ui.button(format!("{item} ✕")).clicked() {
                remove_sus_idx = Some(idx);
            }
        }
    });
    if let Some(idx) = remove_sus_idx {
        state.config.auto_suspend_opt_in.remove(idx);
    }
    ui.horizontal(|ui| {
        ui.text_edit_singleline(&mut state.new_suspend_exe);
        if ui.button("Tambah Opt-In").clicked() {
            let exe = state.new_suspend_exe.trim();
            if !exe.is_empty()
                && !state
                    .config
                    .auto_suspend_opt_in
                    .iter()
                    .any(|s| s.eq_ignore_ascii_case(exe))
            {
                state.config.auto_suspend_opt_in.push(exe.to_string());
                state.new_suspend_exe.clear();
            }
        }
    });

    ui.add_space(10.0);
    ui.separator();
    ui.heading("Konsultasi AI Read-Only (API Key Milik Sendiri, DPAPI)");
    ui.checkbox(
        &mut state.config.ai.enabled,
        "Aktifkan konsultasi AI opsional (read-only)",
    );
    ui.horizontal(|ui| {
        ui.label("Penyedia:");
        ui.selectable_value(
            &mut state.config.ai.provider,
            AiProvider::OpenAiCompatible,
            "OpenAI-Compatible",
        );
        ui.selectable_value(&mut state.config.ai.provider, AiProvider::Gemini, "Gemini");
    });
    ui.horizontal(|ui| {
        ui.label("Endpoint URL:");
        ui.text_edit_singleline(&mut state.config.ai.endpoint_url);
    });
    ui.horizontal(|ui| {
        ui.label("Model:");
        ui.text_edit_singleline(&mut state.config.ai.model);
    });
    ui.horizontal(|ui| {
        ui.label("API Key baru:");
        ui.add(egui::TextEdit::singleline(&mut state.plain_ai_key_input).password(true));
        if ui.button("Enkripsi & Simpan Kunci (DPAPI)").clicked() {
            let plain = state.plain_ai_key_input.trim();
            if plain.is_empty() {
                state.toast = Some(("Masukkan API key terlebih dahulu.".to_string(), true));
            } else {
                match WinPrivilegeManager.dpapi_encrypt(plain) {
                    Ok(cipher) => {
                        state.config.ai.encrypted_api_key_b64 = Some(cipher);
                        state.plain_ai_key_input.clear();
                        action = SettingsAction::SaveConfig;
                    }
                    Err(err) => {
                        state.toast = Some((format!("Enkripsi DPAPI gagal: {err}"), true));
                    }
                }
            }
        }
        if state.config.ai.encrypted_api_key_b64.is_some() && ui.button("Hapus Kunci").clicked() {
            state.config.ai.encrypted_api_key_b64 = None;
            action = SettingsAction::SaveConfig;
        }
    });
    let key_status = if state.config.ai.encrypted_api_key_b64.is_some() {
        "Status kunci: tersimpan terenkripsi dengan Windows DPAPI."
    } else {
        "Status kunci: belum ada."
    };
    ui.label(RichText::new(key_status).color(Color32::GRAY).small());

    ui.add_space(10.0);
    ui.separator();
    ui.heading("Log Masalah Baru ke Admin (Opt-In & Tersanitasi)");
    ui.checkbox(
        &mut state.config.admin_log.opt_in_auto_send,
        "Izinkan penandaan otomatis tiket masalah baru yang belum dikenali",
    );
    ui.horizontal(|ui| {
        ui.label("Endpoint Proxy Admin:");
        ui.text_edit_singleline(&mut state.config.admin_log.endpoint_url);
    });

    let ticket_opt = state
        .status
        .as_ref()
        .and_then(|s| s.latest_report.as_ref())
        .and_then(|r| r.unknown_issue_ticket.clone());
    let preview_json = match &ticket_opt {
        Some(t) => serde_json::to_string_pretty(t).unwrap_or_else(|_| "{}".to_string()),
        None => state
            .status
            .as_ref()
            .and_then(|s| s.latest_report.as_ref())
            .and_then(|r| r.latest_bundle.as_ref())
            .and_then(|b| serde_json::to_string_pretty(b).ok())
            .unwrap_or_else(|| "(Belum ada paket diagnosa tersanitasi)".to_string()),
    };

    ui.label(RichText::new("Pratinjau JSON Tersanitasi:").strong());
    egui::Frame::new()
        .fill(Color32::from_rgb(24, 28, 34))
        .inner_margin(8.0)
        .corner_radius(4.0)
        .show(ui, |ui| {
            ui.add(
                egui::TextEdit::multiline(&mut preview_json.clone())
                    .desired_width(f32::INFINITY)
                    .desired_rows(6)
                    .code_editor(),
            );
        });

    let can_send_ticket =
        ticket_opt.is_some() && !state.config.admin_log.endpoint_url.trim().is_empty();
    if ui
        .add_enabled(can_send_ticket, egui::Button::new("Kirim ke Admin"))
        .clicked()
    {
        action = SettingsAction::SubmitAdminTicket;
    }

    ui.add_space(10.0);
    ui.separator();
    ui.heading("Pembaruan Versi (GitHub Releases)");
    ui.horizontal(|ui| {
        ui.label("Repo / URL Rilis:");
        ui.text_edit_singleline(&mut state.config.github_release_repo);
        if ui
            .add_enabled(!state.checking_release, egui::Button::new("Cek Versi Terbaru"))
            .clicked()
        {
            action = SettingsAction::CheckRelease;
        }
    });
    if let Some(msg) = &state.release_status {
        ui.label(msg);
    }

    ui.add_space(12.0);
    if ui
        .button(RichText::new("Simpan Pengaturan").strong())
        .clicked()
    {
        action = SettingsAction::SaveConfig;
    }

    action
}
