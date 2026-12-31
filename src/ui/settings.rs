use eframe::egui::{self, RichText};

use crate::config::AiProvider;
use crate::integrations::format_copyable_ai_prompt;
use crate::win::{PrivilegeManager, WinPrivilegeManager};

use super::DpingUiState;
use super::theme::{self, IconKind};

pub(crate) enum SettingsAction {
    None,
    SaveConfig,
    ToggleAutostart(bool),
    SubmitAdminTicket,
    CheckRelease,
    ConsultAi,
    OpenDeveloper,
}

/// Discord `System`-style page with crisp pill toggle rows.
pub(crate) fn render_system_page(ui: &mut egui::Ui, state: &mut DpingUiState) -> SettingsAction {
    let mut action = SettingsAction::None;

    theme::section_header(
        ui,
        "Perilaku Otomatis",
        Some("Atur bagaimana DPing berjalan di latar belakang dan menjaga koneksi Wi-Fi Anda."),
    );
    ui.add_space(theme::SP_MD);

    let mut autostart = state.config.auto_start_enabled;
    if theme::setting_toggle_row(
        ui,
        "Auto-Start Hening saat Masuk Windows",
        "Menjalankan layanan tray otomatis dengan 1x izin Admin lewat Windows Scheduled Task.",
        &mut autostart,
    )
    .changed()
    {
        action = SettingsAction::ToggleAutostart(autostart);
    }

    theme::section_divider(ui);

    if theme::setting_toggle_row(
        ui,
        "Jeda Sementara Scan Latar Wi-Fi",
        "Mematikan sementara WLAN AutoConfig saat game berjalan untuk mengurangi ping spike berkala. Otomatis pulih saat selesai.",
        &mut state.config.auto_pause_wifi_scan,
    )
    .changed()
    {
        action = SettingsAction::SaveConfig;
    }

    theme::section_divider(ui);

    if theme::setting_toggle_row(
        ui,
        "Kirim Otomatis Laporan Masalah Baru (Tersanitasi)",
        "Jika server proxy DPing aktif, tiket masalah berulang otomatis terkirim ke developer tanpa perlu mengisi webhook. Semua IP/MAC/SSID/username disamarkan.",
        &mut state.config.admin_log.opt_in_auto_send,
    )
    .changed()
    {
        action = SettingsAction::SaveConfig;
    }

    theme::section_divider(ui);

    theme::section_header(ui, "Pembaruan Aplikasi", None);
    ui.add_space(theme::SP_SM);
    ui.horizontal_wrapped(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut state.config.github_release_repo)
                .hint_text("owner/repo")
                .desired_width(220.0),
        );
        if ui
            .add_enabled(!state.checking_release, egui::Button::new("Cek Versi Terbaru"))
            .clicked()
        {
            action = SettingsAction::CheckRelease;
        }
    });
    if let Some(msg) = &state.release_status {
        ui.label(RichText::new(msg).color(theme::TEXT_MUTED).size(theme::FS_LABEL));
    }

    theme::section_divider(ui);

    ui.label(
        RichText::new("Pengaturan Terkait")
            .color(theme::TEXT_MUTED)
            .size(theme::FS_LABEL)
            .strong(),
    );
    ui.add_space(theme::SP_SM);
    if theme::related_setting_row(
        ui,
        IconKind::Code,
        "Detail Teknis & Developer",
        "Traceroute hop, trafik per aplikasi (ETW), konsultasi AI opsional, dan log admin.",
    )
    .clicked()
    {
        action = SettingsAction::OpenDeveloper;
    }

    action
}

/// Discord `Developer`-style page containing advanced sanitized diagnostics, AI, and webhook logs.
pub(crate) fn render_developer_page(ui: &mut egui::Ui, state: &mut DpingUiState) -> SettingsAction {
    let mut action = SettingsAction::None;

    theme::section_header(
        ui,
        "Detail Teknis Sesi",
        Some("Seluruh IP publik, IPv6, MAC/BSSID, hostname, username/path, dan SSID telah disamarkan."),
    );
    ui.add_space(theme::SP_MD);

    let bundle_opt = state
        .status
        .as_ref()
        .and_then(|s| s.latest_report.as_ref())
        .and_then(|r| r.latest_bundle.clone());

    if let Some(bundle) = bundle_opt {
        theme::card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(format!("Game: {}", bundle.game_name)).strong());
            ui.label(RichText::new(format!("Arah trafik: {}", bundle.traffic_direction)).color(theme::TEXT_MUTED).size(theme::FS_LABEL));
            ui.label(RichText::new(format!("Adapter: {}", bundle.adapter_summary)).color(theme::TEXT_MUTED).size(theme::FS_LABEL));
            ui.label(RichText::new(format!("Kesimpulan lokal: {}", bundle.diagnosis_summary)).color(theme::TEXT_MUTED).size(theme::FS_LABEL));
        });

        ui.add_space(theme::SP_MD);
        ui.label(RichText::new("Jalur Hop (Traceroute Awal)").color(theme::TEXT).strong());
        egui::Grid::new("hops_grid")
            .striped(true)
            .min_col_width(90.0)
            .show(ui, |ui| {
                ui.label(RichText::new("TTL").color(theme::TEXT_DIM).strong());
                ui.label(RichText::new("Alamat").color(theme::TEXT_DIM).strong());
                ui.label(RichText::new("RTT").color(theme::TEXT_DIM).strong());
                ui.label(RichText::new("Status").color(theme::TEXT_DIM).strong());
                ui.end_row();
                for hop in &bundle.hops {
                    ui.label(hop.ttl.to_string());
                    ui.label(&hop.addr);
                    ui.label(
                        hop.rtt_ms
                            .map(|ms| format!("{ms:.1} ms"))
                            .unwrap_or_else(|| "-".to_string()),
                    );
                    ui.label(if hop.lost { "Timeout/Loss" } else { "Merespons" });
                    ui.end_row();
                }
            });

        ui.add_space(theme::SP_MD);
        ui.label(RichText::new("Pemakaian Jaringan per Aplikasi (ETW)").color(theme::TEXT).strong());
        if bundle.processes.is_empty() {
            ui.label(
                RichText::new("Tidak ada data bandwidth per aplikasi (butuh Mode Penuh).")
                    .color(theme::TEXT_MUTED)
                    .size(theme::FS_LABEL),
            );
        } else {
            egui::Grid::new("procs_grid")
                .striped(true)
                .min_col_width(100.0)
                .show(ui, |ui| {
                    ui.label(RichText::new("Aplikasi").color(theme::TEXT_DIM).strong());
                    ui.label(RichText::new("Upload").color(theme::TEXT_DIM).strong());
                    ui.label(RichText::new("Download").color(theme::TEXT_DIM).strong());
                    ui.label(RichText::new("Tindakan").color(theme::TEXT_DIM).strong());
                    ui.end_row();
                    for p in &bundle.processes {
                        ui.label(&p.name);
                        ui.label(format!("{} KB/s", p.tx_bytes_per_sec / 1024));
                        ui.label(format!("{} KB/s", p.rx_bytes_per_sec / 1024));
                        ui.label(p.action_taken.as_deref().unwrap_or("Tidak diubah"));
                        ui.end_row();
                    }
                });
        }

        ui.add_space(theme::SP_MD);
        if theme::secondary_button(ui, "Salin Paket Diagnosa Tersanitasi").clicked() {
            let prompt = format_copyable_ai_prompt(&bundle);
            ui.ctx().copy_text(prompt);
            state.toast = Some((
                "Paket diagnosa tersanitasi disalin ke clipboard.".to_string(),
                false,
            ));
        }
    } else {
        theme::card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new("Belum ada paket diagnosa tersanitasi. Mainkan satu sesi game terlebih dahulu.")
                    .color(theme::TEXT_MUTED),
            );
        });
    }

    theme::section_divider(ui);

    // Optional AI consultation.
    theme::section_header(
        ui,
        "Konsultasi AI Opsional (Read-Only, DPAPI)",
        Some("Gunakan API key Anda sendiri. Kunci disimpan terenkripsi dengan Windows DPAPI."),
    );
    ui.add_space(theme::SP_SM);

    if theme::setting_toggle_row(
        ui,
        "Aktifkan Konsultasi AI",
        "Hanya membaca ringkasan tersanitasi; AI tidak dapat mengubah sistem Anda.",
        &mut state.config.ai.enabled,
    )
    .changed()
    {
        action = SettingsAction::SaveConfig;
    }
    ui.add_space(theme::SP_SM);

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
        ui.label("Endpoint:");
        ui.add(egui::TextEdit::singleline(&mut state.config.ai.endpoint_url).desired_width(360.0));
    });
    ui.horizontal(|ui| {
        ui.label("Model:");
        ui.add(egui::TextEdit::singleline(&mut state.config.ai.model).desired_width(220.0));
    });
    ui.horizontal_wrapped(|ui| {
        ui.label("API Key baru:");
        ui.add(
            egui::TextEdit::singleline(&mut state.plain_ai_key_input)
                .password(true)
                .desired_width(220.0),
        );
        if theme::secondary_button(ui, "Enkripsi & Simpan").clicked() {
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
        if state.config.ai.encrypted_api_key_b64.is_some()
            && theme::secondary_button(ui, "Hapus Kunci").clicked()
        {
            state.config.ai.encrypted_api_key_b64 = None;
            action = SettingsAction::SaveConfig;
        }
    });
    ui.label(
        RichText::new(if state.config.ai.encrypted_api_key_b64.is_some() {
            "Status kunci: tersimpan terenkripsi dengan Windows DPAPI."
        } else {
            "Status kunci: belum ada."
        })
        .color(theme::TEXT_DIM)
        .size(theme::FS_CAPTION),
    );
    ui.add_space(theme::SP_SM);
    ui.horizontal_wrapped(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut state.ai_note_input)
                .hint_text("Catatan tambahan untuk AI (opsional)")
                .desired_width(280.0),
        );
        let can_consult = state.config.ai.enabled && !state.ai_loading;
        if ui
            .add_enabled(can_consult, egui::Button::new("Konsultasikan ke AI"))
            .clicked()
        {
            action = SettingsAction::ConsultAi;
        }
        if state.ai_loading {
            ui.label(RichText::new("Mengirim...").color(theme::TEXT_MUTED));
        }
    });
    if let Some(reply) = &state.ai_reply {
        ui.add_space(theme::SP_SM);
        theme::subtle_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("Saran AI (Read-Only)").strong());
            ui.label(reply);
        });
    }

    theme::section_divider(ui);

    // Admin ticket log & optional advanced overrides (hidden from casual users).
    theme::section_header(ui, "Laporan & Konfigurasi Lanjutan", None);
    ui.add_space(theme::SP_SM);

    let has_proxy = !state.config.service_base_url.trim().is_empty();
    let report_status = if has_proxy {
        "Laporan masalah tersanitasi terhubung otomatis ke server proxy developer (tanpa perlu URL webhook)."
    } else {
        "Server proxy developer belum diisi (service_base_url). Deploy Cloudflare Worker gratis di folder worker/ agar laporan & chatbot AI aktif otomatis untuk semua pengguna."
    };
    ui.label(RichText::new(report_status).color(theme::TEXT_MUTED).size(theme::FS_LABEL));
    ui.add_space(theme::SP_SM);

    ui.collapsing("Konfigurasi Proxy / Webhook Manual (Opsional)", |ui| {
        ui.horizontal(|ui| {
            ui.label("Server Proxy (Worker):");
            ui.add(
                egui::TextEdit::singleline(&mut state.config.service_base_url)
                    .hint_text("https://dping-proxy.xxx.workers.dev")
                    .desired_width(320.0),
            );
        });
        ui.horizontal(|ui| {
            ui.label("Webhook Admin (Legacy):");
            ui.add(
                egui::TextEdit::singleline(&mut state.config.admin_log.endpoint_url)
                    .desired_width(320.0),
            );
        });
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
    ui.collapsing("Pratinjau JSON Tersanitasi", |ui| {
        theme::subtle_frame().show(ui, |ui| {
            ui.add(
                egui::TextEdit::multiline(&mut preview_json.clone())
                    .desired_width(f32::INFINITY)
                    .desired_rows(6)
                    .code_editor(),
            );
        });
    });
    let can_send_ticket = ticket_opt.is_some()
        && (!state.config.service_base_url.trim().is_empty()
            || !state.config.admin_log.endpoint_url.trim().is_empty());
    ui.horizontal(|ui| {
        if ui
            .add_enabled(can_send_ticket, egui::Button::new("Kirim Tiket Sekarang"))
            .clicked()
        {
            action = SettingsAction::SubmitAdminTicket;
        }
        if theme::primary_button(ui, "Simpan Pengaturan").clicked() {
            action = SettingsAction::SaveConfig;
        }
    });

    action
}
