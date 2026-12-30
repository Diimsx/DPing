use eframe::egui::{self, Color32, RichText};

use crate::integrations::format_copyable_ai_prompt;

use super::DpingUiState;

pub(crate) enum DiagnosticsAction {
    None,
    ConsultAi,
    BenchmarkDns,
}

pub(crate) fn render(ui: &mut egui::Ui, state: &mut DpingUiState) -> DiagnosticsAction {
    let mut action = DiagnosticsAction::None;
    ui.heading("Detail Diagnosa 4-Langkah & Konsultasi AI");
    ui.add_space(8.0);

    let bundle_opt = state
        .status
        .as_ref()
        .and_then(|s| s.latest_report.as_ref())
        .and_then(|r| r.latest_bundle.clone());

    let Some(bundle) = bundle_opt else {
        ui.label(
            RichText::new("Belum ada paket diagnosa tersanitasi. Mulai sesi game untuk melihat detail hop & aplikasi.")
                .color(Color32::GRAY),
        );
        ui.add_space(10.0);
        if render_dns_benchmark(ui, state) {
            action = DiagnosticsAction::BenchmarkDns;
        }
        return action;
    };

    egui::Frame::new()
        .fill(Color32::from_rgb(36, 40, 48))
        .inner_margin(10.0)
        .corner_radius(6.0)
        .show(ui, |ui| {
            ui.label(RichText::new(format!("Game: {}", bundle.game_name)).strong());
            ui.label(format!("Arah Trafik (Tersanitasi): {}", bundle.traffic_direction));
            ui.label(format!("Adapter Jaringan: {}", bundle.adapter_summary));
            ui.label(format!("Kesimpulan Analisa Lokal: {}", bundle.diagnosis_summary));
        });

    ui.add_space(10.0);
    ui.heading("Jalur Hop (Traceroute Awal)");
    egui::Grid::new("hops_grid")
        .striped(true)
        .min_col_width(80.0)
        .show(ui, |ui| {
            ui.strong("TTL");
            ui.strong("Alamat (Tersanitasi)");
            ui.strong("RTT");
            ui.strong("Status");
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

    ui.add_space(10.0);
    ui.heading("Pemakaian Jaringan per Aplikasi");
    if bundle.processes.is_empty() {
        ui.label(
            RichText::new("Tidak ada data bandwidth per aplikasi (butuh Mode Penuh / ETW aktif).")
                .color(Color32::GRAY),
        );
    } else {
        egui::Grid::new("procs_grid")
            .striped(true)
            .min_col_width(90.0)
            .show(ui, |ui| {
                ui.strong("Aplikasi");
                ui.strong("Upload");
                ui.strong("Download");
                ui.strong("Tindakan");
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

    ui.add_space(12.0);
    if render_dns_benchmark(ui, state) {
        action = DiagnosticsAction::BenchmarkDns;
    }

    ui.add_space(12.0);
    ui.separator();
    ui.heading("Paket Diagnosa & AI Opsional (Read-Only)");
    ui.label(
        RichText::new("Seluruh IP publik, IPv6, MAC/BSSID, hostname, username/path lokal, dan SSID telah disamarkan sebelum disalin atau dikirim.")
            .color(Color32::GRAY)
            .small(),
    );
    ui.add_space(6.0);

    if ui.button("Salin Paket Diagnosa").clicked() {
        let prompt = format_copyable_ai_prompt(&bundle);
        ui.ctx().copy_text(prompt);
        state.toast = Some((
            "Paket diagnosa tersanitasi disalin ke clipboard.".to_string(),
            false,
        ));
    }

    ui.add_space(8.0);
    ui.label("Catatan tambahan untuk AI (opsional):");
    ui.text_edit_singleline(&mut state.ai_note_input);

    let mut request_ai = false;
    ui.horizontal(|ui| {
        let can_consult = state.config.ai.enabled && !state.ai_loading;
        if ui
            .add_enabled(can_consult, egui::Button::new("Konsultasikan ke AI (Read-Only)"))
            .clicked()
        {
            request_ai = true;
        }
        if state.ai_loading {
            ui.label("Mengirim permintaan ke AI...");
        } else if !state.config.ai.enabled {
            ui.label(
                RichText::new("Aktifkan & simpan API key di tab Pengaturan untuk memakai fitur ini.")
                    .color(Color32::GRAY)
                    .small(),
            );
        }
    });

    if let Some(reply) = &state.ai_reply {
        ui.add_space(8.0);
        egui::Frame::new()
            .fill(Color32::from_rgb(30, 44, 56))
            .inner_margin(10.0)
            .corner_radius(6.0)
            .show(ui, |ui| {
                ui.strong("Saran AI (Read-Only):");
                ui.label(reply);
            });
    }

    if request_ai {
        action = DiagnosticsAction::ConsultAi;
    }
    action
}

fn render_dns_benchmark(ui: &mut egui::Ui, state: &DpingUiState) -> bool {
    ui.separator();
    let mut clicked = false;
    ui.horizontal(|ui| {
        ui.heading("Benchmark DNS Lokal");
        if ui
            .add_enabled(!state.dns_benchmark_loading, egui::Button::new("Uji Ulang DNS"))
            .clicked()
        {
            clicked = true;
        }
        if state.dns_benchmark_loading {
            ui.label("Mengukur latensi UDP DNS...");
        }
    });
    ui.label(
        RichText::new("Catatan: DNS mempercepat lookup domain awal/lobby, bukan RTT paket UDP di dalam match.")
            .color(Color32::GRAY)
            .small(),
    );
    if !state.dns_benchmark.is_empty() {
        egui::Grid::new("dns_bench_grid")
            .striped(true)
            .min_col_width(120.0)
            .show(ui, |ui| {
                ui.strong("Server DNS");
                ui.strong("Latensi UDP");
                ui.end_row();
                for (server, rtt) in &state.dns_benchmark {
                    ui.label(server);
                    match rtt {
                        Some(ms) => ui.label(format!("{ms:.1} ms")),
                        None => ui.label("Timeout"),
                    };
                    ui.end_row();
                }
            });
    }
    clicked
}
