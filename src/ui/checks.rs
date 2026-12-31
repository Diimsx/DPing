use eframe::egui::{self, RichText};

use crate::win::adapter::{BufferbloatGrade, WarpState, classify_bufferbloat};

use super::DpingUiState;
use super::theme;

pub(crate) enum ChecksAction {
    None,
    BenchmarkDns,
    MeasureBufferbloatIdle,
    MeasureBufferbloatLoaded,
    CheckWarp,
}

pub(crate) fn render(ui: &mut egui::Ui, state: &DpingUiState) -> ChecksAction {
    let mut action = ChecksAction::None;

    theme::section_header(
        ui,
        "Cek Koneksi",
        Some("Alat uji aman dan read-only untuk mencari sumber ping tinggi tanpa mengubah sistem."),
    );
    ui.add_space(theme::SP_MD);

    // 1. Bufferbloat guided check.
    theme::card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        theme::section_header(
            ui,
            "Uji Bufferbloat (Sederhana & Aman)",
            Some(
                "Bandingkan ping saat santai vs saat ada unduhan/speedtest (target 1.1.1.1). DPing tidak menyedot kuota Anda otomatis.",
            ),
        );
        ui.add_space(theme::SP_SM);

        ui.horizontal_wrapped(|ui| {
            let idle_label = if state.bb_idle_loading {
                "Mengukur ping santai..."
            } else {
                "1. Ukur Ping Santai"
            };
            let loaded_label = if state.bb_loaded_loading {
                "Mengukur ping saat beban..."
            } else {
                "2. Ukur Ping Saat Beban"
            };

            let idle_resp = ui.add_enabled(
                !state.bb_idle_loading && !state.bb_loaded_loading,
                egui::Button::new(RichText::new(idle_label).color(egui::Color32::WHITE).strong())
                    .fill(theme::ACCENT)
                    .stroke(egui::Stroke::new(1.0, theme::ACCENT_HOVER))
                    .corner_radius(egui::CornerRadius::same(theme::R_SM))
                    .min_size(egui::vec2(0.0, 32.0)),
            );
            if idle_resp.clicked() {
                action = ChecksAction::MeasureBufferbloatIdle;
            }

            if ui
                .add_enabled(
                    !state.bb_idle_loading && !state.bb_loaded_loading,
                    egui::Button::new(loaded_label)
                        .fill(theme::SURFACE_RAISED)
                        .stroke(egui::Stroke::new(1.0, theme::BORDER_STRONG))
                        .corner_radius(egui::CornerRadius::same(theme::R_SM))
                        .min_size(egui::vec2(0.0, 30.0)),
                )
                .clicked()
            {
                action = ChecksAction::MeasureBufferbloatLoaded;
            }
        });

        ui.add_space(theme::SP_SM);
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!(
                    "Ping santai: {}",
                    state
                        .bb_idle_ms
                        .map(|m| format!("{m:.1} ms"))
                        .unwrap_or_else(|| "belum diukur".to_string())
                ))
                .color(theme::TEXT),
            );
            ui.label(RichText::new("·").color(theme::TEXT_MUTED));
            ui.label(
                RichText::new(format!(
                    "Ping saat beban: {}",
                    state
                        .bb_loaded_ms
                        .map(|m| format!("{m:.1} ms"))
                        .unwrap_or_else(|| "belum diukur".to_string())
                ))
                .color(theme::TEXT),
            );
        });

        if let (Some(idle), Some(loaded)) = (state.bb_idle_ms, state.bb_loaded_ms) {
            ui.add_space(theme::SP_SM);
            let (grade, delta) = classify_bufferbloat(idle, loaded);
            let (color, label, advice) = match grade {
                BufferbloatGrade::Normal => (
                    theme::OK,
                    "Aman",
                    "Antrean router sehat — lonjakan saat beban masih di bawah 30 ms.",
                ),
                BufferbloatGrade::Moderate => (
                    theme::WARN,
                    "Sedang",
                    "Ada antrean di router (30–100 ms). Aktifkan QoS / SQM (fq_codel atau CAKE) di router atau batasi unduhan saat bermain.",
                ),
                BufferbloatGrade::Severe => (
                    theme::BAD,
                    "Parah",
                    "Bufferbloat berat (>100 ms). Paket game tertahan di router saat jaringan sibuk; prioritaskan SQM/CAKE di router.",
                ),
            };
            theme::subtle_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    theme::status_pill(ui, color, label);
                    ui.label(RichText::new(format!("Kenaikan +{delta:.1} ms")).strong());
                });
                ui.add_space(theme::SP_XS);
                ui.label(RichText::new(advice).color(theme::TEXT_MUTED).size(theme::FS_LABEL));
            });
        }
    });

    ui.add_space(theme::SP_MD);

    // 2. DNS benchmark.
    theme::card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            theme::section_header(
                ui,
                "Benchmark DNS Lokal",
                Some("Mengukur kecepatan lookup domain awal/lobby (bukan ping UDP di dalam match)."),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let lbl = if state.dns_benchmark_loading {
                    "Menguji..."
                } else {
                    "Uji DNS"
                };
                if ui
                    .add_enabled(
                        !state.dns_benchmark_loading,
                        egui::Button::new(lbl)
                            .fill(theme::SURFACE_RAISED)
                            .stroke(egui::Stroke::new(1.0, theme::BORDER_STRONG))
                            .corner_radius(egui::CornerRadius::same(theme::R_SM))
                            .min_size(egui::vec2(0.0, 30.0)),
                    )
                    .clicked()
                {
                    action = ChecksAction::BenchmarkDns;
                }
            });
        });

        ui.add_space(theme::SP_SM);
        if state.dns_benchmark.is_empty() {
            ui.label(
                RichText::new("Klik 'Uji DNS' untuk membandingkan 1.1.1.1, 9.9.9.9, 8.8.8.8, dan OpenDNS.")
                    .color(theme::TEXT_MUTED)
                    .size(theme::FS_LABEL),
            );
        } else {
            let max_ms = state
                .dns_benchmark
                .iter()
                .filter_map(|(_, r)| *r)
                .fold(1.0_f32, f32::max);
            for (idx, (server, rtt)) in state.dns_benchmark.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.set_min_height(24.0);
                    ui.add_sized(
                        [130.0, 20.0],
                        egui::Label::new(RichText::new(server).color(theme::TEXT)),
                    );
                    let frac = rtt
                        .map(|ms| (ms / max_ms).clamp(0.06, 1.0))
                        .unwrap_or(0.0);
                    let bar_color = if idx == 0 && rtt.is_some() {
                        theme::OK
                    } else if rtt.is_some() {
                        theme::INFO
                    } else {
                        theme::BORDER_STRONG
                    };
                    let (bar_rect, _) =
                        ui.allocate_exact_size(egui::vec2(180.0, 8.0), egui::Sense::hover());
                    ui.painter()
                        .rect_filled(bar_rect, 4.0, theme::SURFACE_SUBTLE);
                    if frac > 0.0 {
                        let fill_rect = egui::Rect::from_min_size(
                            bar_rect.min,
                            egui::vec2(bar_rect.width() * frac, bar_rect.height()),
                        );
                        ui.painter().rect_filled(fill_rect, 4.0, bar_color);
                    }
                    match rtt {
                        Some(ms) => {
                            ui.label(RichText::new(format!("{ms:.1} ms")).strong());
                            if idx == 0 {
                                theme::status_pill(ui, theme::OK, "Tercepat");
                            }
                        }
                        None => {
                            ui.label(RichText::new("Timeout").color(theme::TEXT_MUTED));
                        }
                    }
                });
            }
        }
    });

    ui.add_space(theme::SP_MD);

    // 3. Read-only Cloudflare WARP status.
    theme::card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            theme::section_header(
                ui,
                "Status Cloudflare WARP (Read-Only)",
                Some(
                    "DPing hanya membaca status WARP. Pada beberapa ISP WARP memperbaiki rute, pada sebagian lain justru menambah latensi.",
                ),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let lbl = if state.warp_loading {
                    "Memeriksa..."
                } else {
                    "Cek Status WARP"
                };
                if ui
                    .add_enabled(
                        !state.warp_loading,
                        egui::Button::new(lbl)
                            .fill(theme::SURFACE_RAISED)
                            .stroke(egui::Stroke::new(1.0, theme::BORDER_STRONG))
                            .corner_radius(egui::CornerRadius::same(theme::R_SM))
                            .min_size(egui::vec2(0.0, 30.0)),
                    )
                    .clicked()
                {
                    action = ChecksAction::CheckWarp;
                }
            });
        });

        ui.add_space(theme::SP_SM);
        match &state.warp_state {
            None => {
                ui.label(
                    RichText::new("Belum diperiksa.")
                        .color(theme::TEXT_MUTED)
                        .size(theme::FS_LABEL),
                );
            }
            Some(WarpState::NotInstalled) => {
                theme::status_pill(ui, theme::TEXT_MUTED, "Tidak terpasang");
            }
            Some(WarpState::Connected) => {
                theme::status_pill(ui, theme::INFO, "Terhubung");
            }
            Some(WarpState::Connecting) => {
                theme::status_pill(ui, theme::WARN, "Menyambungkan");
            }
            Some(WarpState::Disconnected) => {
                theme::status_pill(ui, theme::TEXT_MUTED, "Terputus");
            }
            Some(WarpState::Disconnecting) => {
                theme::status_pill(ui, theme::WARN, "Memutus koneksi");
            }
            Some(WarpState::Unknown(msg)) => {
                theme::status_pill(ui, theme::WARN, &format!("Tidak diketahui: {msg}"));
            }
        }
    });

    ui.add_space(theme::SP_MD);

    // 4. Honest scope guide table.
    theme::card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        theme::section_header(
            ui,
            "Panduan Singkat: Apa yang Bisa & Tidak Bisa Diperbaiki DPing",
            None,
        );
        ui.add_space(theme::SP_SM);
        egui::Grid::new("scope_guide_grid")
            .num_columns(3)
            .spacing([theme::SP_LG, theme::SP_SM])
            .striped(true)
            .show(ui, |ui| {
                ui.label(RichText::new("Gejala").color(theme::TEXT_MUTED).strong());
                ui.label(RichText::new("Akar Masalah Umum").color(theme::TEXT_MUTED).strong());
                ui.label(RichText::new("Langkah Terbaik").color(theme::TEXT_MUTED).strong());
                ui.end_row();

                ui.label("Ping naik saat unduhan");
                ui.label("Bufferbloat router / Wi-Fi");
                ui.label("Aktifkan SQM/CAKE atau jeda unduhan latar");
                ui.end_row();

                ui.label("Ping tinggi walau santai");
                ui.label("Jalur ISP atau VPN aktif");
                ui.label("Matikan VPN/tunnel atau cek rute ke ISP");
                ui.end_row();

                ui.label("Ping bagus tapi putus-putus");
                ui.label("Sinyal Wi-Fi / scan berkala");
                ui.label("Aktifkan jeda scan Wi-Fi atau pakai kabel LAN");
                ui.end_row();
            });
    });

    action
}
