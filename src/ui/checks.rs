use eframe::egui::{self, RichText};

use crate::engine::EngineMode;
use crate::win::adapter::{BufferbloatGrade, WarpState, classify_bufferbloat};

use super::DpingUiState;
use super::theme;

pub(crate) enum ChecksAction {
    None,
    BenchmarkDns,
    MeasureBufferbloatIdle,
    MeasureBufferbloatLoaded,
    CheckWarp,
    DisableVpns,
    RestoreVpns,
    Elevate,
}

pub(crate) fn render(ui: &mut egui::Ui, state: &DpingUiState) -> ChecksAction {
    let mut action = ChecksAction::None;

    // 1. Bufferbloat guided check.
    theme::section_header(
        ui,
        "Uji Bufferbloat",
        Some("Bandingkan ping santai vs saat ada unduhan/speedtest (target 1.1.1.1). DPing tidak menyedot kuota Anda."),
    );
    ui.add_space(theme::SP_SM);

    theme::card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            let idle_label = if state.bb_idle_loading {
                "Mengukur santai..."
            } else {
                "1. Ukur Ping Santai"
            };
            let loaded_label = if state.bb_loaded_loading {
                "Mengukur saat beban..."
            } else {
                "2. Ukur Saat Beban"
            };
            if ui
                .add_enabled(
                    !state.bb_idle_loading && !state.bb_loaded_loading,
                    egui::Button::new(RichText::new(idle_label).color(egui::Color32::WHITE).strong())
                        .fill(theme::ACCENT)
                        .stroke(egui::Stroke::new(1.0, theme::ACCENT_HOVER))
                        .corner_radius(egui::CornerRadius::same(theme::R_SM))
                        .min_size(egui::vec2(0.0, 32.0)),
                )
                .clicked()
            {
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
            ui.label(RichText::new("·").color(theme::TEXT_DIM));
            ui.label(
                RichText::new(format!(
                    "Saat beban: {}",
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
                    "Ada antrean di router (30–100 ms). Aktifkan QoS / SQM (fq_codel/CAKE) atau jeda unduhan saat bermain.",
                ),
                BufferbloatGrade::Severe => (
                    theme::BAD,
                    "Parah",
                    "Bufferbloat berat (>100 ms). Paket game tertahan di router saat jaringan sibuk; prioritaskan SQM/CAKE.",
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

    theme::section_divider(ui);

    // 2. DNS benchmark.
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
                ui.set_min_height(26.0);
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
                    theme::ACCENT
                } else {
                    theme::BORDER_STRONG
                };
                let (bar_rect, _) =
                    ui.allocate_exact_size(egui::vec2(200.0, 8.0), egui::Sense::hover());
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

    theme::section_divider(ui);

    // 3. Read-only Cloudflare WARP status.
    ui.horizontal(|ui| {
        theme::section_header(
            ui,
            "Status Cloudflare WARP (Read-Only)",
            Some("Hanya membaca status WARP. Pada sebagian ISP memperbaiki rute, pada sebagian lain menambah latensi."),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let lbl = if state.warp_loading {
                "Memeriksa..."
            } else {
                "Cek Status"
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
        Some(WarpState::NotInstalled) => theme::status_pill(ui, theme::TEXT_MUTED, "Tidak terpasang"),
        Some(WarpState::Connected) => theme::status_pill(ui, theme::INFO, "Terhubung"),
        Some(WarpState::Connecting) => theme::status_pill(ui, theme::WARN, "Menyambungkan"),
        Some(WarpState::Disconnected) => theme::status_pill(ui, theme::TEXT_MUTED, "Terputus"),
        Some(WarpState::Disconnecting) => theme::status_pill(ui, theme::WARN, "Memutus koneksi"),
        Some(WarpState::Unknown(msg)) => {
            theme::status_pill(ui, theme::WARN, &format!("Tidak diketahui: {msg}"))
        }
    }

    theme::section_divider(ui);

    // 4. Honest scope guide.
    theme::section_header(ui, "Panduan Singkat", None);
    ui.add_space(theme::SP_SM);
    egui::Grid::new("scope_guide_grid")
        .num_columns(3)
        .spacing([theme::SP_LG, theme::SP_SM])
        .striped(true)
        .show(ui, |ui| {
            ui.label(RichText::new("Gejala").color(theme::TEXT_DIM).strong());
            ui.label(RichText::new("Akar Masalah").color(theme::TEXT_DIM).strong());
            ui.label(RichText::new("Langkah Terbaik").color(theme::TEXT_DIM).strong());
            ui.end_row();

            ui.label("Ping naik saat unduhan");
            ui.label("Bufferbloat router / Wi-Fi");
            ui.label("Aktifkan SQM/CAKE atau jeda unduhan");
            ui.end_row();

            ui.label("Ping tinggi walau santai");
            ui.label("Jalur ISP atau VPN aktif");
            ui.label("Matikan VPN/tunnel atau cek rute ISP");
            ui.end_row();

            ui.label("Ping bagus tapi putus-putus");
            ui.label("Sinyal Wi-Fi / scan berkala");
            ui.label("Jeda scan Wi-Fi atau gunakan kabel LAN");
            ui.end_row();
        });

    action
}

/// Dedicated Discord-style page for inspecting and toggling detected VPN/tunnel apps & services.
pub(crate) fn render_vpn_page(ui: &mut egui::Ui, state: &DpingUiState) -> ChecksAction {
    let mut action = ChecksAction::None;

    let Some(status) = &state.status else {
        theme::card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("Menunggu koneksi ke layanan latar belakang DPing...").color(theme::TEXT_MUTED));
        });
        return action;
    };

    let is_limited = status.mode == EngineMode::LimitedUserMode;
    let vpn_advice: Vec<&String> = status
        .recommended_actions
        .iter()
        .filter(|r| {
            let low = r.to_ascii_lowercase();
            low.contains("vpn") || low.contains("tunnel")
        })
        .collect();

    theme::section_header(
        ui,
        "Kontrol VPN & Tunnel",
        Some(
            "Menonaktifkan sementara layanan/proses VPN atau tunnel (Radmin, Netbird, Hamachi, ZeroTier, WARP, WireGuard, OpenVPN, dll.) dan memulihkannya otomatis saat selesai.",
        ),
    );
    ui.add_space(theme::SP_MD);

    if is_limited {
        theme::callout_frame(theme::WARN).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Butuh izin Admin untuk menghentikan dan menyalakan kembali layanan Windows VPN/tunnel.")
                        .color(theme::TEXT),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if theme::primary_button(ui, "Aktifkan Admin").clicked() {
                        action = ChecksAction::Elevate;
                    }
                });
            });
        });
        ui.add_space(theme::SP_MD);
    }

    theme::card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        if status.vpn_disabled_names.is_empty() && vpn_advice.is_empty() {
            ui.label(
                RichText::new("Tidak ada VPN/tunnel yang sedang dijeda DPing")
                    .color(theme::TEXT)
                    .size(theme::FS_EMPHASIS)
                    .strong(),
            );
            ui.add_space(theme::SP_XS);
            ui.label(
                RichText::new("Klik tombol di bawah untuk memindai & mematikan sementara layanan/proses VPN/tunnel aktif.")
                    .color(theme::TEXT_MUTED)
                    .size(theme::FS_LABEL),
            );
        } else {
            if !vpn_advice.is_empty() {
                ui.label(
                    RichText::new("Terdeteksi Aktif")
                        .color(theme::WARN)
                        .size(theme::FS_EMPHASIS)
                        .strong(),
                );
                for adv in &vpn_advice {
                    ui.label(RichText::new(format!("• {adv}")).color(theme::TEXT));
                }
            }
            if !status.vpn_disabled_names.is_empty() {
                if !vpn_advice.is_empty() {
                    ui.add_space(theme::SP_SM);
                }
                ui.label(
                    RichText::new(format!(
                        "Sedang Dijeda DPing ({})",
                        status.vpn_disabled_names.len()
                    ))
                    .color(theme::INFO)
                    .size(theme::FS_EMPHASIS)
                    .strong(),
                );
                for name in &status.vpn_disabled_names {
                    ui.label(RichText::new(format!("• {name}")).color(theme::TEXT));
                }
            }
        }

        ui.add_space(theme::SP_MD);
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    !is_limited,
                    egui::Button::new(
                        RichText::new("Matikan Semua VPN/Tunnel")
                            .color(egui::Color32::WHITE)
                            .strong(),
                    )
                    .fill(theme::ACCENT)
                    .stroke(egui::Stroke::new(1.0, theme::ACCENT_HOVER))
                    .corner_radius(egui::CornerRadius::same(theme::R_SM))
                    .min_size(egui::vec2(0.0, 32.0)),
                )
                .clicked()
            {
                action = ChecksAction::DisableVpns;
            }
            if !status.vpn_disabled_names.is_empty()
                && theme::secondary_button(
                    ui,
                    &format!(
                        "Nyalakan Kembali VPN/Tunnel ({})",
                        status.vpn_disabled_names.len()
                    ),
                )
                .clicked()
            {
                action = ChecksAction::RestoreVpns;
            }
        });
    });

    theme::section_divider(ui);

    ui.label(
        RichText::new("Catatan Keamanan")
            .color(theme::TEXT_MUTED)
            .size(theme::FS_LABEL)
            .strong(),
    );
    ui.add_space(theme::SP_XS);
    ui.label(
        RichText::new("Layanan inti Windows, DNS/DHCP/WLAN, Windows Defender, anti-cheat (vgc/vgk), game aktif, dan safelist ketat tidak pernah disentuh. Semua perubahan dicatat di snapshot.json dan dipulihkan otomatis saat DPing ditutup.")
            .color(theme::TEXT_MUTED)
            .size(theme::FS_LABEL),
    );

    action
}
