use eframe::egui::{self, RichText};

use crate::engine::EngineMode;
use crate::win::adapter::{
    AbBenchResult, BufferbloatGrade, WarpState, classify_bufferbloat,
};

use super::DpingUiState;
use super::theme;

pub(crate) enum ChecksAction {
    None,
    BenchmarkDns,
    ApplyDns(Vec<String>),
    RestoreDns,
    MeasureBufferbloatIdle,
    MeasureBufferbloatLoaded,
    MeasureConnAbA,
    MeasureConnAbB,
    CheckWarp,
    ToggleWarp(bool),
    OpenWarpDownload,
    RunWarpAbTest,
    OpenRouterPage,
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
                    "Ada antrean di router (30–100 ms). Jeda unduhan/streaming di perangkat lain saat bermain, atau aktifkan fitur pengatur antrean (QoS/SQM) di halaman router.",
                ),
                BufferbloatGrade::Severe => (
                    theme::BAD,
                    "Parah",
                    "Antrean router cukup parah (>100 ms). Paket game tertahan di belakang unduhan besar; jeda unduhan atau aktifkan fitur QoS/SQM di halaman router.",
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

    // 2. DNS benchmark + ON/OFF apply to active Wi-Fi/network adapter.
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

    let is_limited = state
        .status
        .as_ref()
        .is_some_and(|s| s.mode == EngineMode::LimitedUserMode);
    let active_dns = state
        .status
        .as_ref()
        .map(|s| s.active_dns_override.clone())
        .unwrap_or_default();
    let active_iface = state
        .status
        .as_ref()
        .and_then(|s| s.active_dns_interface.clone());
    let fastest_dns = state
        .dns_benchmark
        .iter()
        .find_map(|(srv, rtt)| rtt.map(|_| srv.clone()));

    // ON/OFF master toggle card for applying fastest DNS to the connected Wi-Fi / adapter.
    theme::card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        let mut dns_on = !active_dns.is_empty();
        let can_toggle = !is_limited && (dns_on || fastest_dns.is_some());
        let toggle_title = if dns_on {
            match &active_iface {
                Some(iface) => format!("DNS Kustom Aktif: {} ({iface})", active_dns.join(", ")),
                None => format!("DNS Kustom Aktif: {}", active_dns.join(", ")),
            }
        } else if let Some(best) = &fastest_dns {
            format!("Terapkan DNS Tercepat ({best}) ke Wi-Fi")
        } else {
            "Terapkan DNS Tercepat ke Wi-Fi".to_string()
        };
        let toggle_desc = if is_limited {
            "Membutuhkan Mode Admin untuk mengubah DNS adapter aktif."
        } else if !dns_on && fastest_dns.is_none() {
            "Klik 'Uji DNS' dulu agar DPing tahu server DNS tercepat di jaringan Anda."
        } else {
            "Menerapkan DNS ke adapter aktif (Wi-Fi/LAN). Otomatis kembali ke awal saat dimatikan atau DPing keluar."
        };

        ui.horizontal(|ui| {
            ui.set_min_height(40.0);
            let max_text_w = (ui.available_width() - 60.0).max(160.0);
            ui.allocate_ui_with_layout(
                egui::vec2(max_text_w, 0.0),
                egui::Layout::top_down(egui::Align::LEFT),
                |ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.label(
                        RichText::new(toggle_title)
                            .color(if dns_on { theme::OK } else { theme::TEXT })
                            .size(theme::FS_BODY)
                            .strong(),
                    );
                    ui.label(
                        RichText::new(toggle_desc)
                            .color(theme::TEXT_MUTED)
                            .size(theme::FS_CAPTION),
                    );
                },
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add_enabled_ui(can_toggle, |ui| {
                    if theme::toggle_switch(ui, &mut dns_on).changed() {
                        if dns_on {
                            if let Some(best) = &fastest_dns {
                                action = ChecksAction::ApplyDns(vec![best.clone()]);
                            }
                        } else {
                            action = ChecksAction::RestoreDns;
                        }
                    }
                });
            });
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
            let is_applied = active_dns.iter().any(|s| s == server);
            ui.horizontal(|ui| {
                ui.set_min_height(28.0);
                ui.add_sized(
                    [125.0, 20.0],
                    egui::Label::new(RichText::new(server).color(theme::TEXT)),
                );
                let frac = rtt
                    .map(|ms| (ms / max_ms).clamp(0.06, 1.0))
                    .unwrap_or(0.0);
                let bar_color = if is_applied || (idx == 0 && rtt.is_some()) {
                    theme::OK
                } else if rtt.is_some() {
                    theme::ACCENT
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
                        ui.add_sized(
                            [60.0, 20.0],
                            egui::Label::new(RichText::new(format!("{ms:.1} ms")).strong()),
                        );
                        if idx == 0 {
                            theme::status_pill(ui, theme::OK, "Tercepat");
                        }
                    }
                    None => {
                        ui.label(RichText::new("Timeout").color(theme::TEXT_MUTED));
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if is_applied {
                        theme::status_pill(ui, theme::OK, "Aktif");
                    } else if rtt.is_some()
                        && ui
                            .add_enabled(
                                !is_limited,
                                egui::Button::new("Pakai")
                                    .fill(theme::SURFACE_RAISED)
                                    .stroke(egui::Stroke::new(1.0, theme::BORDER_STRONG))
                                    .corner_radius(egui::CornerRadius::same(theme::R_SM))
                                    .min_size(egui::vec2(58.0, 24.0)),
                            )
                            .clicked()
                    {
                        action = ChecksAction::ApplyDns(vec![server.clone()]);
                    }
                });
            });
        }
    }

    theme::section_divider(ui);

    // 2b. Guided 30-second A/B Connection Benchmark (e.g. Wi-Fi vs LAN/Hotspot).
    theme::section_header(
        ui,
        "Uji A/B Koneksi (30 detik)",
        Some("Bandingkan stabilitas Koneksi A (15 dtk, mis. Wi-Fi) vs Koneksi B (15 dtk, mis. LAN atau Hotspot HP) ke target 1.1.1.1."),
    );
    ui.add_space(theme::SP_SM);
    theme::card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        let busy = state.conn_ab_loading.is_some();
        ui.horizontal_wrapped(|ui| {
            let lbl_a = if state.conn_ab_loading == Some(false) {
                "Mengukur A (~15 dtk)..."
            } else {
                "1. Ukur Koneksi A (15 dtk)"
            };
            let lbl_b = if state.conn_ab_loading == Some(true) {
                "Mengukur B (~15 dtk)..."
            } else {
                "2. Ukur Koneksi B (15 dtk)"
            };
            if ui
                .add_enabled(
                    !busy,
                    egui::Button::new(RichText::new(lbl_a).color(egui::Color32::WHITE).strong())
                        .fill(theme::ACCENT)
                        .stroke(egui::Stroke::new(1.0, theme::ACCENT_HOVER))
                        .corner_radius(egui::CornerRadius::same(theme::R_SM))
                        .min_size(egui::vec2(0.0, 32.0)),
                )
                .clicked()
            {
                action = ChecksAction::MeasureConnAbA;
            }
            if ui
                .add_enabled(
                    !busy,
                    egui::Button::new(lbl_b)
                        .fill(theme::SURFACE_RAISED)
                        .stroke(egui::Stroke::new(1.0, theme::BORDER_STRONG))
                        .corner_radius(egui::CornerRadius::same(theme::R_SM))
                        .min_size(egui::vec2(0.0, 30.0)),
                )
                .clicked()
            {
                action = ChecksAction::MeasureConnAbB;
            }
        });
        if state.conn_ab_a.is_some() || state.conn_ab_b.is_some() {
            ui.add_space(theme::SP_SM);
            render_ab_summary_row(ui, "Koneksi A", state.conn_ab_a.as_ref());
            render_ab_summary_row(ui, "Koneksi B", state.conn_ab_b.as_ref());
            if let (Some(a), Some(b)) = (&state.conn_ab_a, &state.conn_ab_b) {
                ui.add_space(theme::SP_XS);
                let delta = b.avg_ms - a.avg_ms;
                let (color, verdict) = if b.loss_pct + 0.5 < a.loss_pct || delta <= -3.0 {
                    (
                        theme::OK,
                        format!(
                            "Koneksi B lebih stabil/cepat (avg {:+.1} ms, loss {:.1}% vs {:.1}%).",
                            delta, b.loss_pct, a.loss_pct
                        ),
                    )
                } else if a.loss_pct + 0.5 < b.loss_pct || delta >= 3.0 {
                    (
                        theme::WARN,
                        format!(
                            "Koneksi A lebih baik (B avg {:+.1} ms, loss {:.1}% vs {:.1}%).",
                            delta, b.loss_pct, a.loss_pct
                        ),
                    )
                } else {
                    (
                        theme::INFO,
                        "Performa Koneksi A dan B hampir sama — jika masih lag, kemungkinan dari rute ISP atau server.".to_string(),
                    )
                };
                ui.label(RichText::new(verdict).color(color).size(theme::FS_LABEL).strong());
            }
        }
    });

    theme::section_divider(ui);

    // 3. Cloudflare WARP controls + A/B ping comparison (via official warp-cli, zero bundled drivers).
    ui.horizontal(|ui| {
        theme::section_header(
            ui,
            "Kontrol Cloudflare WARP",
            Some("Menggunakan warp-cli resmi (tanpa membundel driver VPN ke DPing). Pada sebagian ISP memperbaiki rute, pada sebagian lain menambah ping."),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let lbl = if state.warp_loading {
                "Memeriksa..."
            } else {
                "Cek Status"
            };
            if ui
                .add_enabled(
                    !state.warp_loading && !state.warp_ab_loading,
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

    theme::card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            match &state.warp_state {
                None => {
                    ui.label(
                        RichText::new("Belum diperiksa — klik 'Cek Status'.")
                            .color(theme::TEXT_MUTED)
                            .size(theme::FS_LABEL),
                    );
                }
                Some(WarpState::NotInstalled) => {
                    theme::status_pill(ui, theme::TEXT_MUTED, "Tidak terpasang");
                    if theme::primary_button(ui, "Unduh Cloudflare WARP Resmi").clicked() {
                        action = ChecksAction::OpenWarpDownload;
                    }
                }
                Some(WarpState::Connected) => {
                    theme::status_pill(ui, theme::OK, "Terhubung");
                    if ui
                        .add_enabled(
                            !state.warp_loading && !state.warp_ab_loading,
                            egui::Button::new("Matikan WARP"),
                        )
                        .clicked()
                    {
                        action = ChecksAction::ToggleWarp(false);
                    }
                }
                Some(WarpState::Connecting) => {
                    theme::status_pill(ui, theme::WARN, "Menyambungkan");
                }
                Some(WarpState::Disconnected) => {
                    theme::status_pill(ui, theme::TEXT_MUTED, "Terputus");
                    if ui
                        .add_enabled(
                            !state.warp_loading && !state.warp_ab_loading,
                            egui::Button::new(
                                RichText::new("Nyalakan WARP")
                                    .color(egui::Color32::WHITE)
                                    .strong(),
                            )
                            .fill(theme::ACCENT)
                            .stroke(egui::Stroke::new(1.0, theme::ACCENT_HOVER))
                            .corner_radius(egui::CornerRadius::same(theme::R_SM))
                            .min_size(egui::vec2(0.0, 30.0)),
                        )
                        .clicked()
                    {
                        action = ChecksAction::ToggleWarp(true);
                    }
                }
                Some(WarpState::Disconnecting) => {
                    theme::status_pill(ui, theme::WARN, "Memutus koneksi");
                }
                Some(WarpState::Unknown(msg)) => {
                    theme::status_pill(ui, theme::WARN, &format!("Tidak diketahui: {msg}"));
                }
            }

            if matches!(
                state.warp_state,
                Some(WarpState::Connected | WarpState::Disconnected)
            ) {
                let ab_lbl = if state.warp_ab_loading {
                    "Menguji Tanpa vs Pakai WARP..."
                } else {
                    "Uji A/B Ping: Tanpa vs Pakai WARP"
                };
                if ui
                    .add_enabled(
                        !state.warp_loading && !state.warp_ab_loading,
                        egui::Button::new(ab_lbl)
                            .fill(theme::SURFACE_RAISED)
                            .stroke(egui::Stroke::new(1.0, theme::BORDER_STRONG))
                            .corner_radius(egui::CornerRadius::same(theme::R_SM))
                            .min_size(egui::vec2(0.0, 30.0)),
                    )
                    .clicked()
                {
                    action = ChecksAction::RunWarpAbTest;
                }
            }
        });

        if state.config.keep_warp_enabled {
            ui.add_space(theme::SP_XS);
            ui.label(
                RichText::new("Disinkronkan: WARP tidak akan ikut dimatikan oleh tombol 'Matikan Semua VPN/Tunnel'.")
                    .color(theme::INFO)
                    .size(theme::FS_CAPTION),
            );
        }

        if let Some(ab) = &state.warp_ab_result {
            ui.add_space(theme::SP_SM);
            theme::subtle_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                render_ab_summary_row(ui, "Tanpa WARP", Some(&ab.without_warp));
                render_ab_summary_row(ui, "Pakai WARP", Some(&ab.with_warp));
                let delta = ab.with_warp.avg_ms - ab.without_warp.avg_ms;
                let (color, verdict) =
                    if ab.with_warp.loss_pct + 0.5 < ab.without_warp.loss_pct || delta <= -2.5 {
                        (
                            theme::OK,
                            format!(
                                "WARP lebih cepat ({delta:+.1} ms) — disarankan Nyalakan WARP."
                            ),
                        )
                    } else if delta >= 2.5 || ab.with_warp.loss_pct > ab.without_warp.loss_pct + 0.5
                    {
                        (
                            theme::WARN,
                            format!(
                                "Tanpa WARP lebih baik (WARP {delta:+.1} ms) — disarankan Matikan WARP."
                            ),
                        )
                    } else {
                        (
                            theme::INFO,
                            format!("Perbedaan minimal ({delta:+.1} ms) di jaringan ini."),
                        )
                    };
                ui.label(RichText::new(verdict).color(color).size(theme::FS_LABEL).strong());
            });
        }
    });

    theme::section_divider(ui);

    // 4. Honest scope guide (beginner-friendly copy + router shortcut).
    ui.horizontal(|ui| {
        theme::section_header(
            ui,
            "Panduan Singkat",
            Some("SQM/QoS adalah fitur pengatur antrean di dalam router agar unduhan besar tidak mengganggu paket game. Fitur ini tidak bisa diubah dari Windows."),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if theme::secondary_button(ui, "Buka Halaman Router").clicked() {
                action = ChecksAction::OpenRouterPage;
            }
        });
    });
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
            ui.label("Antrean padat di router / Wi-Fi");
            ui.label("Jeda unduhan latar atau aktifkan QoS/SQM di router");
            ui.end_row();

            ui.label("Ping tinggi walau santai");
            ui.label("Jalur ISP atau VPN aktif");
            ui.label("Matikan VPN/tunnel atau hubungi ISP");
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

    if state.config.keep_warp_enabled {
        theme::callout_frame(theme::INFO).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new(
                    "Cloudflare WARP sedang ditandai aktif dari halaman Cek Koneksi dan akan dilewati saat menekan 'Matikan Semua VPN/Tunnel'.",
                )
                .color(theme::TEXT)
                .size(theme::FS_LABEL),
            );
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

fn render_ab_summary_row(ui: &mut egui::Ui, label: &str, result: Option<&AbBenchResult>) {
    let text = match result {
        Some(r) => format!(
            "{label}: avg {:.1} ms · p95 {:.1} ms · max {:.1} ms · jitter {:.1} ms · loss {:.1}% ({} sampel)",
            r.avg_ms, r.p95_ms, r.max_ms, r.jitter_ms, r.loss_pct, r.samples
        ),
        None => format!("{label}: belum diukur"),
    };
    ui.label(RichText::new(text).color(theme::TEXT).size(theme::FS_LABEL));
}
