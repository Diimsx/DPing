use eframe::egui::{self, Color32, RichText, Stroke};
use egui_plot::{Legend, Line, MarkerShape, Plot, PlotPoints, Points};

use crate::engine::{EngineStatusSnapshot, TrayIndicator};

use super::theme::{self, IconKind};
use super::{DpingUiState, format_status_badges};

pub(crate) enum DashboardAction {
    None,
    Elevate,
    DisableVpns,
    RestoreVpns,
    OpenChecks,
    OpenGames,
    OpenVpn,
    OpenSafelist,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PathNode {
    pub title: &'static str,
    pub value: String,
    pub color: Color32,
}

/// Builds the 3-node summary strip (`PC -> Router -> Server Game`) from the latest snapshot.
pub(crate) fn build_path_strip(status: &EngineStatusSnapshot) -> [PathNode; 3] {
    let pc_color = if !status.vpn_disabled_names.is_empty() || status.wifi_scan_paused {
        theme::INFO
    } else if status.active_game.is_some() {
        theme::OK
    } else {
        theme::TEXT_MUTED
    };
    let pc_val = if !status.vpn_disabled_names.is_empty() {
        format!("{} VPN dijeda", status.vpn_disabled_names.len())
    } else if status.wifi_scan_paused {
        "Scan Wi-Fi dijeda".to_string()
    } else if status.active_game.is_some() {
        "Terjaga".to_string()
    } else {
        "Siaga".to_string()
    };

    let last_gw = status
        .latest_report
        .as_ref()
        .and_then(|r| r.timeline.iter().rev().find_map(|p| p.gateway_rtt_ms));
    let (router_val, router_color) = match last_gw {
        Some(ms) if ms >= 35.0 => (format!("{ms:.0} ms (tinggi)"), theme::WARN),
        Some(ms) => (format!("{ms:.0} ms"), theme::OK),
        None => ("Belum diukur".to_string(), theme::TEXT_MUTED),
    };

    let (srv_val, srv_color) = match status.current_ping_ms {
        Some(ms) if status.current_loss_pct >= 2.0 => (format!("{ms:.0} ms (loss)"), theme::BAD),
        Some(ms) if status.tray == TrayIndicator::ExternalOrActionRed => {
            (format!("{ms:.0} ms (gangguan)"), theme::BAD)
        }
        Some(ms) if status.tray == TrayIndicator::MitigatedYellow => {
            (format!("{ms:.0} ms (fluktuasi)"), theme::WARN)
        }
        Some(ms) => (format!("{ms:.0} ms"), theme::OK),
        None => ("Menunggu game".to_string(), theme::TEXT_MUTED),
    };

    [
        PathNode {
            title: "PC Lokal",
            value: pc_val,
            color: pc_color,
        },
        PathNode {
            title: "Router / Wi-Fi",
            value: router_val,
            color: router_color,
        },
        PathNode {
            title: "Server Game",
            value: srv_val,
            color: srv_color,
        },
    ]
}

pub(crate) fn render(ui: &mut egui::Ui, state: &mut DpingUiState) -> DashboardAction {
    let mut action = DashboardAction::None;

    let Some(status) = state.status.clone() else {
        theme::section_header(ui, "Status Koneksi", None);
        ui.add_space(theme::SP_SM);
        theme::card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new("Menghubungkan ke layanan latar belakang DPing...")
                    .color(theme::TEXT)
                    .size(theme::FS_EMPHASIS)
                    .strong(),
            );
            ui.add_space(theme::SP_XS);
            ui.label(
                RichText::new("Jendela ini akan terisi otomatis dalam beberapa detik.")
                    .color(theme::TEXT_MUTED)
                    .size(theme::FS_LABEL),
            );
            if let Some(err) = &state.daemon_error {
                ui.add_space(theme::SP_SM);
                ui.label(RichText::new(err).color(theme::WARN).size(theme::FS_LABEL));
            }
        });
        return action;
    };

    let badges = format_status_badges(&status);

    // Limited mode callout.
    if let Some(banner) = &badges.mode_banner {
        theme::callout_frame(theme::WARN).show(ui, |ui| {
            ui.set_width(ui.available_width());
            let left_w = (ui.available_width() - 150.0).max(180.0);
            ui.horizontal(|ui| {
                ui.allocate_ui_with_layout(
                    egui::vec2(left_w, 0.0),
                    egui::Layout::top_down(egui::Align::LEFT),
                    |ui| {
                        ui.set_width(left_w);
                        ui.label(RichText::new("Mode Terbatas").color(theme::WARN).strong());
                        ui.add(
                            egui::Label::new(
                                RichText::new(banner)
                                    .color(theme::TEXT_MUTED)
                                    .size(theme::FS_LABEL),
                            )
                            .wrap(),
                        );
                    },
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if theme::primary_button(ui, "Aktifkan Admin").clicked() {
                        action = DashboardAction::Elevate;
                    }
                });
            });
        });
        ui.add_space(theme::SP_MD);
    }

    let (status_color, pill_text) = match status.tray {
        TrayIndicator::IdleGray => (theme::TEXT_MUTED, "Siaga"),
        TrayIndicator::GuardingGreen => (theme::OK, "Stabil"),
        TrayIndicator::MitigatedYellow => (theme::WARN, "Diredam"),
        TrayIndicator::ExternalOrActionRed => (theme::BAD, "Perlu Tindakan"),
    };

    let headline = if status.status_headline.is_empty() {
        badges.tray_summary.clone()
    } else {
        status.status_headline.clone()
    };

    // 1. Current Status card (mirrors Discord's `Current Game` card).
    theme::section_header_with_right(ui, "Status Saat Ini", None, 130.0, |ui| {
        theme::status_pill(ui, status_color, pill_text);
    });
    ui.add_space(theme::SP_SM);

    theme::card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(
            RichText::new(headline)
                .color(theme::TEXT)
                .size(theme::FS_DISPLAY)
                .strong(),
        );
        ui.add_space(theme::SP_XS);
        ui.label(
            RichText::new(match status.tray {
                TrayIndicator::IdleGray => {
                    "DPing siap memantau otomatis begitu Anda membuka game terdaftar."
                }
                TrayIndicator::GuardingGreen => {
                    "Koneksi ke server game terpantau stabil tanpa gangguan lokal."
                }
                TrayIndicator::MitigatedYellow => {
                    "Lonjakan lokal terdeteksi dan sedang diredam sementara."
                }
                TrayIndicator::ExternalOrActionRed => {
                    "Ada indikasi gangguan rute ISP atau saran tindakan di bawah."
                }
            })
            .color(theme::TEXT_MUTED)
            .size(theme::FS_LABEL),
        );
        ui.add_space(theme::SP_MD);
        render_path_strip(ui, &build_path_strip(&status));
        if let Some(rssi) = &state.wifi_rssi {
            ui.add_space(theme::SP_SM);
            let rssi_color = match rssi.rssi_dbm {
                Some(dbm) if dbm < -70 => theme::BAD,
                Some(dbm) if dbm < -60 => theme::WARN,
                Some(_) => theme::OK,
                None => match rssi.signal_percent {
                    Some(p) if p < 60 => theme::BAD,
                    Some(p) if p < 75 => theme::WARN,
                    _ => theme::OK,
                },
            };
            let mut parts = Vec::new();
            if !rssi.band_label.is_empty() {
                parts.push(rssi.band_label.clone());
            }
            if let Some(ch) = rssi.channel {
                parts.push(format!("Ch {ch}"));
            }
            if let Some(sig) = rssi.signal_percent {
                parts.push(format!("Sinyal {sig}%"));
            }
            if let Some(dbm) = rssi.rssi_dbm {
                parts.push(format!("RSSI {dbm} dBm"));
            }
            let rssi_label = parts.join(" · ");
            ui.horizontal_wrapped(|ui| {
                theme::status_pill(
                    ui,
                    rssi_color,
                    match rssi.rssi_dbm {
                        Some(dbm) if dbm < -70 => "Wi-Fi Lemah",
                        Some(dbm) if dbm < -60 => "Wi-Fi Sedang",
                        _ => "Wi-Fi Kuat",
                    },
                );
                ui.label(
                    RichText::new(rssi_label)
                        .color(theme::TEXT_MUTED)
                        .size(theme::FS_LABEL),
                );
                if status.focus_mode_active {
                    theme::status_pill(ui, theme::INFO, "Mode Fokus Aktif");
                }
            });
            if matches!(rssi.rssi_dbm, Some(dbm) if dbm < -70) {
                ui.label(
                    RichText::new(
                        "Sinyal Wi-Fi < -70 dBm rentan memicu jitter/packet loss. Coba dekatkan router, kurangi penghalang, atau uji kabel LAN.",
                    )
                    .color(theme::WARN)
                    .size(theme::FS_CAPTION),
                );
            }
        } else if status.focus_mode_active {
            ui.add_space(theme::SP_SM);
            theme::status_pill(ui, theme::INFO, "Mode Fokus Aktif");
        }
    });

    ui.add_space(theme::SP_MD);

    // 2. 4-column metric tiles.
    let gap = theme::SP_SM;
    let total_w = ui.available_width();
    let card_w = ((total_w - gap * 3.0) / 4.0).max(115.0);
    let stats = status.latest_report.as_ref().map(|r| &r.latency_stats);
    let p_sub = stats.and_then(|s| match (s.p50_ms, s.p95_ms) {
        (Some(p50), Some(p95)) => Some(format!("p50 {p50:.0} / p95 {p95:.0}")),
        _ => None,
    });

    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = gap;
        theme::metric_cell(
            ui,
            "Game",
            status.active_game.as_deref().unwrap_or("Tidak ada"),
            Some(if status.active_game.is_some() {
                "Dipantau otomatis"
            } else {
                "Buka game untuk mulai"
            }),
            card_w,
        );
        theme::metric_cell(
            ui,
            "Ping Server",
            &status
                .current_ping_ms
                .map(|p| format!("{p:.1} ms"))
                .unwrap_or_else(|| "-".to_string()),
            p_sub.as_deref().or(Some("Belum ada sampel")),
            card_w,
        );
        theme::metric_cell(
            ui,
            "Jitter",
            &format!("{:.1} ms", status.current_jitter_ms),
            Some("Ideal < 10 ms"),
            card_w,
        );
        theme::metric_cell(
            ui,
            "Packet Loss",
            &format!("{:.1}%", status.current_loss_pct),
            Some("Target 0.0%"),
            card_w,
        );
    });

    // Contextual advice & VPN action bar.
    let has_vpn_advice = status.recommended_actions.iter().any(|r| {
        let low = r.to_ascii_lowercase();
        low.contains("vpn") || low.contains("tunnel")
    });
    if !status.recommended_actions.is_empty() || !status.vpn_disabled_names.is_empty() {
        ui.add_space(theme::SP_MD);
        let accent = if has_vpn_advice {
            theme::WARN
        } else {
            theme::INFO
        };
        theme::callout_frame(accent).show(ui, |ui| {
            ui.set_width(ui.available_width());
            if !status.recommended_actions.is_empty() {
                ui.label(
                    RichText::new("Tindakan yang Disarankan")
                        .color(theme::TEXT)
                        .size(theme::FS_EMPHASIS)
                        .strong(),
                );
                ui.add_space(theme::SP_XS);
                for rec in &status.recommended_actions {
                    ui.label(RichText::new(format!("• {rec}")).color(theme::TEXT));
                }
            }
            if !status.vpn_disabled_names.is_empty() {
                if !status.recommended_actions.is_empty() {
                    ui.add_space(theme::SP_SM);
                }
                ui.label(
                    RichText::new(format!(
                        "Sedang dijeda DPing ({}): {}",
                        status.vpn_disabled_names.len(),
                        status.vpn_disabled_names.join(", ")
                    ))
                    .color(theme::INFO)
                    .size(theme::FS_LABEL),
                );
            }
            if has_vpn_advice || !status.vpn_disabled_names.is_empty() {
                ui.add_space(theme::SP_SM);
                ui.horizontal(|ui| {
                    if has_vpn_advice {
                        let resp = if badges.mode_banner.is_none() {
                            theme::primary_button(ui, "Matikan Semua VPN/Tunnel")
                        } else {
                            theme::secondary_button(ui, "Matikan Semua VPN/Tunnel")
                        };
                        if resp.clicked() {
                            action = DashboardAction::DisableVpns;
                        }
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
                        action = DashboardAction::RestoreVpns;
                    }
                });
            }
        });
    }

    theme::section_divider(ui);

    // 3. Latency timeline.
    theme::section_header_with_right(
        ui,
        "Riwayat Latensi",
        Some("Router rumah (hijau) vs server game (biru)."),
        120.0,
        |ui| {
            if theme::secondary_button(ui, "Reset Zoom").clicked() {
                state.plot_reset_pending = true;
            }
        },
    );
    ui.add_space(theme::SP_SM);

    let current_session_id = status.latest_report.as_ref().map(|r| r.session_id.clone());
    if current_session_id != state.plot_session_id {
        state.plot_session_id = current_session_id;
        state.plot_had_data = false;
        state.plot_reset_pending = true;
    }

    let timeline = status
        .latest_report
        .as_ref()
        .map(|r| r.timeline.clone())
        .unwrap_or_default();
    let (anchor_pts, gw_pts, event_pts) = build_plot_series(&timeline);

    if anchor_pts.is_empty() && gw_pts.is_empty() {
        state.plot_had_data = false;
        theme::subtle_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.add_space(theme::SP_SM);
            ui.vertical_centered(|ui| {
                ui.label(RichText::new("Belum ada grafik latensi").color(theme::TEXT).strong());
                ui.label(
                    RichText::new("Masuk ke pertandingan game untuk merekam grafik, atau uji DNS dan bufferbloat.")
                        .color(theme::TEXT_MUTED)
                        .size(theme::FS_LABEL),
                );
                ui.add_space(theme::SP_SM);
                if badges.mode_banner.is_none()
                    && !has_vpn_advice
                    && theme::primary_button(ui, "Buka Cek Koneksi").clicked()
                {
                    action = DashboardAction::OpenChecks;
                }
            });
            ui.add_space(theme::SP_SM);
        });
    } else {
        let should_reset = state.plot_reset_pending || !state.plot_had_data;
        state.plot_had_data = true;
        state.plot_reset_pending = false;

        let mut plot = Plot::new("dping_latency_plot")
            .height(220.0)
            .x_axis_label("Waktu (detik)")
            .y_axis_label("Latensi (ms)")
            .include_y(0.0)
            .allow_scroll(false)
            .allow_double_click_reset(true)
            .legend(Legend::default());
        if should_reset {
            plot = plot.reset();
        }

        plot.show(ui, |plot_ui| {
            if anchor_pts.len() == 1 {
                plot_ui.points(
                    Points::new("Server Game", PlotPoints::from(anchor_pts))
                        .color(theme::ACCENT)
                        .radius(4.0),
                );
            } else if !anchor_pts.is_empty() {
                plot_ui.line(
                    Line::new("Server Game", PlotPoints::from(anchor_pts))
                        .color(theme::ACCENT)
                        .width(2.0),
                );
            }
            if gw_pts.len() == 1 {
                plot_ui.points(
                    Points::new("Router / Gateway", PlotPoints::from(gw_pts))
                        .color(theme::OK)
                        .radius(3.5),
                );
            } else if !gw_pts.is_empty() {
                plot_ui.line(
                    Line::new("Router / Gateway", PlotPoints::from(gw_pts))
                        .color(theme::OK)
                        .width(1.6),
                );
            }
            if !event_pts.is_empty() {
                plot_ui.points(
                    Points::new("Spike / Mitigasi", PlotPoints::from(event_pts))
                        .color(theme::WARN)
                        .shape(MarkerShape::Diamond)
                        .radius(5.0),
                );
            }
        });
    }

    if let Some(report) = &status.latest_report {
        ui.add_space(theme::SP_MD);
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!("Ringkasan Sesi: {}", report.game_name))
                    .color(theme::TEXT)
                    .strong(),
            );
            if report.latency_stats.samples > 0 {
                let s = &report.latency_stats;
                ui.label(
                    RichText::new(format!(
                        "· {} sampel · p50 {} · p95 {} · p99 {}",
                        s.samples,
                        fmt_opt_ms(s.p50_ms),
                        fmt_opt_ms(s.p95_ms),
                        fmt_opt_ms(s.p99_ms),
                    ))
                    .color(theme::TEXT_MUTED)
                    .size(theme::FS_LABEL),
                );
            }
        });
        if report.external_fault_detected {
            ui.label(
                RichText::new("Gangguan rute ISP terdeteksi — DPing tidak memaksakan tweak lokal.")
                    .color(theme::BAD)
                    .size(theme::FS_LABEL),
            );
        }
        if !report.actions_taken.is_empty() {
            ui.add_space(theme::SP_XS);
            for act in &report.actions_taken {
                ui.label(RichText::new(format!("• {act}")).color(theme::TEXT_MUTED).size(theme::FS_LABEL));
            }
        }
    }

    theme::section_divider(ui);

    // 3b. Active network/bandwidth apps (ETW bytes/sec in Admin game sessions, or live TCP count).
    theme::section_header_with_right(
        ui,
        "Aplikasi Jaringan Aktif",
        Some(if !status.top_bandwidth_apps.is_empty() {
            "Pemakaian upload/download real-time (ETW) di luar game & safelist."
        } else {
            "Aplikasi non-safelist dengan koneksi TCP aktif terbanyak saat ini."
        }),
        165.0,
        |ui| {
            if theme::secondary_button(ui, "Atur Safelist & Jeda").clicked() {
                action = DashboardAction::OpenSafelist;
            }
        },
    );
    ui.add_space(theme::SP_SM);
    theme::card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        if !status.top_bandwidth_apps.is_empty() {
            egui::Grid::new("dash_bw_grid")
                .striped(true)
                .min_col_width(100.0)
                .show(ui, |ui| {
                    ui.label(RichText::new("Aplikasi").color(theme::TEXT_DIM).strong());
                    ui.label(RichText::new("Upload").color(theme::TEXT_DIM).strong());
                    ui.label(RichText::new("Download").color(theme::TEXT_DIM).strong());
                    ui.end_row();
                    for app in &status.top_bandwidth_apps {
                        ui.label(RichText::new(&app.name).color(theme::TEXT));
                        ui.label(format!("{} KB/s", app.tx_bytes_per_sec / 1024));
                        ui.label(format!("{} KB/s", app.rx_bytes_per_sec / 1024));
                        ui.end_row();
                    }
                });
        } else if !state.active_net_apps.is_empty() {
            egui::Grid::new("dash_tcp_grid")
                .striped(true)
                .min_col_width(120.0)
                .show(ui, |ui| {
                    ui.label(RichText::new("Aplikasi").color(theme::TEXT_DIM).strong());
                    ui.label(RichText::new("Koneksi TCP Aktif").color(theme::TEXT_DIM).strong());
                    ui.end_row();
                    for app in &state.active_net_apps {
                        ui.label(RichText::new(&app.exe_name).color(theme::TEXT));
                        ui.label(format!("{} koneksi", app.tcp_connections));
                        ui.end_row();
                    }
                });
        } else {
            ui.label(
                RichText::new("Tidak ada aplikasi latar belakang dengan trafik jaringan menonjol.")
                    .color(theme::TEXT_MUTED)
                    .size(theme::FS_LABEL),
            );
        }
    });

    theme::section_divider(ui);

    // 4. Related Settings shortcuts (Discord feel).
    ui.label(
        RichText::new("Pintasan Terkait")
            .color(theme::TEXT_MUTED)
            .size(theme::FS_LABEL)
            .strong(),
    );
    ui.add_space(theme::SP_SM);
    if theme::related_setting_row(
        ui,
        IconKind::Gamepad,
        "Game Terdaftar",
        "Aktifkan game dari katalog bawaan agar dipantau otomatis.",
    )
    .clicked()
    {
        action = DashboardAction::OpenGames;
    }
    ui.add_space(theme::SP_SM);
    if theme::related_setting_row(
        ui,
        IconKind::Shield,
        "VPN & Tunnel",
        "Matikan sementara Radmin, Netbird, Hamachi, ZeroTier, atau VPN lain dalam 1 klik.",
    )
    .clicked()
    {
        action = DashboardAction::OpenVpn;
    }

    action
}

fn render_path_strip(ui: &mut egui::Ui, nodes: &[PathNode; 3]) {
    let gap = 22.0;
    let total_w = ui.available_width();
    let node_w = ((total_w - gap * 2.0) / 3.0).max(108.0);

    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        for (i, node) in nodes.iter().enumerate() {
            theme::subtle_frame().show(ui, |ui| {
                ui.set_width((node_w - theme::SP_MD * 2.0).max(86.0));
                ui.horizontal(|ui| {
                    theme::status_dot(ui, node.color, 4.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.label(
                            RichText::new(node.title)
                                .color(theme::TEXT_DIM)
                                .size(theme::FS_CAPTION),
                        );
                        ui.label(
                            RichText::new(&node.value)
                                .color(theme::TEXT)
                                .size(theme::FS_BODY)
                                .strong(),
                        );
                    });
                });
            });
            if i < 2 {
                let (rect, _) = ui.allocate_exact_size(egui::vec2(10.0, 20.0), egui::Sense::hover());
                let mid_y = rect.center().y;
                ui.painter().line_segment(
                    [egui::pos2(rect.left(), mid_y), egui::pos2(rect.right(), mid_y)],
                    Stroke::new(1.5, theme::BORDER_STRONG),
                );
            }
        }
    });
}

fn fmt_opt_ms(v: Option<f32>) -> String {
    v.map(|ms| format!("{ms:.0} ms"))
        .unwrap_or_else(|| "-".to_string())
}

fn build_plot_series(
    timeline: &[crate::engine::TimelinePoint],
) -> (Vec<[f64; 2]>, Vec<[f64; 2]>, Vec<[f64; 2]>) {
    let valid_rtts = |v: Option<f32>| v.filter(|x| x.is_finite() && *x >= 0.0);
    let Some(t0_ms) = timeline
        .iter()
        .find(|p| valid_rtts(p.anchor_rtt_ms).is_some() || valid_rtts(p.gateway_rtt_ms).is_some())
        .map(|p| p.timestamp_ms)
    else {
        return (Vec::new(), Vec::new(), Vec::new());
    };
    let t0 = t0_ms as f64;

    let anchor_pts = timeline
        .iter()
        .filter_map(|p| {
            valid_rtts(p.anchor_rtt_ms)
                .map(|v| [(p.timestamp_ms.saturating_sub(t0_ms) as f64) / 1000.0, v as f64])
        })
        .collect();
    let gw_pts = timeline
        .iter()
        .filter_map(|p| {
            valid_rtts(p.gateway_rtt_ms)
                .map(|v| [(p.timestamp_ms.saturating_sub(t0_ms) as f64) / 1000.0, v as f64])
        })
        .collect();
    let event_pts = timeline
        .iter()
        .filter(|p| p.event_note.is_some())
        .filter_map(|p| {
            valid_rtts(p.anchor_rtt_ms).map(|v| [(p.timestamp_ms as f64 - t0) / 1000.0, v as f64])
        })
        .collect();
    (anchor_pts, gw_pts, event_pts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{EngineMode, LatencyStats, SessionReport, TimelinePoint};

    #[test]
    fn test_build_plot_series_skips_leading_nulls_and_anchors_t0_at_first_valid_sample() {
        let timeline = vec![
            TimelinePoint {
                timestamp_ms: 10_000,
                anchor_rtt_ms: None,
                gateway_rtt_ms: None,
                jitter_ms: 0.0,
                loss_pct: 0.0,
                event_note: None,
            },
            TimelinePoint {
                timestamp_ms: 24_000,
                anchor_rtt_ms: Some(27.0),
                gateway_rtt_ms: Some(3.0),
                jitter_ms: 0.0,
                loss_pct: 0.0,
                event_note: Some("switch".to_string()),
            },
            TimelinePoint {
                timestamp_ms: 25_000,
                anchor_rtt_ms: Some(29.0),
                gateway_rtt_ms: Some(2.0),
                jitter_ms: 2.0,
                loss_pct: 0.0,
                event_note: None,
            },
        ];

        let (anchor, gw, events) = build_plot_series(&timeline);
        assert_eq!(anchor, vec![[0.0, 27.0], [1.0, 29.0]]);
        assert_eq!(gw, vec![[0.0, 3.0], [1.0, 2.0]]);
        assert_eq!(events, vec![[0.0, 27.0]]);

        let empty = build_plot_series(&timeline[..1]);
        assert!(empty.0.is_empty() && empty.1.is_empty() && empty.2.is_empty());
    }

    #[test]
    fn test_build_path_strip_reflects_gateway_and_anchor_health() {
        let snap = EngineStatusSnapshot {
            mode: EngineMode::FullAdmin,
            tray: TrayIndicator::GuardingGreen,
            active_game: Some("Valorant".to_string()),
            current_ping_ms: Some(26.0),
            current_jitter_ms: 1.2,
            current_loss_pct: 0.0,
            rollback_clean: false,
            wifi_scan_paused: true,
            focus_mode_active: false,
            status_headline: String::new(),
            recommended_actions: Vec::new(),
            vpn_disabled_names: Vec::new(),
            active_dns_override: Vec::new(),
            active_dns_interface: None,
            top_bandwidth_apps: Vec::new(),
            latest_report: Some(SessionReport {
                session_id: "s1".to_string(),
                game_name: "Valorant".to_string(),
                started_at_epoch_s: 1,
                ended_at_epoch_s: None,
                timeline: vec![TimelinePoint {
                    timestamp_ms: 1000,
                    anchor_rtt_ms: Some(26.0),
                    gateway_rtt_ms: Some(42.0),
                    jitter_ms: 1.2,
                    loss_pct: 0.0,
                    event_note: None,
                }],
                actions_taken: Vec::new(),
                external_fault_detected: false,
                rollback_verified: false,
                recommended_actions: Vec::new(),
                latency_stats: LatencyStats::default(),
                unknown_issue_ticket: None,
                latest_bundle: None,
            }),
        };

        let nodes = build_path_strip(&snap);
        assert_eq!(nodes[0].value, "Scan Wi-Fi dijeda");
        assert!(nodes[1].value.contains("42 ms"));
        assert_eq!(nodes[1].color, theme::WARN);
        assert_eq!(nodes[2].value, "26 ms");
        assert_eq!(nodes[2].color, theme::OK);
    }
}
