use eframe::egui::{self, Color32, RichText};
use egui_plot::{Legend, Line, MarkerShape, Plot, PlotPoints, Points};

use crate::engine::TrayIndicator;

use super::{DpingUiState, format_status_badges};

pub(crate) enum DashboardAction {
    None,
    Elevate,
    DisableVpns,
    RestoreVpns,
}

pub(crate) fn render(ui: &mut egui::Ui, state: &mut DpingUiState) -> DashboardAction {
    let mut action = DashboardAction::None;
    let Some(status) = state.status.clone() else {
        ui.heading("Dasbor Latensi");
        ui.add_space(8.0);
        ui.label("Menghubungkan ke layanan latar belakang DPing...");
        if let Some(err) = &state.daemon_error {
            ui.add_space(6.0);
            ui.label(RichText::new(err).color(Color32::from_rgb(241, 196, 15)));
        }
        return action;
    };

    let badges = format_status_badges(&status);

    if let Some(banner) = badges.mode_banner {
        egui::Frame::new()
            .fill(Color32::from_rgb(78, 56, 16))
            .inner_margin(10.0)
            .corner_radius(6.0)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(banner).color(Color32::from_rgb(255, 224, 130)).strong());
                    if ui.button("Aktifkan Mode Penuh (1x UAC)").clicked() {
                        action = DashboardAction::Elevate;
                    }
                });
            });
        ui.add_space(8.0);
    }

    let tray_color = match status.tray {
        TrayIndicator::IdleGray => Color32::from_rgb(160, 168, 180),
        TrayIndicator::GuardingGreen => Color32::from_rgb(46, 204, 113),
        TrayIndicator::MitigatedYellow => Color32::from_rgb(241, 196, 15),
        TrayIndicator::ExternalOrActionRed => Color32::from_rgb(231, 76, 60),
    };

    let headline_text = if status.status_headline.is_empty() {
        badges.tray_summary.clone()
    } else {
        status.status_headline.clone()
    };

    ui.horizontal(|ui| {
        ui.heading(RichText::new(headline_text).color(tray_color));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let rb_color = if status.rollback_clean {
                Color32::from_rgb(46, 204, 113)
            } else if status.active_game.is_some() || !status.vpn_disabled_names.is_empty() {
                Color32::from_rgb(100, 181, 246)
            } else {
                Color32::from_rgb(241, 196, 15)
            };
            ui.label(RichText::new(badges.rollback_badge).color(rb_color).strong());
            if status.wifi_scan_paused {
                ui.label(
                    RichText::new("Scan Wi-Fi dijeda sementara")
                        .color(Color32::from_rgb(46, 204, 113))
                        .small(),
                );
            }
        });
    });

    ui.add_space(8.0);

    ui.horizontal(|ui| {
        metric_card(
            ui,
            "Game Aktif",
            status
                .active_game
                .as_deref()
                .unwrap_or("Tidak ada (Siaga)"),
        );
        metric_card(
            ui,
            "Ping Server",
            &status
                .current_ping_ms
                .map(|p| format!("{p:.1} ms"))
                .unwrap_or_else(|| "-".to_string()),
        );
        metric_card(ui, "Jitter", &format!("{:.1} ms", status.current_jitter_ms));
        metric_card(ui, "Packet Loss", &format!("{:.1}%", status.current_loss_pct));
    });

    if let Some(direction) = status
        .latest_report
        .as_ref()
        .and_then(|r| r.latest_bundle.as_ref())
        .map(|b| b.traffic_direction.as_str())
        .filter(|d| !d.is_empty())
    {
        ui.add_space(4.0);
        ui.label(
            RichText::new(format!("Target Probe (Tersanitasi): {direction}"))
                .color(Color32::from_rgb(180, 190, 205))
                .small(),
        );
    }

    ui.add_space(12.0);
    ui.horizontal(|ui| {
        ui.heading("Grafik Timeline Latensi");
        if ui.small_button("Reset Zoom").clicked() {
            state.plot_reset_pending = true;
        }
    });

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
        ui.label(
            RichText::new(
                "Menunggu sampel ping pertama dari server (jalankan game & masuk ke pertandingan/Range).",
            )
            .color(Color32::GRAY),
        );
    } else {
        let should_reset = state.plot_reset_pending || !state.plot_had_data;
        state.plot_had_data = true;
        state.plot_reset_pending = false;

        let mut plot = Plot::new("dping_latency_plot")
            .height(250.0)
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
                    Points::new("Ping Anchor/Server", PlotPoints::from(anchor_pts))
                        .color(Color32::from_rgb(52, 152, 219))
                        .radius(4.0),
                );
            } else if !anchor_pts.is_empty() {
                plot_ui.line(
                    Line::new("Ping Anchor/Server", PlotPoints::from(anchor_pts))
                        .color(Color32::from_rgb(52, 152, 219))
                        .width(2.0),
                );
            }
            if gw_pts.len() == 1 {
                plot_ui.points(
                    Points::new("Gateway/Router", PlotPoints::from(gw_pts))
                        .color(Color32::from_rgb(46, 204, 113))
                        .radius(3.5),
                );
            } else if !gw_pts.is_empty() {
                plot_ui.line(
                    Line::new("Gateway/Router", PlotPoints::from(gw_pts))
                        .color(Color32::from_rgb(46, 204, 113))
                        .width(1.6),
                );
            }
            if !event_pts.is_empty() {
                plot_ui.points(
                    Points::new("Kejadian Spike / Mitigasi", PlotPoints::from(event_pts))
                        .color(Color32::from_rgb(241, 196, 15))
                        .shape(MarkerShape::Diamond)
                        .radius(5.0),
                );
            }
        });
    }

    ui.add_space(12.0);
    let has_vpn_advice = status.recommended_actions.iter().any(|r| {
        let low = r.to_ascii_lowercase();
        low.contains("vpn") || low.contains("tunnel")
    });
    if !status.recommended_actions.is_empty() || !status.vpn_disabled_names.is_empty() {
        egui::Frame::new()
            .fill(Color32::from_rgb(56, 46, 22))
            .inner_margin(10.0)
            .corner_radius(6.0)
            .show(ui, |ui| {
                if !status.recommended_actions.is_empty() {
                    ui.label(
                        RichText::new("Diagnosa & Tindakan Disarankan:")
                            .color(Color32::from_rgb(255, 224, 130))
                            .strong(),
                    );
                    for rec in &status.recommended_actions {
                        ui.label(format!("• {rec}"));
                    }
                    ui.add_space(6.0);
                }

                if !status.vpn_disabled_names.is_empty() {
                    ui.label(
                        RichText::new(format!(
                            "VPN/tunnel sedang dimatikan DPing ({}): {}",
                            status.vpn_disabled_names.len(),
                            status.vpn_disabled_names.join(", ")
                        ))
                        .color(Color32::from_rgb(130, 200, 255))
                        .small(),
                    );
                    ui.add_space(4.0);
                }

                ui.horizontal(|ui| {
                    if has_vpn_advice {
                        if ui
                            .button("Matikan Semua VPN/Tunnel")
                            .clicked()
                        {
                            action = DashboardAction::DisableVpns;
                        }
                    }
                    if !status.vpn_disabled_names.is_empty() {
                        if ui
                            .button(format!(
                                "Nyalakan Kembali VPN/Tunnel ({})",
                                status.vpn_disabled_names.len()
                            ))
                            .clicked()
                        {
                            action = DashboardAction::RestoreVpns;
                        }
                    }
                });
            });
        ui.add_space(10.0);
    }

    if let Some(report) = &status.latest_report {
        ui.heading(format!("Ringkasan Sesi: {}", report.game_name));
        if report.external_fault_detected {
            ui.label(
                RichText::new("Gangguan rute ISP eksternal terdeteksi — DPing tidak memaksakan tweak lokal.")
                    .color(Color32::from_rgb(231, 76, 60)),
            );
        }
        ui.add_space(4.0);
        ui.label(RichText::new("Tindakan & Catatan Sesi:").strong());
        if report.actions_taken.is_empty() {
            ui.label(RichText::new("Tidak ada tindakan perubahan sistem yang diperlukan.").color(Color32::GRAY));
        } else {
            for act in &report.actions_taken {
                ui.label(format!("• {act}"));
            }
        }
    }

    action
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
            valid_rtts(p.anchor_rtt_ms)
                .map(|v| [(p.timestamp_ms as f64 - t0) / 1000.0, v as f64])
        })
        .collect();
    (anchor_pts, gw_pts, event_pts)
}

fn metric_card(ui: &mut egui::Ui, label: &str, value: &str) {
    egui::Frame::new()
        .fill(Color32::from_rgb(36, 40, 48))
        .inner_margin(10.0)
        .corner_radius(6.0)
        .show(ui, |ui| {
            ui.set_min_width(150.0);
            ui.label(RichText::new(label).color(Color32::GRAY).small());
            ui.label(RichText::new(value).size(18.0).strong());
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::TimelinePoint;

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
}
