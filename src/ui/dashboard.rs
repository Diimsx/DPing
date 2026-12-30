use eframe::egui::{self, Color32, RichText};
use egui_plot::{Legend, Line, MarkerShape, Plot, PlotPoints, Points};

use crate::engine::TrayIndicator;

use super::{DpingUiState, format_status_badges, relaunch_elevated};

pub(crate) fn render(ui: &mut egui::Ui, state: &mut DpingUiState) {
    let Some(status) = state.status.clone() else {
        ui.heading("Dasbor Latensi");
        ui.add_space(8.0);
        ui.label("Menghubungkan ke layanan latar belakang DPing...");
        if let Some(err) = &state.daemon_error {
            ui.add_space(6.0);
            ui.label(RichText::new(err).color(Color32::from_rgb(241, 196, 15)));
        }
        return;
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
                        match relaunch_elevated() {
                            Ok(()) => {
                                state.toast = Some((
                                    "Permintaan izin Admin diluncurkan. Tutup tray lama bila masih berjalan."
                                        .to_string(),
                                    false,
                                ));
                            }
                            Err(err) => {
                                state.toast = Some((err, true));
                            }
                        }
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

    ui.horizontal(|ui| {
        ui.heading(RichText::new(badges.tray_summary).color(tray_color));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let rb_color = if status.rollback_clean {
                Color32::from_rgb(46, 204, 113)
            } else {
                Color32::from_rgb(241, 196, 15)
            };
            ui.label(RichText::new(badges.rollback_badge).color(rb_color).strong());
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

    ui.add_space(12.0);
    ui.heading("Grafik Timeline Latensi");

    let timeline = status
        .latest_report
        .as_ref()
        .map(|r| r.timeline.clone())
        .unwrap_or_default();

    if timeline.is_empty() {
        ui.label(
            RichText::new("Belum ada data sesi. Jalankan game kompetitif untuk mulai memantau.")
                .color(Color32::GRAY),
        );
    } else {
        let t0 = timeline.first().map(|p| p.timestamp_ms).unwrap_or(0) as f64;
        let anchor_pts: Vec<[f64; 2]> = timeline
            .iter()
            .filter_map(|p| p.anchor_rtt_ms.map(|v| [(p.timestamp_ms as f64 - t0) / 1000.0, v as f64]))
            .collect();
        let gw_pts: Vec<[f64; 2]> = timeline
            .iter()
            .filter_map(|p| p.gateway_rtt_ms.map(|v| [(p.timestamp_ms as f64 - t0) / 1000.0, v as f64]))
            .collect();
        let event_pts: Vec<[f64; 2]> = timeline
            .iter()
            .filter(|p| p.event_note.is_some())
            .filter_map(|p| p.anchor_rtt_ms.map(|v| [(p.timestamp_ms as f64 - t0) / 1000.0, v as f64]))
            .collect();

        Plot::new("dping_latency_plot")
            .height(250.0)
            .x_axis_label("Waktu (detik)")
            .y_axis_label("Latensi (ms)")
            .include_y(0.0)
            .legend(Legend::default())
            .show(ui, |plot_ui| {
                if !anchor_pts.is_empty() {
                    plot_ui.line(
                        Line::new("Ping Anchor/Server", PlotPoints::from(anchor_pts))
                            .color(Color32::from_rgb(52, 152, 219))
                            .width(2.0),
                    );
                }
                if !gw_pts.is_empty() {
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
