use eframe::egui::{self, CornerRadius, Margin, RichText, Stroke};

use super::DpingUiState;
use super::theme;

/// Strictly allowlisted safe actions that the free DPing AI Agent may propose or execute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AiAgentAction {
    BenchmarkDns,
    ApplyBestDns,
    DisableVpns,
    EnableFocusMode,
    EnableWifiScanPause,
    TestWarpAb,
}

impl AiAgentAction {
    pub(crate) fn from_tag(tag: &str) -> Option<Self> {
        match tag.trim().to_ascii_lowercase().as_str() {
            "benchmark_dns" => Some(Self::BenchmarkDns),
            "apply_best_dns" => Some(Self::ApplyBestDns),
            "disable_vpns" => Some(Self::DisableVpns),
            "enable_focus_mode" => Some(Self::EnableFocusMode),
            "enable_wifi_scan_pause" => Some(Self::EnableWifiScanPause),
            "test_warp_ab" => Some(Self::TestWarpAb),
            _ => None,
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::BenchmarkDns => "Uji DNS Lokal",
            Self::ApplyBestDns => "Terapkan DNS Tercepat",
            Self::DisableVpns => "Matikan VPN/Tunnel",
            Self::EnableFocusMode => "Aktifkan Mode Fokus Game",
            Self::EnableWifiScanPause => "Aktifkan Jeda Scan Wi-Fi",
            Self::TestWarpAb => "Uji A/B Ping WARP",
        }
    }
}

/// Strips `[[ACTION:...]]` directives from an AI reply and returns `(clean_text, unique_actions)`.
pub(crate) fn parse_ai_actions(raw: &str) -> (String, Vec<AiAgentAction>) {
    let mut actions = Vec::new();
    let mut clean_lines = Vec::new();

    for line in raw.lines() {
        let mut remainder = line;
        let mut rebuilt = String::new();
        while let Some(start) = remainder.find("[[ACTION:") {
            rebuilt.push_str(&remainder[..start]);
            let after_start = &remainder[start + "[[ACTION:".len()..];
            if let Some(end) = after_start.find("]]") {
                let tag = &after_start[..end];
                if let Some(act) = AiAgentAction::from_tag(tag) {
                    if !actions.contains(&act) {
                        actions.push(act);
                    }
                }
                remainder = &after_start[end + 2..];
            } else {
                rebuilt.push_str("[[ACTION:");
                remainder = after_start;
                break;
            }
        }
        rebuilt.push_str(remainder);
        let trimmed = rebuilt.trim_end();
        if !trimmed.is_empty() || !line.contains("[[ACTION:") {
            clean_lines.push(trimmed.to_string());
        }
    }

    (clean_lines.join("\n").trim().to_string(), actions)
}

pub(crate) enum AssistantAction {
    None,
    SendMessage { text: String, auto_apply: bool },
    ExecuteAction(AiAgentAction),
    ClearChat,
}

const STARTER_PROMPTS: &[&str] = &[
    "Kenapa ping game saya tiba-tiba spike?",
    "Tolong analisa & sarankan perbaikan aman untuk koneksi saya.",
    "Lebih bagus DNS 1.1.1.1 atau 9.9.9.9 untuk game?",
    "Bagaimana cara mengurangi lag saat pakai Wi-Fi?",
];

/// Discord-style conversational AI Agent page (100% free via developer proxy, zero user API key).
pub(crate) fn render(ui: &mut egui::Ui, state: &mut DpingUiState) -> AssistantAction {
    let mut action = AssistantAction::None;

    let has_proxy =
        !crate::config::resolve_service_base_url(&state.config.service_base_url).is_empty();
    let has_own_key = state.config.ai.enabled && state.config.ai.encrypted_api_key_b64.is_some();

    theme::section_header_with_right(
        ui,
        "AI Agent DPing",
        Some("Analisa lag otomatis & jalankan perbaikan aman DPing secara gratis (data pribadi disamarkan)."),
        195.0,
        |ui| {
            if has_proxy {
                theme::status_pill(ui, theme::OK, "Gratis · Tanpa API Key");
            } else if has_own_key {
                theme::status_pill(ui, theme::INFO, "API Key Pribadi");
            } else {
                theme::status_pill(ui, theme::WARN, "Proxy Belum Diisi");
            }
        },
    );
    ui.add_space(theme::SP_MD);

    if !has_proxy && !has_own_key {
        theme::callout_frame(theme::WARN).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new("Server Chatbot Gratis Belum Terhubung")
                    .color(theme::TEXT)
                    .strong(),
            );
            ui.add_space(theme::SP_XS);
            ui.add(
                egui::Label::new(
                    RichText::new(
                        "Server proxy gratis belum diisi. Pengguna lanjutan tetap bisa memakai API key pribadi di Detail Teknis.",
                    )
                    .color(theme::TEXT_MUTED)
                    .size(theme::FS_LABEL),
                )
                .wrap(),
            );
        });
        ui.add_space(theme::SP_MD);
    }

    // One-click AI Agent analyze & safe auto-fix bar.
    theme::card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            let can_run = !state.chat_loading && (has_proxy || has_own_key);
            if ui
                .add_enabled(
                    can_run,
                    egui::Button::new(
                        RichText::new(if state.chat_loading {
                            "AI Agent sedang menganalisa..."
                        } else {
                            "Analisa & Perbaiki Otomatis (Gratis)"
                        })
                        .color(egui::Color32::WHITE)
                        .strong(),
                    )
                    .fill(theme::ACCENT)
                    .stroke(Stroke::new(1.0, theme::ACCENT_HOVER))
                    .corner_radius(CornerRadius::same(theme::R_SM))
                    .min_size(egui::vec2(0.0, 32.0)),
                )
                .clicked()
            {
                action = AssistantAction::SendMessage {
                    text: "Analisa kondisi Wi-Fi RSSI, log sesi terakhir, aplikasi jaringan aktif, dan status DPing saya. Jelaskan akar masalah ping spike dengan jujur dalam Bahasa Indonesia, lalu sertakan tag [[ACTION:...]] yang aman dan relevan untuk memperbaikinya.".to_string(),
                    auto_apply: true,
                };
            }
            ui.checkbox(
                &mut state.ai_auto_apply,
                RichText::new("Jalankan saran aman otomatis saat chat")
                    .color(theme::TEXT_MUTED)
                    .size(theme::FS_LABEL),
            );
        });
        ui.add_space(theme::SP_XS);
        ui.add(
            egui::Label::new(
                RichText::new(
                    "AI Agent hanya boleh memicu aksi aman bawaan DPing (uji/terapkan DNS dengan backup, Mode Fokus Game, jeda scan Wi-Fi, matikan VPN pengganggu, uji A/B WARP) — tidak pernah menjalankan perintah shell bebas.",
                )
                .color(theme::TEXT_DIM)
                .size(theme::FS_CAPTION),
            )
            .wrap(),
        );
    });
    ui.add_space(theme::SP_MD);

    // Chat transcript area.
    theme::card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        if state.chat_history.is_empty() {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = theme::SP_SM;
                ui.label(
                    RichText::new("Mulai percakapan dengan DPing AI Agent")
                        .color(theme::TEXT)
                        .size(theme::FS_EMPHASIS)
                        .strong(),
                );
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "Seluruh IP publik, IPv6, MAC/BSSID, hostname, username/path, dan SSID disamarkan otomatis sebelum dikirim.",
                        )
                        .color(theme::TEXT_MUTED)
                        .size(theme::FS_LABEL),
                    )
                    .wrap(),
                );
                ui.add_space(theme::SP_XS);
                ui.horizontal_wrapped(|ui| {
                    for prompt in STARTER_PROMPTS {
                        if ui
                            .add_enabled(!state.chat_loading, egui::Button::new(*prompt))
                            .clicked()
                        {
                            action = AssistantAction::SendMessage {
                                text: (*prompt).to_string(),
                                auto_apply: state.ai_auto_apply,
                            };
                        }
                    }
                });
            });
        } else {
            for turn in &state.chat_history {
                let is_user = turn.role == "user";
                let (bg, border, name_lbl, name_color) = if is_user {
                    (
                        theme::ACCENT.gamma_multiply(0.18),
                        theme::ACCENT.gamma_multiply(0.5),
                        "Kamu",
                        theme::INFO,
                    )
                } else {
                    (theme::SURFACE_SUBTLE, theme::BORDER, "DPing AI Agent", theme::OK)
                };
                let (display_text, proposed_actions) = if is_user {
                    (turn.content.clone(), Vec::new())
                } else {
                    parse_ai_actions(&turn.content)
                };
                egui::Frame::new()
                    .fill(bg)
                    .stroke(Stroke::new(1.0, border))
                    .corner_radius(CornerRadius::same(theme::R_MD))
                    .inner_margin(Margin::symmetric(12, 10))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new(name_lbl)
                                .color(name_color)
                                .size(theme::FS_CAPTION)
                                .strong(),
                        );
                        ui.add_space(3.0);
                        ui.add(egui::Label::new(RichText::new(display_text).color(theme::TEXT)).wrap());
                        if !proposed_actions.is_empty() {
                            ui.add_space(theme::SP_SM);
                            ui.horizontal_wrapped(|ui| {
                                for act in proposed_actions {
                                    if theme::secondary_button(ui, act.label()).clicked() {
                                        action = AssistantAction::ExecuteAction(act);
                                    }
                                }
                            });
                        }
                    });
                ui.add_space(theme::SP_SM);
            }

            if state.chat_loading {
                ui.label(
                    RichText::new("DPing AI Agent sedang menganalisa & menyiapkan jawaban...")
                        .color(theme::TEXT_MUTED)
                        .size(theme::FS_LABEL),
                );
            }
        }
    });

    ui.add_space(theme::SP_MD);

    // Bottom chat composer with reserved button space so nothing wraps awkwardly or overlaps.
    let btn_reserve = if state.chat_history.is_empty() {
        86.0
    } else {
        180.0
    };
    let input_w = (ui.available_width() - btn_reserve).max(180.0);
    ui.horizontal(|ui| {
        let resp = ui.add(
            egui::TextEdit::singleline(&mut state.chat_input)
                .hint_text("Tulis pertanyaan atau minta AI perbaiki ping...")
                .desired_width(input_w),
        );
        let enter_pressed = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        let send_clicked = ui
            .add_enabled(
                !state.chat_loading && !state.chat_input.trim().is_empty(),
                egui::Button::new(RichText::new("Kirim").color(egui::Color32::WHITE).strong())
                    .fill(theme::ACCENT)
                    .stroke(Stroke::new(1.0, theme::ACCENT_HOVER))
                    .corner_radius(CornerRadius::same(theme::R_SM))
                    .min_size(egui::vec2(72.0, 30.0)),
            )
            .clicked();

        if (send_clicked || enter_pressed)
            && !state.chat_loading
            && !state.chat_input.trim().is_empty()
        {
            let text = state.chat_input.trim().to_string();
            state.chat_input.clear();
            action = AssistantAction::SendMessage {
                text,
                auto_apply: state.ai_auto_apply,
            };
        }

        if !state.chat_history.is_empty()
            && ui
                .add_enabled(
                    !state.chat_loading,
                    egui::Button::new("Bersihkan").min_size(egui::vec2(84.0, 30.0)),
                )
                .clicked()
        {
            action = AssistantAction::ClearChat;
        }
    });

    action
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ai_actions_strips_tags_and_deduplicates() {
        let raw = "Sinyal Wi-Fi Anda lemah.\nSaya sarankan:\n[[ACTION:enable_focus_mode]] [[ACTION:benchmark_dns]]\n[[ACTION:enable_focus_mode]] [[ACTION:evil_shell]]";
        let (clean, acts) = parse_ai_actions(raw);
        assert!(!clean.contains("[[ACTION:"));
        assert!(clean.contains("Sinyal Wi-Fi Anda lemah."));
        assert_eq!(
            acts,
            vec![AiAgentAction::EnableFocusMode, AiAgentAction::BenchmarkDns]
        );
    }
}
