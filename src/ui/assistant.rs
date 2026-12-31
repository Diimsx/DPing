use eframe::egui::{self, CornerRadius, Margin, RichText, Stroke};

use super::DpingUiState;
use super::theme;

pub(crate) enum AssistantAction {
    None,
    SendMessage(String),
    ClearChat,
}

const STARTER_PROMPTS: &[&str] = &[
    "Kenapa ping game saya tiba-tiba spike?",
    "Apa itu bufferbloat dan bagaimana cara mengatasinya?",
    "Lebih bagus DNS 1.1.1.1 atau 9.9.9.9 untuk game?",
    "Bagaimana cara mengurangi lag saat pakai Wi-Fi?",
];

/// Discord-style conversational AI assistant page (zero user API key required when proxy is set).
pub(crate) fn render(ui: &mut egui::Ui, state: &mut DpingUiState) -> AssistantAction {
    let mut action = AssistantAction::None;

    let has_proxy = !crate::config::resolve_service_base_url(&state.config.service_base_url).is_empty();
    let has_own_key = state.config.ai.enabled && state.config.ai.encrypted_api_key_b64.is_some();

    ui.horizontal(|ui| {
        theme::section_header(
            ui,
            "Asisten AI DPing",
            Some("Tanyakan soal ping spike, lag Wi-Fi, DNS, atau hasil diagnosa terakhir (otomatis disamarkan)."),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if has_proxy {
                theme::status_pill(ui, theme::OK, "Gratis · Tanpa API Key");
            } else if has_own_key {
                theme::status_pill(ui, theme::INFO, "API Key Pribadi");
            } else {
                theme::status_pill(ui, theme::WARN, "Server Proxy Belum Diisi");
            }
        });
    });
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
            ui.label(
                RichText::new(
                    "Developer perlu men-deploy Cloudflare Worker gratis (folder worker/) lalu mengisi service_base_url agar semua pengguna bisa chat tanpa API key. Untuk sementara, pengguna lanjutan tetap bisa memakai API key pribadi di Detail Teknis.",
                )
                .color(theme::TEXT_MUTED)
                .size(theme::FS_LABEL),
            );
        });
        ui.add_space(theme::SP_MD);
    }

    // Chat transcript area.
    theme::card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        if state.chat_history.is_empty() {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = theme::SP_SM;
                ui.label(
                    RichText::new("Mulai percakapan dengan DPing AI")
                        .color(theme::TEXT)
                        .size(theme::FS_EMPHASIS)
                        .strong(),
                );
                ui.label(
                    RichText::new("Seluruh IP publik, IPv6, MAC/BSSID, hostname, username/path, dan SSID disamarkan otomatis sebelum dikirim.")
                        .color(theme::TEXT_MUTED)
                        .size(theme::FS_LABEL),
                );
                ui.add_space(theme::SP_XS);
                ui.horizontal_wrapped(|ui| {
                    for prompt in STARTER_PROMPTS {
                        if theme::secondary_button(ui, prompt).clicked() && !state.chat_loading {
                            action = AssistantAction::SendMessage((*prompt).to_string());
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
                    (
                        theme::SURFACE_SUBTLE,
                        theme::BORDER,
                        "DPing AI",
                        theme::OK,
                    )
                };
                egui::Frame::new()
                    .fill(bg)
                    .stroke(Stroke::new(1.0, border))
                    .corner_radius(CornerRadius::same(theme::R_MD))
                    .inner_margin(Margin::symmetric(12, 10))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(RichText::new(name_lbl).color(name_color).size(theme::FS_CAPTION).strong());
                        ui.add_space(2.0);
                        ui.label(RichText::new(&turn.content).color(theme::TEXT));
                    });
                ui.add_space(theme::SP_SM);
            }

            if state.chat_loading {
                ui.label(
                    RichText::new("DPing AI sedang menjawab...")
                        .color(theme::TEXT_MUTED)
                        .size(theme::FS_LABEL),
                );
            }
        }
    });

    ui.add_space(theme::SP_MD);

    // Bottom chat composer.
    ui.horizontal(|ui| {
        let input_w = (ui.available_width() - 180.0).max(200.0);
        let resp = ui.add(
            egui::TextEdit::singleline(&mut state.chat_input)
                .hint_text("Tulis pertanyaan tentang ping atau lag...")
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
            action = AssistantAction::SendMessage(text);
        }

        if !state.chat_history.is_empty()
            && ui
                .add_enabled(!state.chat_loading, egui::Button::new("Bersihkan"))
                .clicked()
        {
            action = AssistantAction::ClearChat;
        }
    });

    action
}
