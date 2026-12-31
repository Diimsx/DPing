use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Stroke, Vec2};

// Neutral dark surface tokens (inspired by gpui-kit Design Guides & LightSpeed DESIGN.md).
pub const BG: Color32 = Color32::from_rgb(13, 15, 20); // #0D0F14
pub const SURFACE: Color32 = Color32::from_rgb(20, 23, 31); // #14171F
pub const SURFACE_RAISED: Color32 = Color32::from_rgb(28, 32, 43); // #1C202B
pub const SURFACE_SUBTLE: Color32 = Color32::from_rgb(16, 19, 26); // #10131A
pub const BORDER: Color32 = Color32::from_rgb(38, 43, 56); // #262B38
pub const BORDER_STRONG: Color32 = Color32::from_rgb(56, 63, 82); // #383F52

// Text hierarchy (3 levels: primary, muted, semantic/accent).
pub const TEXT: Color32 = Color32::from_rgb(236, 239, 244); // #ECEFF4
pub const TEXT_MUTED: Color32 = Color32::from_rgb(139, 147, 167); // #8B93A7

// One restrained accent + semantic state colors.
pub const ACCENT: Color32 = Color32::from_rgb(76, 139, 245); // #4C8BF5
pub const ACCENT_HOVER: Color32 = Color32::from_rgb(96, 153, 247);
pub const OK: Color32 = Color32::from_rgb(34, 197, 94); // #22C55E
pub const WARN: Color32 = Color32::from_rgb(234, 179, 8); // #EAB308
pub const BAD: Color32 = Color32::from_rgb(239, 68, 68); // #EF4444
pub const INFO: Color32 = Color32::from_rgb(96, 165, 250); // #60A5FA

// 4pt spacing scale.
pub const SP_XS: f32 = 4.0;
pub const SP_SM: f32 = 8.0;
pub const SP_MD: f32 = 12.0;
pub const SP_LG: f32 = 16.0;
pub const SP_XL: f32 = 24.0;

// Radii.
pub const R_SM: u8 = 6;
pub const R_MD: u8 = 8;
pub const R_PILL: u8 = 12;

// 6-step type scale.
pub const FS_CAPTION: f32 = 11.0;
pub const FS_LABEL: f32 = 12.0;
pub const FS_BODY: f32 = 13.0;
pub const FS_EMPHASIS: f32 = 15.0;
pub const FS_HEADING: f32 = 19.0;
pub const FS_DISPLAY: f32 = 24.0;

/// Applies DPing's unified neutral dark theme to `egui::Context`.
pub fn apply_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = BG;
    visuals.panel_fill = BG;
    visuals.extreme_bg_color = SURFACE_SUBTLE;
    visuals.faint_bg_color = SURFACE_RAISED;
    visuals.override_text_color = Some(TEXT);
    visuals.window_stroke = Stroke::new(1.0, BORDER);
    visuals.window_corner_radius = CornerRadius::same(R_MD);
    visuals.menu_corner_radius = CornerRadius::same(R_SM);

    visuals.selection.bg_fill = ACCENT.gamma_multiply(0.28);
    visuals.selection.stroke = Stroke::new(1.0, ACCENT);

    visuals.widgets.noninteractive.bg_fill = SURFACE;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(R_SM);

    visuals.widgets.inactive.bg_fill = SURFACE_RAISED;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(R_SM);

    visuals.widgets.hovered.bg_fill = Color32::from_rgb(36, 41, 55);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, BORDER_STRONG);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, TEXT);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(R_SM);

    visuals.widgets.active.bg_fill = Color32::from_rgb(42, 48, 64);
    visuals.widgets.active.bg_stroke = Stroke::new(1.0, ACCENT);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0, TEXT);
    visuals.widgets.active.corner_radius = CornerRadius::same(R_SM);

    visuals.widgets.open.bg_fill = SURFACE_RAISED;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0, ACCENT);
    visuals.widgets.open.corner_radius = CornerRadius::same(R_SM);

    let mut style = (*ctx.style_of(egui::Theme::Dark)).clone();
    style.visuals = visuals;
    style.spacing.item_spacing = Vec2::new(SP_SM, SP_SM);
    style.spacing.button_padding = Vec2::new(SP_MD, 6.0);
    style.spacing.interact_size = Vec2::new(36.0, 28.0);
    style.spacing.window_margin = Margin::same(SP_LG as i8);
    style.spacing.scroll.bar_width = 8.0;
    style.spacing.scroll.floating = true;

    style.text_styles.insert(
        egui::TextStyle::Body,
        egui::FontId::proportional(FS_BODY),
    );
    style.text_styles.insert(
        egui::TextStyle::Button,
        egui::FontId::proportional(FS_BODY),
    );
    style.text_styles.insert(
        egui::TextStyle::Small,
        egui::FontId::proportional(FS_CAPTION),
    );
    style.text_styles.insert(
        egui::TextStyle::Heading,
        egui::FontId::proportional(FS_HEADING),
    );
    ctx.set_theme(egui::Theme::Dark);
    ctx.set_style_of(egui::Theme::Dark, style);
}

/// Hairline-bordered neutral card frame.
pub fn card_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(SURFACE)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(R_MD))
        .inner_margin(Margin::same(SP_LG as i8))
}

/// Compact surface frame for nested table/code containers without doubling heavy fills.
pub fn subtle_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(SURFACE_SUBTLE)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(R_SM))
        .inner_margin(Margin::same(SP_MD as i8))
}

/// Restrained semantic callout using hairline border + faint dark tint.
pub fn callout_frame(accent: Color32) -> egui::Frame {
    let bg = Color32::from_rgb(
        ((BG.r() as f32) * 0.90 + (accent.r() as f32) * 0.10) as u8,
        ((BG.g() as f32) * 0.90 + (accent.g() as f32) * 0.10) as u8,
        ((BG.b() as f32) * 0.90 + (accent.b() as f32) * 0.10) as u8,
    );
    let border = Color32::from_rgb(
        ((BORDER.r() as f32) * 0.55 + (accent.r() as f32) * 0.45) as u8,
        ((BORDER.g() as f32) * 0.55 + (accent.g() as f32) * 0.45) as u8,
        ((BORDER.b() as f32) * 0.55 + (accent.b() as f32) * 0.45) as u8,
    );
    egui::Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(R_MD))
        .inner_margin(Margin::symmetric(SP_LG as i8, SP_MD as i8))
}

/// Draws a small geometric status dot (never emoji) next to crisp semantic text.
pub fn status_dot(ui: &mut egui::Ui, color: Color32, radius: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(radius * 2.0 + 2.0), egui::Sense::hover());
    ui.painter().circle_filled(rect.center(), radius, color);
}

/// Pill badge combining a vector dot and plain text label.
pub fn status_pill(ui: &mut egui::Ui, color: Color32, label: &str) {
    let bg = Color32::from_rgb(
        ((SURFACE.r() as f32) * 0.86 + (color.r() as f32) * 0.14) as u8,
        ((SURFACE.g() as f32) * 0.86 + (color.g() as f32) * 0.14) as u8,
        ((SURFACE.b() as f32) * 0.86 + (color.b() as f32) * 0.14) as u8,
    );
    let border = Color32::from_rgb(
        ((BORDER.r() as f32) * 0.65 + (color.r() as f32) * 0.35) as u8,
        ((BORDER.g() as f32) * 0.65 + (color.g() as f32) * 0.35) as u8,
        ((BORDER.b() as f32) * 0.65 + (color.b() as f32) * 0.35) as u8,
    );
    egui::Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(R_PILL))
        .inner_margin(Margin::symmetric(10, 4))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                status_dot(ui, color, 3.5);
                ui.label(RichText::new(label).color(color).size(FS_LABEL).strong());
            });
        });
}

/// Compact KPI tile with hairline border and optional secondary line.
pub fn metric_cell(ui: &mut egui::Ui, label: &str, value: &str, sub: Option<&str>, width: f32) {
    egui::Frame::new()
        .fill(SURFACE)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(R_MD))
        .inner_margin(Margin::symmetric(SP_MD as i8, SP_MD as i8))
        .show(ui, |ui| {
            ui.set_width((width - SP_MD * 2.0).max(96.0));
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 3.0;
                ui.label(RichText::new(label).color(TEXT_MUTED).size(FS_LABEL));
                ui.label(RichText::new(value).color(TEXT).size(20.0).strong());
                if let Some(note) = sub {
                    ui.label(RichText::new(note).color(TEXT_MUTED).size(FS_CAPTION));
                }
            });
        });
}

/// Primary filled action button (limit to one per visible screen).
pub fn primary_button(ui: &mut egui::Ui, label: &str) -> egui::Response {
    let btn = egui::Button::new(RichText::new(label).color(Color32::WHITE).strong())
        .fill(ACCENT)
        .stroke(Stroke::new(1.0, ACCENT_HOVER))
        .corner_radius(CornerRadius::same(R_SM))
        .min_size(Vec2::new(0.0, 32.0));
    ui.add(btn)
}

/// Quiet outline secondary button.
pub fn secondary_button(ui: &mut egui::Ui, label: &str) -> egui::Response {
    let btn = egui::Button::new(RichText::new(label).color(TEXT))
        .fill(SURFACE_RAISED)
        .stroke(Stroke::new(1.0, BORDER_STRONG))
        .corner_radius(CornerRadius::same(R_SM))
        .min_size(Vec2::new(0.0, 30.0));
    ui.add(btn)
}

/// Consistent section header with optional muted subtitle.
pub fn section_header(ui: &mut egui::Ui, title: &str, subtitle: Option<&str>) {
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 2.0;
        ui.label(RichText::new(title).color(TEXT).size(FS_EMPHASIS).strong());
        if let Some(sub) = subtitle {
            ui.label(RichText::new(sub).color(TEXT_MUTED).size(FS_LABEL));
        }
    });
}
