use eframe::egui::{self, Color32, CornerRadius, Margin, Pos2, Rect, RichText, Sense, Stroke, Vec2};

// Discord Settings-inspired neutral dark charcoal palette + Blurple accent.
pub const SIDEBAR_BG: Color32 = Color32::from_rgb(30, 31, 34); // #1E1F22
pub const BG: Color32 = Color32::from_rgb(43, 45, 49); // #2B2D31
pub const SURFACE: Color32 = Color32::from_rgb(49, 51, 58); // #31333A
pub const SURFACE_SUBTLE: Color32 = Color32::from_rgb(35, 37, 41); // #232529
pub const SURFACE_RAISED: Color32 = Color32::from_rgb(56, 58, 66); // #383A42
pub const SURFACE_HOVER: Color32 = Color32::from_rgb(62, 65, 74); // #3E414A
pub const BORDER: Color32 = Color32::from_rgb(59, 61, 69); // #3B3D45
pub const BORDER_STRONG: Color32 = Color32::from_rgb(76, 79, 90); // #4C4F5A

// Text hierarchy.
pub const TEXT: Color32 = Color32::from_rgb(242, 243, 245); // #F2F3F5
pub const TEXT_MUTED: Color32 = Color32::from_rgb(160, 163, 173); // #A0A3AD
pub const TEXT_DIM: Color32 = Color32::from_rgb(122, 125, 136); // #7A7D88

// Blurple accent + semantic states.
pub const ACCENT: Color32 = Color32::from_rgb(88, 101, 242); // #5865F2
pub const ACCENT_HOVER: Color32 = Color32::from_rgb(71, 82, 196); // #4752C4
pub const TOGGLE_OFF: Color32 = Color32::from_rgb(78, 80, 88); // #4E5058
pub const OK: Color32 = Color32::from_rgb(35, 165, 90); // #23A55A
pub const WARN: Color32 = Color32::from_rgb(240, 178, 50); // #F0B232
pub const BAD: Color32 = Color32::from_rgb(218, 55, 60); // #DA373C
pub const INFO: Color32 = Color32::from_rgb(114, 137, 218); // #7289DA

// 4pt spacing scale.
pub const SP_XS: f32 = 4.0;
pub const SP_SM: f32 = 8.0;
pub const SP_MD: f32 = 12.0;
pub const SP_LG: f32 = 16.0;
pub const SP_XL: f32 = 24.0;

// Radii.
pub const R_SM: u8 = 6;
pub const R_MD: u8 = 8;
pub const R_LG: u8 = 10;
pub const R_PILL: u8 = 12;

// Type scale.
pub const FS_CAPTION: f32 = 11.0;
pub const FS_LABEL: f32 = 12.0;
pub const FS_BODY: f32 = 13.5;
pub const FS_EMPHASIS: f32 = 15.0;
pub const FS_HEADING: f32 = 20.0;
pub const FS_DISPLAY: f32 = 24.0;

/// Minimal crisp vector icons drawn via `egui::Painter` (no emoji, zero asset bloat).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconKind {
    Home,
    Pulse,
    Shield,
    Gamepad,
    Lock,
    Sliders,
    Code,
    Search,
    Power,
    Message,
}

/// Applies DPing's Discord Settings-inspired dark theme to `egui::Context`.
pub fn apply_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = BG;
    visuals.panel_fill = BG;
    visuals.extreme_bg_color = SIDEBAR_BG;
    visuals.faint_bg_color = SURFACE;
    visuals.override_text_color = Some(TEXT);
    visuals.window_stroke = Stroke::new(1.0, BORDER);
    visuals.window_corner_radius = CornerRadius::same(R_MD);
    visuals.menu_corner_radius = CornerRadius::same(R_SM);

    visuals.selection.bg_fill = ACCENT.gamma_multiply(0.32);
    visuals.selection.stroke = Stroke::new(1.0, ACCENT);

    visuals.widgets.noninteractive.bg_fill = SURFACE;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(R_SM);

    visuals.widgets.inactive.bg_fill = SURFACE_RAISED;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(R_SM);

    visuals.widgets.hovered.bg_fill = SURFACE_HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, BORDER_STRONG);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, TEXT);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(R_SM);

    visuals.widgets.active.bg_fill = SURFACE_HOVER;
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
    style.spacing.scroll.bar_width = 6.0;
    style.spacing.scroll.floating = true;

    style
        .text_styles
        .insert(egui::TextStyle::Body, egui::FontId::proportional(FS_BODY));
    style
        .text_styles
        .insert(egui::TextStyle::Button, egui::FontId::proportional(FS_BODY));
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

/// Clean card container matching Discord's `Current Game` / `Related Settings` surfaces.
pub fn card_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(SURFACE)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(R_LG))
        .inner_margin(Margin::symmetric(SP_LG as i8, 14))
}

/// Compact inner container (used sparingly for code/empty chart placeholders).
pub fn subtle_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(SURFACE_SUBTLE)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(R_MD))
        .inner_margin(Margin::same(SP_MD as i8))
}

/// Restrained callout banner with faint tint and colored border.
pub fn callout_frame(accent: Color32) -> egui::Frame {
    let bg = mix_color(SURFACE, accent, 0.12);
    let border = mix_color(BORDER, accent, 0.45);
    egui::Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(R_MD))
        .inner_margin(Margin::symmetric(SP_LG as i8, SP_MD as i8))
}

fn mix_color(base: Color32, tint: Color32, t: f32) -> Color32 {
    let inv = 1.0 - t;
    Color32::from_rgb(
        (base.r() as f32 * inv + tint.r() as f32 * t) as u8,
        (base.g() as f32 * inv + tint.g() as f32 * t) as u8,
        (base.b() as f32 * inv + tint.b() as f32 * t) as u8,
    )
}

/// Thin 1px horizontal divider separating settings sections.
pub fn section_divider(ui: &mut egui::Ui) {
    ui.add_space(SP_LG);
    let w = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(w, 1.0), Sense::hover());
    ui.painter().line_segment(
        [rect.left_center(), rect.right_center()],
        Stroke::new(1.0, BORDER),
    );
    ui.add_space(SP_LG);
}

/// Draws a crisp small geometric icon centered inside `rect`.
pub fn paint_icon(painter: &egui::Painter, rect: Rect, kind: IconKind, color: Color32) {
    let c = rect.center();
    let s = rect.width().min(rect.height()) * 0.42;
    let st = Stroke::new(1.5, color);
    match kind {
        IconKind::Home => {
            let roof = [
                Pos2::new(c.x - s, c.y - s * 0.05),
                Pos2::new(c.x, c.y - s * 0.85),
                Pos2::new(c.x + s, c.y - s * 0.05),
            ];
            painter.line_segment([roof[0], roof[1]], st);
            painter.line_segment([roof[1], roof[2]], st);
            let body = Rect::from_min_max(
                Pos2::new(c.x - s * 0.65, c.y - s * 0.1),
                Pos2::new(c.x + s * 0.65, c.y + s * 0.8),
            );
            painter.rect_stroke(body, 1.0, st, egui::StrokeKind::Middle);
        }
        IconKind::Pulse => {
            let pts = [
                Pos2::new(c.x - s, c.y + s * 0.05),
                Pos2::new(c.x - s * 0.4, c.y + s * 0.05),
                Pos2::new(c.x - s * 0.15, c.y - s * 0.75),
                Pos2::new(c.x + s * 0.2, c.y + s * 0.75),
                Pos2::new(c.x + s * 0.45, c.y + s * 0.05),
                Pos2::new(c.x + s, c.y + s * 0.05),
            ];
            for w in pts.windows(2) {
                painter.line_segment([w[0], w[1]], st);
            }
        }
        IconKind::Shield => {
            let pts = [
                Pos2::new(c.x, c.y - s * 0.9),
                Pos2::new(c.x + s * 0.75, c.y - s * 0.55),
                Pos2::new(c.x + s * 0.6, c.y + s * 0.25),
                Pos2::new(c.x, c.y + s * 0.9),
                Pos2::new(c.x - s * 0.6, c.y + s * 0.25),
                Pos2::new(c.x - s * 0.75, c.y - s * 0.55),
                Pos2::new(c.x, c.y - s * 0.9),
            ];
            for w in pts.windows(2) {
                painter.line_segment([w[0], w[1]], st);
            }
        }
        IconKind::Gamepad => {
            let body = Rect::from_center_size(c, Vec2::new(s * 1.9, s * 1.2));
            painter.rect_stroke(body, 4.0, st, egui::StrokeKind::Middle);
            // D-pad
            painter.line_segment(
                [Pos2::new(c.x - s * 0.62, c.y), Pos2::new(c.x - s * 0.22, c.y)],
                st,
            );
            painter.line_segment(
                [Pos2::new(c.x - s * 0.42, c.y - s * 0.2), Pos2::new(c.x - s * 0.42, c.y + s * 0.2)],
                st,
            );
            // Face buttons
            painter.circle_filled(Pos2::new(c.x + s * 0.32, c.y + s * 0.14), 1.3, color);
            painter.circle_filled(Pos2::new(c.x + s * 0.56, c.y - s * 0.12), 1.3, color);
        }
        IconKind::Lock => {
            let body = Rect::from_min_max(
                Pos2::new(c.x - s * 0.68, c.y - s * 0.1),
                Pos2::new(c.x + s * 0.68, c.y + s * 0.8),
            );
            painter.rect_stroke(body, 2.0, st, egui::StrokeKind::Middle);
            painter.line_segment(
                [Pos2::new(c.x - s * 0.38, c.y - s * 0.1), Pos2::new(c.x - s * 0.38, c.y - s * 0.5)],
                st,
            );
            painter.line_segment(
                [Pos2::new(c.x + s * 0.38, c.y - s * 0.1), Pos2::new(c.x + s * 0.38, c.y - s * 0.5)],
                st,
            );
            painter.line_segment(
                [Pos2::new(c.x - s * 0.38, c.y - s * 0.5), Pos2::new(c.x + s * 0.38, c.y - s * 0.5)],
                st,
            );
        }
        IconKind::Sliders => {
            for (i, kx) in [-0.35_f32, 0.35, -0.1].iter().enumerate() {
                let y = c.y + (i as f32 - 1.0) * s * 0.6;
                painter.line_segment([Pos2::new(c.x - s * 0.85, y), Pos2::new(c.x + s * 0.85, y)], st);
                painter.circle_filled(Pos2::new(c.x + s * kx, y), 2.3, color);
            }
        }
        IconKind::Code => {
            painter.line_segment([Pos2::new(c.x - s * 0.35, c.y - s * 0.5), Pos2::new(c.x - s * 0.85, c.y)], st);
            painter.line_segment([Pos2::new(c.x - s * 0.85, c.y), Pos2::new(c.x - s * 0.35, c.y + s * 0.5)], st);
            painter.line_segment([Pos2::new(c.x + s * 0.35, c.y - s * 0.5), Pos2::new(c.x + s * 0.85, c.y)], st);
            painter.line_segment([Pos2::new(c.x + s * 0.85, c.y), Pos2::new(c.x + s * 0.35, c.y + s * 0.5)], st);
            painter.line_segment([Pos2::new(c.x - s * 0.12, c.y + s * 0.6), Pos2::new(c.x + s * 0.12, c.y - s * 0.6)], st);
        }
        IconKind::Search => {
            let center = Pos2::new(c.x - s * 0.15, c.y - s * 0.15);
            painter.circle_stroke(center, s * 0.55, st);
            painter.line_segment(
                [Pos2::new(c.x + s * 0.25, c.y + s * 0.25), Pos2::new(c.x + s * 0.8, c.y + s * 0.8)],
                st,
            );
        }
        IconKind::Power => {
            painter.circle_stroke(c, s * 0.68, st);
            painter.line_segment([Pos2::new(c.x, c.y - s * 0.9), Pos2::new(c.x, c.y - s * 0.1)], st);
        }
        IconKind::Message => {
            let bubble = Rect::from_min_max(
                Pos2::new(c.x - s * 0.85, c.y - s * 0.7),
                Pos2::new(c.x + s * 0.85, c.y + s * 0.42),
            );
            painter.rect_stroke(bubble, 3.0, st, egui::StrokeKind::Middle);
            painter.line_segment(
                [Pos2::new(c.x - s * 0.35, c.y + s * 0.42), Pos2::new(c.x - s * 0.55, c.y + s * 0.85)],
                st,
            );
            painter.line_segment(
                [Pos2::new(c.x - s * 0.55, c.y + s * 0.85), Pos2::new(c.x + s * 0.05, c.y + s * 0.42)],
                st,
            );
        }
    }
}

/// Small geometric status dot.
pub fn status_dot(ui: &mut egui::Ui, color: Color32, radius: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(radius * 2.0 + 2.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), radius, color);
}

/// Small Discord-style verified blurple badge with white vector checkmark.
pub fn verified_badge(ui: &mut egui::Ui) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
    let c = rect.center();
    ui.painter().circle_filled(c, 7.0, ACCENT);
    let st = Stroke::new(1.6, Color32::WHITE);
    ui.painter()
        .line_segment([Pos2::new(c.x - 3.0, c.y + 0.2), Pos2::new(c.x - 0.8, c.y + 2.6)], st);
    ui.painter()
        .line_segment([Pos2::new(c.x - 0.8, c.y + 2.6), Pos2::new(c.x + 3.4, c.y - 2.3)], st);
}

/// Pill badge combining a vector dot and plain text label.
pub fn status_pill(ui: &mut egui::Ui, color: Color32, label: &str) {
    let bg = mix_color(SURFACE, color, 0.15);
    let border = mix_color(BORDER, color, 0.4);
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

/// Discord-style pill toggle switch (40x22 px, Blurple when ON, muted gray when OFF).
pub fn toggle_switch(ui: &mut egui::Ui, on: &mut bool) -> egui::Response {
    let desired = Vec2::new(40.0, 22.0);
    let (rect, mut response) = ui.allocate_exact_size(desired, Sense::click());
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }

    let t = ui.ctx().animate_bool_responsive(response.id, *on);
    let bg = if *on {
        if response.hovered() {
            ACCENT_HOVER
        } else {
            ACCENT
        }
    } else if response.hovered() {
        Color32::from_rgb(92, 95, 105)
    } else {
        TOGGLE_OFF
    };
    let radius = rect.height() * 0.5;
    ui.painter()
        .rect_filled(rect, CornerRadius::same(radius as u8), bg);

    let knob_r = radius - 3.0;
    let x = egui::lerp((rect.left() + radius)..=(rect.right() - radius), t);
    ui.painter()
        .circle_filled(Pos2::new(x, rect.center().y), knob_r, Color32::WHITE);

    response
}

/// Horizontal setting row with left title + muted description and right pill toggle switch.
pub fn setting_toggle_row(
    ui: &mut egui::Ui,
    title: &str,
    description: &str,
    value: &mut bool,
) -> egui::Response {
    let mut toggle_resp = None;
    let total_w = ui.available_width();
    let max_text_w = (total_w - 64.0).max(160.0);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = SP_MD;
        ui.allocate_ui_with_layout(
            Vec2::new(max_text_w, 0.0),
            egui::Layout::top_down(egui::Align::LEFT),
            |ui| {
                ui.set_width(max_text_w);
                ui.spacing_mut().item_spacing.y = 3.0;
                ui.add(
                    egui::Label::new(RichText::new(title).color(TEXT).size(FS_EMPHASIS).strong())
                        .wrap(),
                );
                ui.add(
                    egui::Label::new(RichText::new(description).color(TEXT_MUTED).size(FS_LABEL))
                        .wrap(),
                );
            },
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            toggle_resp = Some(toggle_switch(ui, value));
        });
    });
    toggle_resp.expect("toggle rendered")
}

/// Clickable Discord `Related Settings` row card with icon tile, text, and right chevron.
pub fn related_setting_row(
    ui: &mut egui::Ui,
    icon: IconKind,
    title: &str,
    subtitle: &str,
) -> egui::Response {
    let desired = Vec2::new(ui.available_width(), 64.0);
    let (rect, response) = ui.allocate_exact_size(desired, Sense::click());
    let bg = if response.hovered() {
        SURFACE_RAISED
    } else {
        SURFACE
    };
    ui.painter().rect(
        rect,
        CornerRadius::same(R_LG),
        bg,
        Stroke::new(1.0, if response.hovered() { BORDER_STRONG } else { BORDER }),
        egui::StrokeKind::Inside,
    );

    let icon_bg = Rect::from_min_size(
        Pos2::new(rect.left() + 14.0, rect.center().y - 18.0),
        Vec2::splat(36.0),
    );
    ui.painter()
        .rect_filled(icon_bg, CornerRadius::same(R_MD), SURFACE_HOVER);
    paint_icon(ui.painter(), icon_bg, icon, TEXT);

    let text_clip = Rect::from_min_max(
        Pos2::new(icon_bg.right() + 14.0, rect.top() + 6.0),
        Pos2::new((rect.right() - 36.0).max(icon_bg.right() + 20.0), rect.bottom() - 6.0),
    );
    let text_painter = ui.painter().with_clip_rect(text_clip);
    text_painter.text(
        Pos2::new(icon_bg.right() + 14.0, rect.center().y - 9.0),
        egui::Align2::LEFT_CENTER,
        title,
        egui::FontId::proportional(FS_EMPHASIS),
        TEXT,
    );
    text_painter.text(
        Pos2::new(icon_bg.right() + 14.0, rect.center().y + 10.0),
        egui::Align2::LEFT_CENTER,
        subtitle,
        egui::FontId::proportional(FS_LABEL),
        TEXT_MUTED,
    );

    // Right chevron (>)
    let cx = rect.right() - 20.0;
    let cy = rect.center().y;
    let st = Stroke::new(1.8, TEXT_MUTED);
    ui.painter()
        .line_segment([Pos2::new(cx - 4.0, cy - 5.0), Pos2::new(cx + 2.0, cy)], st);
    ui.painter()
        .line_segment([Pos2::new(cx + 2.0, cy), Pos2::new(cx - 4.0, cy + 5.0)], st);

    response
}

/// Sidebar navigation category label.
pub fn sidebar_section(ui: &mut egui::Ui, label: &str) {
    ui.add_space(6.0);
    ui.label(RichText::new(label).color(TEXT_DIM).size(FS_LABEL).strong());
    ui.add_space(2.0);
}

/// Left sidebar navigation button matching Discord Settings rows.
pub fn sidebar_item(
    ui: &mut egui::Ui,
    icon: IconKind,
    label: &str,
    selected: bool,
) -> egui::Response {
    let desired = Vec2::new(ui.available_width(), 34.0);
    let (rect, response) = ui.allocate_exact_size(desired, Sense::click());
    let bg = if selected {
        SURFACE_RAISED
    } else if response.hovered() {
        Color32::from_rgb(44, 46, 52)
    } else {
        Color32::TRANSPARENT
    };
    if bg != Color32::TRANSPARENT {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(R_SM), bg);
    }
    let fg = if selected || response.hovered() {
        TEXT
    } else {
        TEXT_MUTED
    };
    let icon_rect = Rect::from_min_size(
        Pos2::new(rect.left() + 8.0, rect.center().y - 9.0),
        Vec2::splat(18.0),
    );
    paint_icon(ui.painter(), icon_rect, icon, fg);
    ui.painter().text(
        Pos2::new(icon_rect.right() + 10.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        label,
        egui::FontId::proportional(FS_BODY),
        fg,
    );
    response
}

/// Indented sub-item label with thin vertical indicator (like `Current Game` / `Added Games`).
pub fn sidebar_sub_item(ui: &mut egui::Ui, label: &str, active: bool) {
    let desired = Vec2::new(ui.available_width(), 24.0);
    let (rect, _) = ui.allocate_exact_size(desired, Sense::hover());
    let x_line = rect.left() + 17.0;
    let line_color = if active { TEXT } else { BORDER_STRONG };
    ui.painter().line_segment(
        [Pos2::new(x_line, rect.top() + 2.0), Pos2::new(x_line, rect.bottom() - 2.0)],
        Stroke::new(if active { 2.0 } else { 1.0 }, line_color),
    );
    ui.painter().text(
        Pos2::new(x_line + 14.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        label,
        egui::FontId::proportional(FS_LABEL),
        if active { TEXT } else { TEXT_DIM },
    );
}

/// Compact KPI tile with subtle surface and optional note.
pub fn metric_cell(ui: &mut egui::Ui, label: &str, value: &str, sub: Option<&str>, width: f32) {
    let inner_w = (width - SP_MD * 2.0 - 2.0).max(90.0);
    egui::Frame::new()
        .fill(SURFACE)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(R_MD))
        .inner_margin(Margin::symmetric(SP_MD as i8, 10))
        .show(ui, |ui| {
            ui.set_width(inner_w);
            ui.set_min_height(66.0);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 3.0;
                ui.add(egui::Label::new(RichText::new(label).color(TEXT_MUTED).size(FS_CAPTION)).wrap());
                ui.add(egui::Label::new(RichText::new(value).color(TEXT).size(18.0).strong()).truncate());
                if let Some(note) = sub {
                    ui.add(egui::Label::new(RichText::new(note).color(TEXT_DIM).size(FS_CAPTION)).truncate());
                }
            });
        });
}

/// Primary Blurple action button.
pub fn primary_button(ui: &mut egui::Ui, label: &str) -> egui::Response {
    let btn = egui::Button::new(RichText::new(label).color(Color32::WHITE).strong())
        .fill(ACCENT)
        .stroke(Stroke::new(1.0, ACCENT_HOVER))
        .corner_radius(CornerRadius::same(R_SM))
        .min_size(Vec2::new(0.0, 32.0));
    ui.add(btn)
}

/// Quiet secondary button.
pub fn secondary_button(ui: &mut egui::Ui, label: &str) -> egui::Response {
    let btn = egui::Button::new(RichText::new(label).color(TEXT))
        .fill(SURFACE_RAISED)
        .stroke(Stroke::new(1.0, BORDER_STRONG))
        .corner_radius(CornerRadius::same(R_SM))
        .min_size(Vec2::new(0.0, 30.0));
    ui.add(btn)
}

/// Consistent section heading + optional muted description.
pub fn section_header(ui: &mut egui::Ui, title: &str, subtitle: Option<&str>) {
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 3.0;
        ui.add(egui::Label::new(RichText::new(title).color(TEXT).size(FS_HEADING).strong()).wrap());
        if let Some(sub) = subtitle {
            ui.add(egui::Label::new(RichText::new(sub).color(TEXT_MUTED).size(FS_LABEL)).wrap());
        }
    });
}

/// Section header with a right-aligned action control, reserving width so text never overlaps.
pub fn section_header_with_right(
    ui: &mut egui::Ui,
    title: &str,
    subtitle: Option<&str>,
    right_reserve_w: f32,
    add_right: impl FnOnce(&mut egui::Ui),
) {
    let total_w = ui.available_width();
    let left_w = (total_w - right_reserve_w - SP_MD).max(180.0);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = SP_MD;
        ui.allocate_ui_with_layout(
            Vec2::new(left_w, 0.0),
            egui::Layout::top_down(egui::Align::LEFT),
            |ui| {
                ui.set_width(left_w);
                section_header(ui, title, subtitle);
            },
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::TOP), |ui| {
            add_right(ui);
        });
    });
}
