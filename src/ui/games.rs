use eframe::egui::{self, RichText};

use crate::config::{AppConfig, GameEntry, builtin_game_catalog};
use crate::win::process::{detect_running_gui_apps, pick_exe_file_dialog};

use super::DpingUiState;
use super::theme::{self, IconKind};

pub(crate) enum GamesAction {
    None,
    SaveConfig,
    OpenSafelist,
    OpenChecks,
}

/// Merges the built-in game catalog with user-configured games without dropping custom entries.
pub(crate) fn merge_catalog_with_config(configured: &[GameEntry]) -> Vec<GameEntry> {
    let mut merged = builtin_game_catalog();
    for entry in &mut merged {
        if let Some(user_entry) = configured
            .iter()
            .find(|g| g.id.eq_ignore_ascii_case(&entry.id))
        {
            entry.enabled = user_entry.enabled;
        } else {
            entry.enabled = false;
        }
    }
    merged
}

/// Updates a built-in catalog game inside `AppConfig`, preserving all custom entries.
pub(crate) fn toggle_catalog_game(config: &mut AppConfig, template: &GameEntry, enabled: bool) {
    if let Some(existing) = config
        .games
        .iter_mut()
        .find(|g| g.id.eq_ignore_ascii_case(&template.id))
    {
        existing.enabled = enabled;
    } else if enabled {
        let mut entry = template.clone();
        entry.enabled = true;
        config.games.push(entry);
    }
}

fn open_auto_detect_picker(state: &mut DpingUiState) {
    state.show_manual_game_form = true;
    state.detected_apps = detect_running_gui_apps();
    state.selected_detected_idx = if state.detected_apps.is_empty() {
        None
    } else {
        Some(0)
    };
}

/// Discord `Registered Games`-inspired page: Current Game card, auto-detect app picker, toggle rows.
pub(crate) fn render_registered_games(ui: &mut egui::Ui, state: &mut DpingUiState) -> GamesAction {
    let mut action = GamesAction::None;

    // 1. Current Game card.
    theme::section_header(ui, "Game Saat Ini", None);
    ui.add_space(theme::SP_SM);

    let active_game = state.status.as_ref().and_then(|s| s.active_game.clone());
    let current_ping = state.status.as_ref().and_then(|s| s.current_ping_ms);
    let current_jitter = state
        .status
        .as_ref()
        .map(|s| s.current_jitter_ms)
        .unwrap_or(0.0);

    theme::card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        if let Some(game) = active_game {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 3.0;
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(&game)
                                .color(theme::TEXT)
                                .size(theme::FS_EMPHASIS)
                                .strong(),
                        );
                        theme::verified_badge(ui);
                    });
                    ui.label(
                        RichText::new(match current_ping {
                            Some(ms) => format!(
                                "Sedang dipantau · Ping {ms:.1} ms · Jitter {current_jitter:.1} ms"
                            ),
                            None => "Sedang dipantau · Menunggu sampel ping server".to_string(),
                        })
                        .color(theme::TEXT_MUTED)
                        .size(theme::FS_LABEL),
                    );
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    theme::status_pill(ui, theme::OK, "Aktif");
                });
            });
        } else {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 3.0;
                ui.label(
                    RichText::new("Tidak ada game terdeteksi")
                        .color(theme::TEXT)
                        .size(theme::FS_EMPHASIS)
                        .strong(),
                );
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    ui.label(
                        RichText::new("Game kamu belum ada di daftar?")
                            .color(theme::TEXT_MUTED)
                            .size(theme::FS_LABEL),
                    );
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new("Tambahkan!")
                                    .color(theme::INFO)
                                    .size(theme::FS_LABEL),
                            )
                            .frame(false),
                        )
                        .clicked()
                    {
                        if state.show_manual_game_form {
                            state.show_manual_game_form = false;
                        } else {
                            open_auto_detect_picker(state);
                        }
                    }
                });
            });
        }
    });

    // Discord-style Auto-Detect Game Picker dropdown!
    if state.show_manual_game_form {
        ui.add_space(theme::SP_SM);
        theme::card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Pilih Game / Aplikasi yang Sedang Berjalan")
                        .color(theme::TEXT)
                        .strong(),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new("Tutup")
                                    .color(theme::TEXT_MUTED)
                                    .size(theme::FS_LABEL),
                            )
                            .frame(false),
                        )
                        .clicked()
                    {
                        state.show_manual_game_form = false;
                    }
                    if theme::secondary_button(ui, "Segarkan").clicked() {
                        open_auto_detect_picker(state);
                    }
                });
            });
            ui.add_space(theme::SP_XS);
            ui.label(
                RichText::new(
                    "DPing mendeteksi jendela aplikasi aktif tanpa membuka handle ke proses game (aman anti-cheat).",
                )
                .color(theme::TEXT_MUTED)
                .size(theme::FS_CAPTION),
            );
            ui.add_space(theme::SP_SM);

            let selected_label = state
                .selected_detected_idx
                .and_then(|i| state.detected_apps.get(i))
                .map(|app| format!("{} ({})", app.display_name, app.exe_name))
                .unwrap_or_else(|| {
                    if state.detected_apps.is_empty() {
                        "Tidak ada aplikasi jendela terdeteksi".to_string()
                    } else {
                        "Pilih aplikasi...".to_string()
                    }
                });

            ui.horizontal_wrapped(|ui| {
                egui::ComboBox::from_id_salt("auto_detect_game_picker")
                    .selected_text(selected_label)
                    .width((ui.available_width() - 130.0).clamp(220.0, 480.0))
                    .show_ui(ui, |ui| {
                        for (idx, app) in state.detected_apps.iter().enumerate() {
                            let row = format!("{} ({})", app.display_name, app.exe_name);
                            ui.selectable_value(&mut state.selected_detected_idx, Some(idx), row);
                        }
                    });

                let can_add = state
                    .selected_detected_idx
                    .and_then(|i| state.detected_apps.get(i))
                    .is_some();
                if ui
                    .add_enabled(
                        can_add,
                        egui::Button::new(
                            RichText::new("Tambah Game")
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
                    if let Some(app) = state
                        .selected_detected_idx
                        .and_then(|i| state.detected_apps.get(i))
                        .cloned()
                    {
                        if let Some(existing) = state
                            .config
                            .games
                            .iter_mut()
                            .find(|g| g.exe_name.eq_ignore_ascii_case(&app.exe_name))
                        {
                            existing.enabled = true;
                        } else {
                            let base_id = app
                                .exe_name
                                .trim_end_matches(".exe")
                                .trim_end_matches(".EXE")
                                .to_ascii_lowercase()
                                .replace(' ', "_");
                            state.config.games.push(GameEntry {
                                id: base_id,
                                display_name: app.display_name.clone(),
                                exe_name: app.exe_name.clone(),
                                owned_by_launcher: None,
                                enabled: true,
                            });
                        }
                        state.toast = Some((
                            format!("{} ditambahkan ke daftar game.", app.display_name),
                            false,
                        ));
                        state.show_manual_game_form = false;
                        action = GamesAction::SaveConfig;
                    }
                }
            });

            ui.add_space(theme::SP_SM);
            ui.collapsing("Input manual (.exe) jika game belum dibuka", |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut state.new_game_name)
                            .hint_text("Nama game")
                            .desired_width(150.0),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut state.new_game_exe)
                            .hint_text("Nama file .exe")
                            .desired_width(180.0),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut state.new_game_launcher)
                            .hint_text("Launcher (opsional)")
                            .desired_width(150.0),
                    );
                    if theme::secondary_button(ui, "Tambahkan Manual").clicked() {
                        let name = state.new_game_name.trim();
                        let exe = state.new_game_exe.trim();
                        if !name.is_empty() && !exe.is_empty() {
                            let id = name.to_ascii_lowercase().replace(' ', "_");
                            let launcher = state.new_game_launcher.trim();
                            state.config.games.push(GameEntry {
                                id,
                                display_name: name.to_string(),
                                exe_name: exe.to_string(),
                                owned_by_launcher: if launcher.is_empty() {
                                    None
                                } else {
                                    Some(launcher.to_string())
                                },
                                enabled: true,
                            });
                            state.new_game_name.clear();
                            state.new_game_exe.clear();
                            state.new_game_launcher.clear();
                            state.show_manual_game_form = false;
                            action = GamesAction::SaveConfig;
                        }
                    }
                });
            });
        });
    }

    theme::section_divider(ui);

    // 2. Registered / Added Games list.
    ui.horizontal_wrapped(|ui| {
        theme::section_header(
            ui,
            "Game Terdaftar",
            Some("Aktifkan toggle agar DPing otomatis menjaga koneksi saat game berjalan."),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if theme::secondary_button(ui, "+ Tambah").clicked() {
                open_auto_detect_picker(state);
            }
            ui.add(
                egui::TextEdit::singleline(&mut state.game_search)
                    .hint_text("Cari game...")
                    .desired_width(170.0),
            );
        });
    });
    ui.add_space(theme::SP_MD);

    let query = state.game_search.trim().to_ascii_lowercase();
    let catalog = merge_catalog_with_config(&state.config.games);
    let mut filtered: Vec<GameEntry> = catalog
        .into_iter()
        .filter(|g| query.is_empty() || g.display_name.to_ascii_lowercase().contains(&query))
        .collect();
    filtered.sort_by_key(|g| (!g.enabled, g.display_name.to_ascii_lowercase()));

    let mut changed = false;
    for (idx, game) in filtered.iter().enumerate() {
        ui.horizontal(|ui| {
            ui.set_min_height(46.0);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    ui.label(
                        RichText::new(&game.display_name)
                            .color(theme::TEXT)
                            .size(theme::FS_EMPHASIS)
                            .strong(),
                    );
                    theme::verified_badge(ui);
                });
                let sub = match &game.owned_by_launcher {
                    Some(launcher) => format!("{} · Launcher dilindungi: {launcher}", game.exe_name),
                    None => game.exe_name.clone(),
                };
                ui.label(RichText::new(sub).color(theme::TEXT_MUTED).size(theme::FS_LABEL));
            });

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let mut enabled = game.enabled;
                if theme::toggle_switch(ui, &mut enabled).changed() {
                    toggle_catalog_game(&mut state.config, game, enabled);
                    changed = true;
                }
            });
        });

        if idx + 1 < filtered.len() {
            let w = ui.available_width();
            let (rect, _) = ui.allocate_exact_size(egui::vec2(w, 1.0), egui::Sense::hover());
            ui.painter().line_segment(
                [rect.left_center(), rect.right_center()],
                egui::Stroke::new(1.0, theme::BORDER.gamma_multiply(0.55)),
            );
        }
    }

    // Custom games (not in built-in catalog).
    let builtin_ids: Vec<String> = builtin_game_catalog()
        .into_iter()
        .map(|g| g.id.to_ascii_lowercase())
        .collect();
    let custom_games: Vec<(String, String, String, bool)> = state
        .config
        .games
        .iter()
        .filter(|g| !builtin_ids.contains(&g.id.to_ascii_lowercase()))
        .map(|g| (g.id.clone(), g.display_name.clone(), g.exe_name.clone(), g.enabled))
        .collect();

    if !custom_games.is_empty() {
        ui.add_space(theme::SP_MD);
        ui.label(
            RichText::new("Game Kustom")
                .color(theme::TEXT_DIM)
                .size(theme::FS_LABEL)
                .strong(),
        );
        ui.add_space(theme::SP_XS);
        let mut remove_custom_id = None;
        for (id, name, exe, enabled) in custom_games {
            ui.horizontal(|ui| {
                ui.set_min_height(44.0);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.label(
                        RichText::new(&name)
                            .color(theme::TEXT)
                            .size(theme::FS_EMPHASIS)
                            .strong(),
                    );
                    ui.label(RichText::new(&exe).color(theme::TEXT_MUTED).size(theme::FS_LABEL));
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let mut checked = enabled;
                    if theme::toggle_switch(ui, &mut checked).changed() {
                        if let Some(slot) = state.config.games.iter_mut().find(|g| g.id == id) {
                            slot.enabled = checked;
                            changed = true;
                        }
                    }
                    if theme::secondary_button(ui, "Hapus").clicked() {
                        remove_custom_id = Some(id);
                    }
                });
            });
        }
        if let Some(id) = remove_custom_id {
            state.config.games.retain(|g| g.id != id);
            changed = true;
        }
    }

    if changed {
        action = GamesAction::SaveConfig;
    }

    theme::section_divider(ui);

    // 3. Related Settings cards.
    ui.label(
        RichText::new("Pengaturan Terkait")
            .color(theme::TEXT_MUTED)
            .size(theme::FS_LABEL)
            .strong(),
    );
    ui.add_space(theme::SP_SM);
    if theme::related_setting_row(
        ui,
        IconKind::Lock,
        "Safelist & Jeda Aplikasi",
        "Atur aplikasi yang selalu dilindungi atau boleh dijeda saat bermain.",
    )
    .clicked()
    {
        action = GamesAction::OpenSafelist;
    }
    ui.add_space(theme::SP_SM);
    if theme::related_setting_row(
        ui,
        IconKind::Pulse,
        "Cek Koneksi",
        "Uji bufferbloat, kecepatan DNS, dan status Cloudflare WARP.",
    )
    .clicked()
    {
        action = GamesAction::OpenChecks;
    }

    action
}

/// Dedicated Safelist & Opt-In Suspend page with running-app picker and File Explorer browse.
pub(crate) fn render_safelist_page(ui: &mut egui::Ui, state: &mut DpingUiState) -> GamesAction {
    let mut action = GamesAction::None;

    let add_unique = |list: &mut Vec<String>, exe: &str| -> bool {
        let trimmed = exe.trim();
        if !trimmed.is_empty() && !list.iter().any(|s| s.eq_ignore_ascii_case(trimmed)) {
            list.push(trimmed.to_string());
            true
        } else {
            false
        }
    };

    theme::section_header(
        ui,
        "Safelist Ketat (Selalu Dilindungi)",
        Some("Aplikasi di daftar ini tidak pernah dijeda atau diturunkan prioritasnya saat bermain."),
    );
    ui.add_space(theme::SP_MD);

    let mut remove_safe_idx = None;
    ui.horizontal_wrapped(|ui| {
        for (idx, item) in state.config.strict_safelist.iter().enumerate() {
            if theme::secondary_button(ui, &format!("{item}  x")).clicked() {
                remove_safe_idx = Some(idx);
            }
        }
    });
    if let Some(idx) = remove_safe_idx {
        state.config.strict_safelist.remove(idx);
        action = GamesAction::SaveConfig;
    }
    ui.add_space(theme::SP_SM);

    ui.horizontal_wrapped(|ui| {
        if theme::primary_button(ui, "Pilih File (.exe)...").clicked() {
            if let Some(exe) = pick_exe_file_dialog() {
                if add_unique(&mut state.config.strict_safelist, &exe) {
                    state.toast = Some((format!("{exe} ditambahkan ke Safelist."), false));
                    action = GamesAction::SaveConfig;
                }
            }
        }
        if theme::secondary_button(ui, "Segarkan Aplikasi Aktif").clicked() {
            state.detected_apps = detect_running_gui_apps();
            state.selected_detected_idx = if state.detected_apps.is_empty() {
                None
            } else {
                Some(0)
            };
        }
    });
    if !state.detected_apps.is_empty() {
        ui.add_space(theme::SP_XS);
        ui.horizontal_wrapped(|ui| {
            let sel_label = state
                .selected_detected_idx
                .and_then(|i| state.detected_apps.get(i))
                .map(|a| format!("{} ({})", a.display_name, a.exe_name))
                .unwrap_or_else(|| "Pilih aplikasi aktif...".to_string());
            egui::ComboBox::from_id_salt("safelist_app_picker")
                .selected_text(sel_label)
                .width(300.0)
                .show_ui(ui, |ui| {
                    for (idx, app) in state.detected_apps.iter().enumerate() {
                        let row = format!("{} ({})", app.display_name, app.exe_name);
                        ui.selectable_value(&mut state.selected_detected_idx, Some(idx), row);
                    }
                });
            if theme::secondary_button(ui, "+ Tambah ke Safelist").clicked() {
                if let Some(app) = state
                    .selected_detected_idx
                    .and_then(|i| state.detected_apps.get(i))
                    .cloned()
                {
                    if add_unique(&mut state.config.strict_safelist, &app.exe_name) {
                        state.toast =
                            Some((format!("{} ditambahkan ke Safelist.", app.exe_name), false));
                        action = GamesAction::SaveConfig;
                    }
                }
            }
        });
    }
    ui.add_space(theme::SP_XS);
    ui.horizontal(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut state.new_safelist_exe)
                .hint_text("Atau ketik manual, mis. obs64.exe")
                .desired_width(240.0),
        );
        if theme::secondary_button(ui, "Tambah").clicked()
            && add_unique(&mut state.config.strict_safelist, &state.new_safelist_exe)
        {
            state.new_safelist_exe.clear();
            action = GamesAction::SaveConfig;
        }
    });

    theme::section_divider(ui);

    theme::section_header(
        ui,
        "Aplikasi Boleh Dijeda Sementara (Opt-In)",
        Some("Hanya dijeda ketika terjadi lonjakan lokal. Launcher milik game aktif selalu dilindungi otomatis."),
    );
    ui.add_space(theme::SP_MD);

    let mut remove_sus_idx = None;
    ui.horizontal_wrapped(|ui| {
        for (idx, item) in state.config.auto_suspend_opt_in.iter().enumerate() {
            if theme::secondary_button(ui, &format!("{item}  x")).clicked() {
                remove_sus_idx = Some(idx);
            }
        }
    });
    if let Some(idx) = remove_sus_idx {
        state.config.auto_suspend_opt_in.remove(idx);
        action = GamesAction::SaveConfig;
    }
    ui.add_space(theme::SP_SM);

    ui.horizontal_wrapped(|ui| {
        if theme::secondary_button(ui, "Pilih File (.exe)...").clicked() {
            if let Some(exe) = pick_exe_file_dialog() {
                if add_unique(&mut state.config.auto_suspend_opt_in, &exe) {
                    state.toast = Some((format!("{exe} ditambahkan ke Opt-In."), false));
                    action = GamesAction::SaveConfig;
                }
            }
        }
        if !state.detected_apps.is_empty() && theme::secondary_button(ui, "+ Tambah Aplikasi Terpilih").clicked() {
            if let Some(app) = state
                .selected_detected_idx
                .and_then(|i| state.detected_apps.get(i))
                .cloned()
            {
                if add_unique(&mut state.config.auto_suspend_opt_in, &app.exe_name) {
                    state.toast = Some((format!("{} ditambahkan ke Opt-In.", app.exe_name), false));
                    action = GamesAction::SaveConfig;
                }
            }
        }
    });
    ui.add_space(theme::SP_XS);
    ui.horizontal(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut state.new_suspend_exe)
                .hint_text("Atau ketik manual, mis. OneDrive.exe")
                .desired_width(240.0),
        );
        if theme::secondary_button(ui, "Tambah Opt-In").clicked()
            && add_unique(&mut state.config.auto_suspend_opt_in, &state.new_suspend_exe)
        {
            state.new_suspend_exe.clear();
            action = GamesAction::SaveConfig;
        }
    });

    action
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_merge_catalog_preserves_custom_and_toggles_cleanly() {
        let mut cfg = AppConfig::default();
        let custom = GameEntry {
            id: "my_custom_game".to_string(),
            display_name: "My Custom".to_string(),
            exe_name: "mygame.exe".to_string(),
            owned_by_launcher: None,
            enabled: true,
        };
        cfg.games.push(custom);

        let rust_tpl = builtin_game_catalog()
            .into_iter()
            .find(|g| g.id == "rust")
            .unwrap();
        toggle_catalog_game(&mut cfg, &rust_tpl, true);
        assert!(cfg.games.iter().any(|g| g.id == "rust" && g.enabled));
        assert!(cfg.games.iter().any(|g| g.id == "my_custom_game"));

        toggle_catalog_game(&mut cfg, &rust_tpl, false);
        let merged = merge_catalog_with_config(&cfg.games);
        assert!(!merged.iter().find(|g| g.id == "rust").unwrap().enabled);
        assert!(merged.iter().find(|g| g.id == "valorant").unwrap().enabled);
        assert!(cfg.games.iter().any(|g| g.id == "my_custom_game"));
    }
}
