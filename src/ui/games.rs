use eframe::egui::{self, RichText};

use crate::config::{AppConfig, GameEntry, builtin_game_catalog};

use super::DpingUiState;
use super::theme;

pub(crate) enum GamesAction {
    None,
    SaveConfig,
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

pub(crate) fn render(ui: &mut egui::Ui, state: &mut DpingUiState) -> GamesAction {
    let mut action = GamesAction::None;

    ui.horizontal(|ui| {
        theme::section_header(
            ui,
            "Game & Aplikasi",
            Some("Centang game yang Anda mainkan tanpa perlu mengetik nama file .exe."),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if theme::primary_button(ui, "Simpan Pengaturan").clicked() {
                action = GamesAction::SaveConfig;
            }
        });
    });
    ui.add_space(theme::SP_MD);

    // 1. Built-in game catalog.
    theme::card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            theme::section_header(ui, "Katalog Game Populer", None);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut state.game_search)
                        .hint_text("Cari game...")
                        .desired_width(200.0),
                );
            });
        });
        ui.add_space(theme::SP_SM);

        let query = state.game_search.trim().to_ascii_lowercase();
        let catalog = merge_catalog_with_config(&state.config.games);
        let filtered: Vec<GameEntry> = catalog
            .into_iter()
            .filter(|g| query.is_empty() || g.display_name.to_ascii_lowercase().contains(&query))
            .collect();

        if filtered.is_empty() {
            ui.label(
                RichText::new("Tidak ada game yang cocok dengan pencarian.")
                    .color(theme::TEXT_MUTED),
            );
        } else {
            egui::Grid::new("game_catalog_grid")
                .num_columns(3)
                .spacing([theme::SP_LG, theme::SP_SM])
                .show(ui, |ui| {
                    for (idx, game) in filtered.iter().enumerate() {
                        let mut enabled = game.enabled;
                        if ui.checkbox(&mut enabled, &game.display_name).changed() {
                            toggle_catalog_game(&mut state.config, game, enabled);
                        }
                        if (idx + 1) % 3 == 0 {
                            ui.end_row();
                        }
                    }
                    if filtered.len() % 3 != 0 {
                        ui.end_row();
                    }
                });
        }

        // Custom games (those not present in built-in catalog).
        let builtin_ids: Vec<String> = builtin_game_catalog()
            .into_iter()
            .map(|g| g.id.to_ascii_lowercase())
            .collect();
        let mut remove_custom_id: Option<String> = None;
        let custom_games: Vec<(String, String, String, bool)> = state
            .config
            .games
            .iter()
            .filter(|g| !builtin_ids.contains(&g.id.to_ascii_lowercase()))
            .map(|g| (g.id.clone(), g.display_name.clone(), g.exe_name.clone(), g.enabled))
            .collect();

        if !custom_games.is_empty() {
            ui.add_space(theme::SP_MD);
            ui.label(RichText::new("Game Kustom").color(theme::TEXT_MUTED).size(theme::FS_LABEL));
            for (id, name, exe, enabled) in custom_games {
                ui.horizontal(|ui| {
                    let mut checked = enabled;
                    if ui.checkbox(&mut checked, format!("{name} ({exe})")).changed() {
                        if let Some(slot) = state.config.games.iter_mut().find(|g| g.id == id) {
                            slot.enabled = checked;
                        }
                    }
                    if theme::secondary_button(ui, "Hapus").clicked() {
                        remove_custom_id = Some(id);
                    }
                });
            }
        }
        if let Some(id) = remove_custom_id {
            state.config.games.retain(|g| g.id != id);
        }

        ui.add_space(theme::SP_SM);
        ui.collapsing("Tambah Game Manual (Lanjutan)", |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut state.new_game_name)
                        .hint_text("Nama game")
                        .desired_width(140.0),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut state.new_game_exe)
                        .hint_text("Nama file .exe")
                        .desired_width(180.0),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut state.new_game_launcher)
                        .hint_text("Launcher (opsional)")
                        .desired_width(160.0),
                );
                if theme::secondary_button(ui, "Tambahkan").clicked() {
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
                    }
                }
            });
        });
    });

    ui.add_space(theme::SP_MD);

    // 2. Strict safelist.
    theme::card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        theme::section_header(
            ui,
            "Safelist Ketat (Selalu Dilindungi)",
            Some("Aplikasi di daftar ini tidak pernah dijeda atau diturunkan prioritasnya."),
        );
        ui.add_space(theme::SP_SM);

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
        }
        ui.add_space(theme::SP_SM);
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut state.new_safelist_exe)
                    .hint_text("Contoh: obs64.exe")
                    .desired_width(220.0),
            );
            if theme::secondary_button(ui, "Tambah ke Safelist").clicked() {
                let exe = state.new_safelist_exe.trim();
                if !exe.is_empty()
                    && !state
                        .config
                        .strict_safelist
                        .iter()
                        .any(|s| s.eq_ignore_ascii_case(exe))
                {
                    state.config.strict_safelist.push(exe.to_string());
                    state.new_safelist_exe.clear();
                }
            }
        });
    });

    ui.add_space(theme::SP_MD);

    // 3. Opt-in suspend list.
    theme::card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        theme::section_header(
            ui,
            "Aplikasi Boleh Dijeda Sementara (Opt-In)",
            Some(
                "Hanya aktif saat terjadi lonjakan lokal. Launcher milik game yang sedang berjalan tetap dilindungi otomatis.",
            ),
        );
        ui.add_space(theme::SP_SM);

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
        }
        ui.add_space(theme::SP_SM);
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut state.new_suspend_exe)
                    .hint_text("Contoh: OneDrive.exe")
                    .desired_width(220.0),
            );
            if theme::secondary_button(ui, "Tambah Opt-In").clicked() {
                let exe = state.new_suspend_exe.trim();
                if !exe.is_empty()
                    && !state
                        .config
                        .auto_suspend_opt_in
                        .iter()
                        .any(|s| s.eq_ignore_ascii_case(exe))
                {
                    state.config.auto_suspend_opt_in.push(exe.to_string());
                    state.new_suspend_exe.clear();
                }
            }
        });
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
        cfg.games.push(custom.clone());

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
