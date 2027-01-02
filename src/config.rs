use serde::{Deserialize, Serialize};

/// A game entry tracked by DPing for automatic latency guarding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GameEntry {
    pub id: String,
    pub display_name: String,
    pub exe_name: String,
    pub owned_by_launcher: Option<String>,
    pub enabled: bool,
}

/// Supported read-only AI consultation providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AiProvider {
    #[default]
    OpenAiCompatible,
    Gemini,
}

/// Optional read-only AI consultation settings using a user-supplied API key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiConfig {
    pub enabled: bool,
    pub provider: AiProvider,
    pub endpoint_url: String,
    pub model: String,
    pub encrypted_api_key_b64: Option<String>,
}

impl Default for AiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: AiProvider::OpenAiCompatible,
            endpoint_url: "https://api.openai.com/v1/chat/completions".to_string(),
            model: "gpt-4o-mini".to_string(),
            encrypted_api_key_b64: None,
        }
    }
}

/// Opt-in sanitized unknown-issue reporting configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AdminLogConfig {
    pub opt_in_auto_send: bool,
    pub endpoint_url: String,
}

pub const DEFAULT_GITHUB_RELEASE_REPO: &str = "Diimsx/DPing";
/// Default hosted proxy URL (no secrets embedded; users can override in settings).
pub const DEFAULT_SERVICE_BASE_URL: &str = "https://dping-proxy.onrender.com";

/// Returns the user-configured proxy URL when non-empty, or falls back to `DEFAULT_SERVICE_BASE_URL`.
pub fn resolve_service_base_url(configured: &str) -> &str {
    let trimmed = configured.trim();
    if trimmed.is_empty() {
        option_env!("DPING_SERVICE_URL").unwrap_or(DEFAULT_SERVICE_BASE_URL)
    } else {
        trimmed
    }
}

fn default_true() -> bool {
    true
}

fn default_release_repo() -> String {
    DEFAULT_GITHUB_RELEASE_REPO.to_string()
}

fn default_service_base_url() -> String {
    option_env!("DPING_SERVICE_URL")
        .unwrap_or(DEFAULT_SERVICE_BASE_URL)
        .to_string()
}

/// Root persisted DPing configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppConfig {
    pub games: Vec<GameEntry>,
    pub strict_safelist: Vec<String>,
    pub auto_suspend_opt_in: Vec<String>,
    pub auto_start_enabled: bool,
    #[serde(default = "default_true")]
    pub auto_pause_wifi_scan: bool,
    #[serde(default = "default_true")]
    pub auto_focus_mode: bool,
    #[serde(default)]
    pub keep_warp_enabled: bool,
    pub ai: AiConfig,
    pub admin_log: AdminLogConfig,
    #[serde(default = "default_release_repo")]
    pub github_release_repo: String,
    #[serde(default = "default_service_base_url")]
    pub service_base_url: String,
}

/// Returns the built-in catalog of popular multiplayer games so users can enable them in 1 click.
pub fn builtin_game_catalog() -> Vec<GameEntry> {
    let item = |id: &str, name: &str, exe: &str, launcher: Option<&str>, enabled: bool| GameEntry {
        id: id.to_string(),
        display_name: name.to_string(),
        exe_name: exe.to_string(),
        owned_by_launcher: launcher.map(str::to_string),
        enabled,
    };
    vec![
        item("valorant", "Valorant", "VALORANT-Win64-Shipping.exe", Some("RiotClientServices.exe"), true),
        item("cs2", "Counter-Strike 2", "cs2.exe", Some("steam.exe"), true),
        item("dota2", "Dota 2", "dota2.exe", Some("steam.exe"), true),
        item("lol", "League of Legends", "League of Legends.exe", Some("RiotClientServices.exe"), false),
        item("apex", "Apex Legends", "r5apex.exe", Some("steam.exe"), false),
        item("fortnite", "Fortnite", "FortniteClient-Win64-Shipping.exe", Some("EpicGamesLauncher.exe"), false),
        item("pubg", "PUBG: Battlegrounds", "TslGame.exe", Some("steam.exe"), false),
        item("ow2", "Overwatch 2", "Overwatch.exe", Some("Battle.net.exe"), false),
        item("rust", "Rust", "RustClient.exe", Some("steam.exe"), false),
        item("rocketleague", "Rocket League", "RocketLeague.exe", Some("EpicGamesLauncher.exe"), false),
        item("rainbowsix", "Rainbow Six Siege", "RainbowSix.exe", Some("upc.exe"), false),
        item("deadbydaylight", "Dead by Daylight", "DeadByDaylight-Win64-Shipping.exe", Some("steam.exe"), false),
        item("hunt", "Hunt: Showdown", "HuntGame.exe", Some("steam.exe"), false),
        item("genshin", "Genshin Impact", "GenshinImpact.exe", Some("launcher.exe"), false),
        item("roblox", "Roblox", "RobloxPlayerBeta.exe", None, false),
        item("minecraft", "Minecraft (Java)", "javaw.exe", Some("MinecraftLauncher.exe"), false),
        item("zomboid", "Project Zomboid", "ProjectZomboid64.exe", Some("steam.exe"), false),
        item("wot", "World of Tanks", "WorldOfTanks.exe", Some("wgc.exe"), false),
        item("bodycam", "Bodycam", "Bodycam-Win64-Shipping.exe", Some("steam.exe"), false),
        item("csgo", "CS:GO Legacy", "csgo.exe", Some("steam.exe"), false),
        item("maplestory", "MapleStory", "MapleStory.exe", Some("NexonLauncher.exe"), false),
        item("warthunder", "War Thunder", "aces.exe", Some("steam.exe"), false),
    ]
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            games: builtin_game_catalog()
                .into_iter()
                .filter(|g| g.enabled)
                .collect(),
            strict_safelist: vec![
                "Discord.exe".to_string(),
                "obs64.exe".to_string(),
                "ts3client_win64.exe".to_string(),
                "vgc.exe".to_string(),
                "RiotClientServices.exe".to_string(),
                "Riot Client.exe".to_string(),
                "RiotClientUx.exe".to_string(),
                "RiotClientCrashHandler.exe".to_string(),
                "VALORANT.exe".to_string(),
                "svchost.exe".to_string(),
                "explorer.exe".to_string(),
                "dping.exe".to_string(),
            ],
            auto_suspend_opt_in: vec!["OneDrive.exe".to_string()],
            auto_start_enabled: false,
            auto_pause_wifi_scan: true,
            auto_focus_mode: true,
            keep_warp_enabled: false,
            ai: AiConfig::default(),
            admin_log: AdminLogConfig::default(),
            github_release_repo: default_release_repo(),
            service_base_url: default_service_base_url(),
        }
    }
}

/// Action policy resolved for a running background process during an active game session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProcessActionPolicy {
    StrictProtected,
    OptInSuspendAllowed,
    ThrottleUploadAndPriority,
}

fn exe_basename(name: &str) -> &str {
    name.trim().rsplit(['\\', '/']).next().unwrap_or(name).trim()
}

/// Resolves what remediation policy may be applied to `process_name` while `active_game` runs.
///
/// `strict_safelist`, the active game executable itself, and the active game's own launcher
/// always override `auto_suspend_opt_in` and evaluate to `ProcessActionPolicy::StrictProtected`.
pub fn resolve_protection_decision(
    process_name: &str,
    active_game: Option<&GameEntry>,
    cfg: &AppConfig,
) -> ProcessActionPolicy {
    let target = exe_basename(process_name);
    if target.is_empty() {
        return ProcessActionPolicy::StrictProtected;
    }

    if let Some(game) = active_game {
        if exe_basename(&game.exe_name).eq_ignore_ascii_case(target) {
            return ProcessActionPolicy::StrictProtected;
        }
        if let Some(launcher) = game.owned_by_launcher.as_deref() {
            if exe_basename(launcher).eq_ignore_ascii_case(target) {
                return ProcessActionPolicy::StrictProtected;
            }
        }
    }

    if cfg
        .strict_safelist
        .iter()
        .any(|protected| exe_basename(protected).eq_ignore_ascii_case(target))
    {
        return ProcessActionPolicy::StrictProtected;
    }

    if cfg
        .auto_suspend_opt_in
        .iter()
        .any(|opt_in| exe_basename(opt_in).eq_ignore_ascii_case(target))
    {
        return ProcessActionPolicy::OptInSuspendAllowed;
    }

    ProcessActionPolicy::ThrottleUploadAndPriority
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config_contains_valorant_and_safelist() {
        let cfg = AppConfig::default();
        assert!(cfg
            .games
            .iter()
            .any(|g| g.exe_name.eq_ignore_ascii_case("VALORANT-Win64-Shipping.exe")));
        for must_protect in [
            "Discord.exe",
            "obs64.exe",
            "vgc.exe",
            "svchost.exe",
            "Riot Client.exe",
            "RiotClientUx.exe",
            "RiotClientCrashHandler.exe",
            "VALORANT.exe",
        ] {
            assert!(
                cfg.strict_safelist
                    .iter()
                    .any(|s| s.eq_ignore_ascii_case(must_protect)),
                "missing {must_protect} in strict_safelist"
            );
        }
        assert!(!cfg.admin_log.opt_in_auto_send);
    }

    #[test]
    fn test_active_game_launcher_cannot_be_suspended() {
        let mut cfg = AppConfig::default();
        cfg.auto_suspend_opt_in.push("steam.exe".into());
        let cs2 = GameEntry {
            id: "cs2".into(),
            display_name: "Counter-Strike 2".into(),
            exe_name: "cs2.exe".into(),
            owned_by_launcher: Some("steam.exe".into()),
            enabled: true,
        };
        assert_eq!(
            resolve_protection_decision("steam.exe", Some(&cs2), &cfg),
            ProcessActionPolicy::StrictProtected
        );
        let valorant = cfg.games.iter().find(|g| g.id == "valorant").unwrap();
        assert_eq!(
            resolve_protection_decision("steam.exe", Some(valorant), &cfg),
            ProcessActionPolicy::OptInSuspendAllowed
        );
    }

    #[test]
    fn test_safelist_and_active_game_override_opt_in_and_default_throttles() {
        let mut cfg = AppConfig::default();
        cfg.auto_suspend_opt_in.push("Discord.exe".into());
        let valorant = cfg.games.iter().find(|g| g.id == "valorant").unwrap();

        assert_eq!(
            resolve_protection_decision("discord.exe", Some(valorant), &cfg),
            ProcessActionPolicy::StrictProtected
        );
        assert_eq!(
            resolve_protection_decision("VALORANT-Win64-Shipping.exe", Some(valorant), &cfg),
            ProcessActionPolicy::StrictProtected
        );
        assert_eq!(
            resolve_protection_decision("OneDrive.exe", Some(valorant), &cfg),
            ProcessActionPolicy::OptInSuspendAllowed
        );
        assert_eq!(
            resolve_protection_decision("chrome.exe", Some(valorant), &cfg),
            ProcessActionPolicy::ThrottleUploadAndPriority
        );
    }

    #[test]
    fn test_app_config_serde_roundtrip() {
        let cfg = AppConfig::default();
        let json = serde_json::to_string(&cfg).expect("serialize AppConfig");
        let parsed: AppConfig = serde_json::from_str(&json).expect("deserialize AppConfig");
        assert_eq!(cfg, parsed);
    }

    #[test]
    fn test_builtin_game_catalog_unique_and_complete() {
        let catalog = builtin_game_catalog();
        assert!(catalog.len() >= 20, "expected >= 20 games, got {}", catalog.len());

        let mut seen = std::collections::HashSet::new();
        for g in &catalog {
            assert!(!g.id.trim().is_empty());
            assert!(!g.display_name.trim().is_empty());
            assert!(!g.exe_name.trim().is_empty());
            assert!(seen.insert(g.id.as_str()), "duplicate id: {}", g.id);
        }

        for required in [
            "valorant",
            "cs2",
            "dota2",
            "lol",
            "apex",
            "fortnite",
            "roblox",
            "minecraft",
            "genshin",
            "rust",
        ] {
            assert!(seen.contains(required), "missing catalog game: {required}");
        }

        let cfg = AppConfig::default();
        assert_eq!(cfg.github_release_repo, "Diimsx/DPing");
        assert_eq!(
            resolve_service_base_url(""),
            "https://dping-proxy.onrender.com"
        );
        assert_eq!(
            resolve_service_base_url("https://custom.example.com"),
            "https://custom.example.com"
        );
    }
}
