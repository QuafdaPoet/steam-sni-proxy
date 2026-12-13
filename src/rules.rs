use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PresetKind {
    App,
    Web,
}

pub struct Preset {
    pub id: &'static str,
    pub label: &'static str,
    pub kind: PresetKind,
    pub default_enabled: bool,
    pub suffixes: &'static [&'static str],
    pub exact: &'static [&'static str],
}

pub const PRESETS: &[Preset] = &[
    Preset {
        id: "steam",
        label: "Steam",
        kind: PresetKind::App,
        default_enabled: true,
        suffixes: &[
            "steampowered.com",
            "steamcommunity.com",
            "steamstatic.com",
            "steamcontent.com",
            "steamgames.com",
            "steam-chat.com",
        ],
        exact: &["steamcdn-a.akamaihd.net"],
    },
    Preset {
        id: "epic",
        label: "Epic Games",
        kind: PresetKind::App,
        default_enabled: false,
        suffixes: &[
            "epicgames.com",
            "epicgames.dev",
            "epicgames.net",
            "unrealengine.com",
        ],
        exact: &[],
    },
    Preset {
        id: "riot",
        label: "Riot Games",
        kind: PresetKind::App,
        default_enabled: false,
        suffixes: &[
            "riotgames.com",
            "riotcdn.net",
            "leagueoflegends.com",
            "playvalorant.com",
            "riot-games.com",
        ],
        exact: &[],
    },
    Preset {
        id: "battlenet",
        label: "Battle.net",
        kind: PresetKind::App,
        default_enabled: false,
        suffixes: &["battle.net", "blizzard.com", "blz-contentstack.com"],
        exact: &[],
    },
    Preset {
        id: "roblox",
        label: "Roblox",
        kind: PresetKind::App,
        default_enabled: false,
        suffixes: &["roblox.com", "rbxcdn.com", "robloxlabs.com"],
        exact: &[],
    },
    Preset {
        id: "reddit",
        label: "Reddit",
        kind: PresetKind::Web,
        default_enabled: false,
        suffixes: &[
            "reddit.com",
            "redd.it",
            "redditmedia.com",
            "redditstatic.com",
            "redditinc.com",
        ],
        exact: &[],
    },
    Preset {
        id: "medium",
        label: "Medium",
        kind: PresetKind::Web,
        default_enabled: false,
        suffixes: &["medium.com", "medium.dev"],
        exact: &[],
    },
    Preset {
        id: "x",
        label: "X (Twitter)",
        kind: PresetKind::Web,
        default_enabled: false,
        suffixes: &["x.com", "twitter.com", "twimg.com", "t.co"],
        exact: &[],
    },
    Preset {
        id: "pixiv",
        label: "Pixiv",
        kind: PresetKind::Web,
        default_enabled: false,
        suffixes: &["pixiv.net", "pximg.net", "pixiv.org"],
        exact: &[],
    },
    Preset {
        id: "bbc",
        label: "BBC",
        kind: PresetKind::Web,
        default_enabled: false,
        suffixes: &["bbc.com", "bbc.co.uk", "bbci.co.uk", "bbc.in"],
        exact: &[],
    },
    Preset {
        id: "fanbox",
        label: "Fanbox",
        kind: PresetKind::Web,
        default_enabled: false,
        suffixes: &["fanbox.cc", "pximg.net"],
        exact: &["accounts.pixiv.net"],
    },
];

pub fn find_preset(id: &str) -> Option<&'static Preset> {
    let id = id.trim().to_ascii_lowercase();
    PRESETS.iter().find(|p| p.id == id)
}

pub fn normalize_domain(input: &str) -> Option<String> {
    let mut s = input.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }

    if let Some(rest) = s.strip_prefix("https://") {
        s = rest.to_string();
    } else if let Some(rest) = s.strip_prefix("http://") {
        s = rest.to_string();
    } else if let Some((_, rest)) = s.split_once("://") {
        s = rest.to_string();
    }

    if let Some(idx) = s.find(['/', '?', '#']) {
        s.truncate(idx);
    }
    if let Some((_, host_part)) = s.rsplit_once('@') {
        s = host_part.to_string();
    }
    if let Some((host_part, _port)) = s.rsplit_once(':') {
        s = host_part.to_string();
    }

    let mut trimmed = s.as_str().trim();
    while let Some(rest) = trimmed.strip_prefix("*.") {
        trimmed = rest;
    }
    trimmed = trimmed.trim_matches('.');
    if let Some(rest) = trimmed.strip_prefix("www.") {
        if rest.contains('.') {
            trimmed = rest;
        }
    }

    if trimmed.is_empty()
        || trimmed.len() > 253
        || trimmed == "localhost"
        || !trimmed.contains('.')
    {
        return None;
    }

    // Reject bare IPv4 addresses or invalid domain labels.
    if trimmed.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return None;
    }

    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return None;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return None;
        }
    }

    Some(trimmed.to_string())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RulesConfig {
    pub enabled_presets: Vec<String>,
    pub custom_domains: Vec<String>,
}

impl Default for RulesConfig {
    fn default() -> Self {
        Self {
            enabled_presets: PRESETS
                .iter()
                .filter(|p| p.default_enabled)
                .map(|p| p.id.to_string())
                .collect(),
            custom_domains: Vec::new(),
        }
    }
}

impl RulesConfig {
    pub fn is_preset_enabled(&self, id: &str) -> bool {
        self.enabled_presets.iter().any(|p| p == id)
    }

    pub fn parse(content: &str) -> Self {
        let mut enabled_presets = Vec::new();
        let mut custom_domains = Vec::new();
        let mut seen_presets = HashSet::new();
        let mut seen_domains = HashSet::new();

        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if let Some(val) = line.strip_prefix("preset=") {
                if let Some(preset) = find_preset(val) {
                    if seen_presets.insert(preset.id) {
                        enabled_presets.push(preset.id.to_string());
                    }
                }
            } else if let Some(val) = line.strip_prefix("domain=") {
                if let Some(dom) = normalize_domain(val) {
                    if seen_domains.insert(dom.clone()) {
                        custom_domains.push(dom);
                    }
                }
            }
        }

        Self {
            enabled_presets,
            custom_domains,
        }
    }

    pub fn serialize(&self) -> String {
        let mut out = String::from(
            "# steam-sni-proxy rules\n# Preset entries: preset=<id>\n# Custom domains: domain=<hostname>\n",
        );
        for preset in PRESETS {
            if self.is_preset_enabled(preset.id) {
                out.push_str("preset=");
                out.push_str(preset.id);
                out.push('\n');
            }
        }
        for dom in &self.custom_domains {
            out.push_str("domain=");
            out.push_str(dom);
            out.push('\n');
        }
        out
    }
}

pub fn config_path() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let portable = dir.join("rules.conf");
            if portable.exists() {
                return portable;
            }
        }
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        return PathBuf::from(appdata)
            .join("steam-sni-proxy")
            .join("rules.conf");
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            return dir.join("rules.conf");
        }
    }
    PathBuf::from("rules.conf")
}

#[derive(Clone, Debug)]
pub struct RulesSnapshot {
    pub config: RulesConfig,
    suffixes: Vec<String>,
    exact: Vec<String>,
    pac_body: String,
}

impl RulesSnapshot {
    pub fn from_config(config: RulesConfig) -> Self {
        let mut seen_suffixes = HashSet::new();
        let mut suffixes = Vec::new();
        let mut seen_exact = HashSet::new();
        let mut exact = Vec::new();

        for preset in PRESETS {
            if config.is_preset_enabled(preset.id) {
                for &s in preset.suffixes {
                    if seen_suffixes.insert(s.to_string()) {
                        suffixes.push(s.to_string());
                    }
                }
                for &e in preset.exact {
                    if seen_exact.insert(e.to_string()) {
                        exact.push(e.to_string());
                    }
                }
            }
        }

        for dom in &config.custom_domains {
            if seen_suffixes.insert(dom.clone()) {
                suffixes.push(dom.clone());
            }
        }

        let pac_body = build_pac_body(&suffixes, &exact);
        Self {
            config,
            suffixes,
            exact,
            pac_body,
        }
    }

    pub fn is_allowed_host(&self, host: &str) -> bool {
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if h.is_empty() {
            return false;
        }
        if self.exact.iter().any(|exact| h == *exact) {
            return true;
        }
        self.suffixes.iter().any(|suffix| {
            h == *suffix
                || (h.len() > suffix.len()
                    && h.ends_with(suffix.as_str())
                    && h.as_bytes()[h.len() - suffix.len() - 1] == b'.')
        })
    }

    pub fn pac_body(&self) -> &str {
        &self.pac_body
    }
}

fn build_pac_body(suffixes: &[String], exact: &[String]) -> String {
    if suffixes.is_empty() && exact.is_empty() {
        return String::from("function FindProxyForURL(url, host) {\n  return \"DIRECT\";\n}\n");
    }

    let mut conds = Vec::with_capacity(suffixes.len() + exact.len());
    for s in suffixes {
        conds.push(format!(
            "    dnsDomainIs(host, \".{s}\") || host === \"{s}\""
        ));
    }
    for e in exact {
        conds.push(format!("    host === \"{e}\""));
    }

    format!(
        "function FindProxyForURL(url, host) {{\n  host = host.toLowerCase();\n  if (\n{}\n  ) {{\n    return \"PROXY 127.0.0.1:18888\";\n  }}\n  return \"DIRECT\";\n}}\n",
        conds.join(" ||\n")
    )
}

#[derive(Clone)]
pub struct RulesStore {
    inner: Arc<RwLock<Arc<RulesSnapshot>>>,
}

impl RulesStore {
    pub fn load() -> Self {
        let cfg = load_config_from_disk();
        Self {
            inner: Arc::new(RwLock::new(Arc::new(RulesSnapshot::from_config(cfg)))),
        }
    }

    pub fn reload(&self) {
        let cfg = load_config_from_disk();
        let snap = Arc::new(RulesSnapshot::from_config(cfg));
        *self.inner.write().unwrap() = snap;
    }

    pub fn snapshot(&self) -> Arc<RulesSnapshot> {
        self.inner.read().unwrap().clone()
    }

    pub fn is_allowed_host(&self, host: &str) -> bool {
        self.snapshot().is_allowed_host(host)
    }

    pub fn pac_body(&self) -> String {
        self.snapshot().pac_body().to_string()
    }

    pub fn set_preset(&self, id: &str, enabled: bool) -> Result<bool, String> {
        let Some(preset) = find_preset(id) else {
            return Err(format!("Unknown preset '{id}'"));
        };
        let mut cfg = self.snapshot().config.clone();
        let currently = cfg.is_preset_enabled(preset.id);
        if currently == enabled {
            return Ok(enabled);
        }
        if enabled {
            cfg.enabled_presets.push(preset.id.to_string());
        } else {
            cfg.enabled_presets.retain(|p| p != preset.id);
        }
        save_config_to_disk(&cfg)?;
        *self.inner.write().unwrap() = Arc::new(RulesSnapshot::from_config(cfg));
        Ok(enabled)
    }

    pub fn toggle_preset(&self, id: &str) -> Result<bool, String> {
        let Some(preset) = find_preset(id) else {
            return Err(format!("Unknown preset '{id}'"));
        };
        let enabled = !self.snapshot().config.is_preset_enabled(preset.id);
        self.set_preset(preset.id, enabled)
    }

    pub fn add_custom_domain(&self, raw: &str) -> Result<String, String> {
        let Some(dom) = normalize_domain(raw) else {
            return Err("Invalid domain (example: reddit.com or sub.example.org)".to_string());
        };
        let mut cfg = self.snapshot().config.clone();
        if cfg.custom_domains.iter().any(|d| d == &dom) {
            return Ok(dom);
        }
        cfg.custom_domains.push(dom.clone());
        save_config_to_disk(&cfg)?;
        *self.inner.write().unwrap() = Arc::new(RulesSnapshot::from_config(cfg));
        Ok(dom)
    }

    pub fn remove_custom_domain(&self, raw: &str) -> Result<bool, String> {
        let needle = normalize_domain(raw).unwrap_or_else(|| raw.trim().to_ascii_lowercase());
        let mut cfg = self.snapshot().config.clone();
        let before = cfg.custom_domains.len();
        cfg.custom_domains.retain(|d| d != &needle);
        if cfg.custom_domains.len() == before {
            return Ok(false);
        }
        save_config_to_disk(&cfg)?;
        *self.inner.write().unwrap() = Arc::new(RulesSnapshot::from_config(cfg));
        Ok(true)
    }
}

fn load_config_from_disk() -> RulesConfig {
    let path = config_path();
    match fs::read_to_string(&path) {
        Ok(content) => RulesConfig::parse(&content),
        Err(_) => RulesConfig::default(),
    }
}

fn save_config_to_disk(cfg: &RulesConfig) -> Result<(), String> {
    let path = config_path();
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    fs::write(&path, cfg.serialize()).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_urls_and_domains() {
        assert_eq!(
            normalize_domain("https://www.Reddit.com/r/rust"),
            Some("reddit.com".to_string())
        );
        assert_eq!(
            normalize_domain("*.Example.ORG:443"),
            Some("example.org".to_string())
        );
        assert_eq!(
            normalize_domain("sub.site.co.uk"),
            Some("sub.site.co.uk".to_string())
        );
        assert_eq!(normalize_domain("localhost"), None);
        assert_eq!(normalize_domain("127.0.0.1"), None);
        assert_eq!(normalize_domain("not a domain"), None);
        assert_eq!(normalize_domain(""), None);
    }

    #[test]
    fn default_allows_steam_only_and_presets_expand_scope() {
        let default_snap = RulesSnapshot::from_config(RulesConfig::default());
        assert!(default_snap.is_allowed_host("store.steampowered.com"));
        assert!(default_snap.is_allowed_host("steamcdn-a.akamaihd.net"));
        assert!(!default_snap.is_allowed_host("www.reddit.com"));
        assert!(!default_snap.is_allowed_host("example.com"));

        let custom_cfg = RulesConfig {
            enabled_presets: vec!["steam".to_string(), "reddit".to_string()],
            custom_domains: vec!["example.org".to_string()],
        };
        let custom_snap = RulesSnapshot::from_config(custom_cfg);
        assert!(custom_snap.is_allowed_host("www.reddit.com"));
        assert!(custom_snap.is_allowed_host("i.redd.it"));
        assert!(custom_snap.is_allowed_host("sub.example.org"));
        assert!(!custom_snap.is_allowed_host("example.org.evil.com"));
        assert!(custom_snap
            .pac_body()
            .contains("dnsDomainIs(host, \".reddit.com\")"));
        assert!(custom_snap
            .pac_body()
            .contains("dnsDomainIs(host, \".example.org\")"));
    }

    #[test]
    fn config_roundtrip_preserves_empty_presets() {
        let cfg = RulesConfig {
            enabled_presets: vec![],
            custom_domains: vec!["bbc.com".to_string()],
        };
        let text = cfg.serialize();
        let parsed = RulesConfig::parse(&text);
        assert_eq!(parsed, cfg);
    }
}
