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

    if let Some((scheme, rest)) = s.split_once("://") {
        if !matches!(scheme, "http" | "https") {
            return None;
        }
        s = rest.to_owned();
    }

    if let Some(idx) = s.find(['/', '?', '#']) {
        s.truncate(idx);
    }
    if let Some((host, port)) = s.rsplit_once(':') {
        if !port.bytes().all(|b| b.is_ascii_digit()) || port.parse::<u16>().ok()? == 0 {
            return None;
        }
        s = host.to_owned();
    }
    let h = hostname(s.strip_prefix("*.").unwrap_or(&s))?;
    Some(
        h.strip_prefix("www.")
            .filter(|d| d.contains('.'))
            .unwrap_or(&h)
            .to_string(),
    )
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

    pub fn parse(content: &str) -> Result<Self, String> {
        let mut enabled_presets = Vec::new();
        let mut custom_domains = Vec::new();
        let mut seen_presets = HashSet::new();
        let mut seen_domains = HashSet::new();

        for (i, raw_line) in content.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            let bad = || format!("Invalid rules.conf line {}", i + 1);
            if let Some(val) = line.strip_prefix("preset=") {
                let p = find_preset(val).ok_or_else(bad)?;
                if seen_presets.insert(p.id) {
                    enabled_presets.push(p.id.into());
                }
            } else if let Some(val) = line.strip_prefix("domain=") {
                let d = normalize_domain(val).ok_or_else(bad)?;
                if seen_domains.insert(d.clone()) {
                    custom_domains.push(d);
                }
            } else {
                return Err(bad());
            }
        }
        Ok(Self {
            enabled_presets,
            custom_domains,
        })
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
            if portable.try_exists().unwrap_or(true) {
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
        let Some(h) = hostname(host) else {
            return false;
        };
        if h.is_empty() {
            return false;
        }
        if self.exact.contains(&h) {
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
        "function FindProxyForURL(url, host) {{\n  if (url.substring(0,6).toLowerCase() !== \"https:\") return \"DIRECT\";\n  host = host.toLowerCase().replace(/\\.$/, \"\");\n  if(host.length > 253 || !/^[a-z0-9.-]+$/.test(host) || /(^|\\.)(-|\\.|$)|-(\\.|$)|[a-z0-9-]{{64}}/.test(host)) return \"DIRECT\";\n  if (\n{}\n  ) {{\n    return \"PROXY 127.0.0.1:18888\";\n  }}\n  return \"DIRECT\";\n}}\n",
        conds.join(" ||\n")
    )
}

pub fn hostname(raw: &str) -> Option<String> {
    let h = raw.strip_suffix('.').unwrap_or(raw);
    if h.len() > 253 || !h.contains('.') || h.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return None;
    }
    for l in h.split('.') {
        if l.is_empty()
            || l.len() > 63
            || l.starts_with('-')
            || l.ends_with('-')
            || !l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
    }
    Some(h.to_ascii_lowercase())
}

#[derive(Clone)]
pub struct RulesStore {
    path: PathBuf,
    inner: Arc<RwLock<Arc<RulesSnapshot>>>,
}
fn read(path: &std::path::Path) -> Result<RulesConfig, String> {
    match fs::read_to_string(path) {
        Ok(text) => RulesConfig::parse(&text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(RulesConfig::default()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}
impl RulesStore {
    pub fn load() -> Result<Self, String> {
        Self::at(config_path())
    }
    pub(crate) fn at(path: PathBuf) -> Result<Self, String> {
        let cfg = read(&path)?;
        Ok(Self {
            path,
            inner: Arc::new(RwLock::new(Arc::new(RulesSnapshot::from_config(cfg)))),
        })
    }
    pub fn reload(&self) -> Result<(), String> {
        let mut guard = self.inner.write().unwrap();
        *guard = Arc::new(RulesSnapshot::from_config(read(&self.path)?));
        Ok(())
    }
    pub fn snapshot(&self) -> Arc<RulesSnapshot> {
        self.inner.read().unwrap().clone()
    }
    fn edit<T>(&self, f: impl FnOnce(&mut RulesConfig) -> T) -> Result<T, String> {
        use std::io::Write;
        let mut guard = self.inner.write().unwrap();
        let path = &self.path;
        let err = |e: std::io::Error| format!("{}: {e}", path.display());
        fs::create_dir_all(path.parent().unwrap()).map_err(err)?;
        let lock = fs::File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path.with_extension("lock"))
            .map_err(err)?;
        let start = std::time::Instant::now();
        loop {
            match lock.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) if start.elapsed().as_secs() < 2 => {
                    std::thread::sleep(std::time::Duration::from_millis(10))
                }
                Err(e) => return Err(format!("Rules lock: {e}")),
            }
        }
        let mut cfg = read(path)?;
        let result = f(&mut cfg);
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let tmp = path.with_extension(format!("{}-{nonce}.tmp", std::process::id()));
        let mut out = fs::File::create_new(&tmp).map_err(err)?;
        let write = out
            .write_all(cfg.serialize().as_bytes())
            .and_then(|_| out.sync_all());
        drop(out);
        if let Err(e) = write.and_then(|_| fs::rename(&tmp, path)) {
            let _ = fs::remove_file(tmp);
            return Err(err(e));
        }
        *guard = Arc::new(RulesSnapshot::from_config(cfg));
        Ok(result)
    }
    fn preset(&self, id: &str, value: Option<bool>) -> Result<bool, String> {
        let id = find_preset(id).ok_or("Unknown preset")?.id;
        self.edit(|cfg| {
            let enabled = value.unwrap_or_else(|| !cfg.is_preset_enabled(id));
            cfg.enabled_presets.retain(|p| p != id);
            if enabled {
                cfg.enabled_presets.push(id.into())
            }
            enabled
        })
    }
    pub fn set_preset(&self, id: &str, enabled: bool) -> Result<bool, String> {
        self.preset(id, Some(enabled))
    }
    pub fn toggle_preset(&self, id: &str) -> Result<bool, String> {
        self.preset(id, None)
    }
    pub fn add_custom_domain(&self, raw: &str) -> Result<String, String> {
        let dom = normalize_domain(raw).ok_or("Invalid domain")?;
        self.edit(|cfg| {
            if !cfg.custom_domains.contains(&dom) {
                cfg.custom_domains.push(dom.clone())
            }
            dom
        })
    }
    pub fn remove_custom_domain(&self, raw: &str) -> Result<bool, String> {
        let dom = normalize_domain(raw).ok_or("Invalid domain")?;
        self.edit(|cfg| {
            let len = cfg.custom_domains.len();
            cfg.custom_domains.retain(|d| d != &dom);
            len != cfg.custom_domains.len()
        })
    }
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
        for invalid in [
            "foo.org:0",
            "foo.org:bad",
            "foo.org..",
            "user@example.org",
            "*.local",
        ] {
            assert_eq!(normalize_domain(invalid), None);
        }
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
        let parsed = RulesConfig::parse(&text).unwrap();
        assert_eq!(parsed, cfg);
    }

    #[test]
    fn concurrent_edits_and_interrupted_write() {
        let dir = std::env::temp_dir().join(format!("rules-test-{}", std::process::id()));
        let path = dir.join("rules.conf");
        let a = RulesStore::at(path.clone()).unwrap();
        let b = RulesStore::at(path.clone()).unwrap();
        assert!(a.snapshot().config.is_preset_enabled("steam"));
        let t = std::thread::spawn(move || a.add_custom_domain("one.org").unwrap());
        b.add_custom_domain("two.org").unwrap();
        t.join().unwrap();
        fs::write(path.with_extension("tmp"), "broken").unwrap();
        b.reload().unwrap();
        assert_eq!(b.snapshot().config.custom_domains.len(), 2);
        fs::write(&path, "invalid").unwrap();
        assert!(b.toggle_preset("steam").is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "invalid");
        fs::write(&path, "").unwrap();
        b.reload().unwrap();
        assert!(b.snapshot().config.enabled_presets.is_empty());
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(b.reload().is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
