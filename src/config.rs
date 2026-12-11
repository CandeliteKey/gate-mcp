use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    env, fs,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Trust {
    Auto,
    Decision,
    Ask,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub server: Server,
    pub workspace: Workspace,
    pub fs: FsConfig,
    pub shell: ShellConfig,
    pub decision_api: DecisionConfig,
    pub mcp_servers: BTreeMap<String, Upstream>,
    pub tunnel: Tunnel,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Server {
    pub host: String,
    pub port: u16,
    pub public_url: Option<String>,
    pub owner_password: Option<String>,
    pub static_token: Option<String>,
    pub access_token_ttl_secs: u64,
}
impl Default for Server {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".into(),
            port: 3000,
            public_url: None,
            owner_password: None,
            static_token: None,
            access_token_ttl_secs: 21600,
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Workspace {
    pub root: PathBuf,
    pub allow_outside_workspace: bool,
}
impl Default for Workspace {
    fn default() -> Self {
        Self {
            root: ".".into(),
            allow_outside_workspace: false,
        }
    }
}
impl Workspace {
    pub fn cwd(&self, requested: Option<&Path>) -> Result<PathBuf> {
        let path = self
            .root
            .join(requested.unwrap_or(Path::new(".")))
            .canonicalize()
            .context("cannot resolve cwd")?;
        ensure!(path.is_dir(), "cwd is not a directory");
        ensure!(
            self.allow_outside_workspace || path.starts_with(&self.root),
            "cwd outside workspace"
        );
        Ok(path)
    }
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct FsConfig {
    pub read_trust: Trust,
    pub write_trust: Trust,
    pub edit_trust: Trust,
    pub max_read_bytes: usize,
    pub default_read_lines: usize,
    pub max_read_lines: usize,
    pub sensitive_path_patterns: Vec<String>,
}
impl Default for FsConfig {
    fn default() -> Self {
        Self {
            read_trust: Trust::Auto,
            write_trust: Trust::Decision,
            edit_trust: Trust::Decision,
            max_read_bytes: 262_144,
            default_read_lines: 200,
            max_read_lines: 2000,
            sensitive_path_patterns: [
                ".env",
                ".env.*",
                "*.pem",
                "*.key",
                "*.p12",
                "id_rsa*",
                "id_ed25519*",
                "*credentials*",
                "state.json",
            ]
            .map(String::from)
            .into(),
        }
    }
}
impl FsConfig {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.max_read_bytes > 0,
            "fs.max_read_bytes must be positive"
        );
        ensure!(
            self.max_read_lines > 0,
            "fs.max_read_lines must be positive"
        );

        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ShellConfig {
    /// Host-controlled interpreter. Request environment overrides never select the executable.
    pub program: Option<PathBuf>,
    pub args: Vec<String>,
    pub trust: Trust,
    pub default_timeout_ms: u64,
    pub allow_prefixes: Vec<String>,
    pub force_ask_patterns: Vec<String>,
}
impl Default for ShellConfig {
    fn default() -> Self {
        Self {
            program: None,
            args: vec!["-c".into()],
            trust: Trust::Decision,
            default_timeout_ms: 120000,
            allow_prefixes: [
                "git status",
                "git diff",
                "git log",
                "rg ",
                "cargo check",
                "cargo test",
            ]
            .map(String::from)
            .into(),
            force_ask_patterns: [
                "rm ",
                "del ",
                "Remove-Item",
                "rmdir",
                "git push",
                "git reset --hard",
                "curl ",
                "Invoke-WebRequest",
                "iwr ",
            ]
            .map(String::from)
            .into(),
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DecisionConfig {
    pub enabled: bool,
    pub model: String,
    pub timeout_ms: u64,
    pub max_risk_prob: f64,
    pub min_confidence: f64,
    pub redact_secrets: bool,
    #[serde(skip)]
    pub api_key: Option<String>,
}
impl Default for DecisionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            model: "gemini-decision-1".into(),
            timeout_ms: 5000,
            max_risk_prob: 0.10,
            min_confidence: 0.85,
            redact_secrets: true,
            api_key: None,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Upstream {
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    pub trust: Trust,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}
#[derive(Default, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    #[default]
    None,
    Cloudflare,
    Tailscale,
}
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Tunnel {
    pub provider: Provider,
}

fn expand(mut input: &str, lookup: impl Fn(&str) -> Option<String>) -> Result<String> {
    let mut output = String::new();
    while let Some((prefix, rest)) = input.split_once("${") {
        output.push_str(prefix);
        let (name, suffix) = rest
            .split_once('}')
            .context("unterminated environment reference")?;
        ensure!(
            name.bytes()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
                && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'),
            "invalid environment variable name"
        );
        output.push_str(
            &lookup(name).with_context(|| format!("missing environment variable {name}"))?,
        );
        input = suffix;
    }
    output.push_str(input);
    Ok(output)
}
fn override_secret(name: &str, target: &mut Option<String>) -> Result<()> {
    match env::var(name) {
        Ok(val) => *target = Some(val),
        Err(env::VarError::NotPresent) => (),
        Err(_) => bail!("{name} is not Unicode"),
    }
    if let Some(s) = target {
        ensure!(!s.trim().is_empty(), "empty credential ({name})");
    }
    Ok(())
}
impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let raw =
            fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        // TOML parse errors can include the original line, including credentials.
        let mut c: Self = toml::from_str(&raw).map_err(|e: toml::de::Error| {
            anyhow::anyhow!("invalid config at byte {:?}", e.span().map(|s| s.start))
        })?;
        c.fs.validate()?;
        override_secret("GATE_MCP_OWNER_PASSWORD", &mut c.server.owner_password)?;
        override_secret("GATE_MCP_TOKEN", &mut c.server.static_token)?;
        override_secret("GEMINI_API_KEY", &mut c.decision_api.api_key)?;
        c.workspace.root = path
            .parent()
            .unwrap_or(Path::new("."))
            .join(&c.workspace.root)
            .canonicalize()
            .context("resolving workspace root")?;
        ensure!(
            c.workspace.root.is_dir(),
            "workspace root must be a directory"
        );
        ensure!(
            c.server.access_token_ttl_secs > 0
                && c.shell.default_timeout_ms > 0
                && c.decision_api.timeout_ms > 0,
            "timeouts and token TTL must be positive"
        );
        ensure!(
            (0.0..=1.0).contains(&c.decision_api.max_risk_prob)
                && (0.0..=1.0).contains(&c.decision_api.min_confidence),
            "decision thresholds must be probabilities"
        );
        ensure!(
            c.shell.allow_prefixes.iter().all(|s| !s.trim().is_empty()),
            "empty allowlist prefix"
        );
        for server in c.mcp_servers.values_mut() {
            ensure!(!server.command.trim().is_empty(), "empty upstream command");
            for value in server.env.values_mut() {
                *value = expand(value, |n| env::var(n).ok())?;
            }
        }
        Ok(c)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn expands_once_and_preserves_literals() {
        assert_eq!(
            expand("x${A}-${B}", |k| Some(
                if k == "A" { "${B}" } else { "$" }.into()
            ))
            .unwrap(),
            "x${B}-$"
        );
    }
    #[test]
    fn rejects_invalid_references() {
        for s in ["${", "${}", "${1A}", "${A-Z}", "${MISSING}"] {
            assert!(expand(s, |_| None).is_err());
        }
    }
    #[test]
    fn defaults_and_unknown_fields() {
        let c: Config = toml::from_str("").unwrap();
        assert_eq!(c.shell.trust, Trust::Decision);
        assert_eq!(c.server.port, 3000);
        assert!(toml::from_str::<Config>("[workspace]\nallow_outside=true").is_err());
    }
    #[test]
    fn fs_defaults_match_example_and_allow_partial_overrides() {
        let defaults: Config = toml::from_str("").unwrap();
        let example: Config = toml::from_str(include_str!("../config.example.toml")).unwrap();
        assert_eq!(defaults.fs, example.fs);
        let custom: Config = toml::from_str(
            "[fs]\nread_trust = 'ask'\nmax_read_bytes = 1024\nsensitive_path_patterns = ['private/*']",
        )
        .unwrap();
        assert_eq!(
            custom.fs,
            FsConfig {
                read_trust: Trust::Ask,
                max_read_bytes: 1024,
                sensitive_path_patterns: vec!["private/*".into()],
                ..defaults.fs
            }
        );
        assert!(toml::from_str::<Config>("[fs]\nmax_read_line = 100").is_err());
    }
    #[test]
    fn fs_read_caps_must_be_positive() {
        for fields in ["max_read_bytes = 0", "max_read_lines = 0"] {
            let c: Config = toml::from_str(&format!("[fs]\n{fields}")).unwrap();
            assert!(c.fs.validate().is_err(), "accepted {fields}");
        }
        let c: Config = toml::from_str(
            "[fs]\nmax_read_bytes = 1\ndefault_read_lines = 200\nmax_read_lines = 1",
        )
        .unwrap();
        assert!(c.fs.validate().is_ok());
    }
    #[test]
    fn contains_canonical_directories() {
        let root = env::current_dir().unwrap().canonicalize().unwrap();
        let w = Workspace {
            root: root.clone(),
            allow_outside_workspace: false,
        };
        assert_eq!(w.cwd(Some(Path::new("src/.."))).unwrap(), root);
        assert!(w.cwd(Some(Path::new(".."))).is_err());
        assert!(w.cwd(Some(Path::new("Cargo.toml"))).is_err());
    }
}
