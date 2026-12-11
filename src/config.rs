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
    pub approval: ApprovalConfig,
    pub fs: FsConfig,
    pub shell: ShellConfig,
    pub decision_api: DecisionConfig,
    pub mcp_servers: BTreeMap<String, Upstream>,
    pub tunnel: Tunnel,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct ApprovalConfig {
    pub bell: bool,
}
impl Default for ApprovalConfig {
    fn default() -> Self {
        Self { bell: true }
    }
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
    pub timeout_ms: Option<u64>,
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
fn parse_dotenv(raw: &str) -> Result<BTreeMap<String, String>> {
    let mut vars = BTreeMap::new();
    for (idx, line) in raw
        .strip_prefix('\u{feff}')
        .unwrap_or(raw)
        .lines()
        .enumerate()
    {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed
            .strip_prefix("export")
            .filter(|rest| rest.starts_with(|c: char| c.is_ascii_whitespace()))
            .map(str::trim_start)
            .unwrap_or(trimmed);
        let (key, val) = body
            .split_once('=')
            .with_context(|| format!("invalid .env entry on line {line_no}"))?;
        let key = key.trim();
        ensure!(
            key.bytes()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
                && key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'),
            "invalid .env variable name on line {line_no}"
        );
        let val = val.trim();
        let parsed = if let Some(inner) = val.strip_prefix('\'') {
            let Some(end) = inner.strip_suffix('\'') else {
                bail!("unterminated single-quoted .env value on line {line_no}");
            };
            end.to_string()
        } else if let Some(inner) = val.strip_prefix('"') {
            let Some(end) = inner.strip_suffix('"') else {
                bail!("unterminated double-quoted .env value on line {line_no}");
            };
            let mut out = String::with_capacity(end.len());
            let mut chars = end.chars();
            while let Some(c) = chars.next() {
                if c == '\\' {
                    match chars.next() {
                        Some('n') => out.push('\n'),
                        Some('r') => out.push('\r'),
                        Some('t') => out.push('\t'),
                        Some('"') => out.push('"'),
                        Some('\\') => out.push('\\'),
                        Some(other) => {
                            out.push('\\');
                            out.push(other);
                        }
                        None => out.push('\\'),
                    }
                } else {
                    out.push(c);
                }
            }
            out
        } else {
            let mut end = val.len();
            let bytes = val.as_bytes();
            for i in 0..bytes.len() {
                if bytes[i] == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
                    end = i;
                    break;
                }
            }
            val[..end].trim_end().to_string()
        };
        vars.insert(key.to_string(), parsed);
    }
    Ok(vars)
}
fn load_dotenv(path: &Path) -> Result<BTreeMap<String, String>> {
    match fs::read_to_string(path) {
        Ok(raw) => parse_dotenv(&raw),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}
fn lookup_env(name: &str, dotenv: &BTreeMap<String, String>) -> Result<Option<String>> {
    match env::var(name) {
        Ok(val) => Ok(Some(val)),
        Err(env::VarError::NotPresent) => Ok(dotenv.get(name).cloned()),
        Err(_) => bail!("{name} is not Unicode"),
    }
}
fn override_secret(
    name: &str,
    target: &mut Option<String>,
    dotenv: &BTreeMap<String, String>,
) -> Result<()> {
    if let Some(val) = lookup_env(name, dotenv)? {
        *target = Some(val);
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
        let config_dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let dotenv = load_dotenv(&config_dir.join(".env"))?;
        override_secret(
            "GATE_MCP_OWNER_PASSWORD",
            &mut c.server.owner_password,
            &dotenv,
        )?;
        override_secret("GATE_MCP_TOKEN", &mut c.server.static_token, &dotenv)?;
        override_secret("GEMINI_API_KEY", &mut c.decision_api.api_key, &dotenv)?;
        c.workspace.root = config_dir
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
            ensure!(
                server.timeout_ms.is_none_or(|ms| ms > 0),
                "upstream timeout_ms must be positive"
            );
            for value in server.env.values_mut() {
                *value = expand(value, |n| env::var(n).ok().or_else(|| dotenv.get(n).cloned()))?;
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
        assert!(c.approval.bell);
        let quiet: Config = toml::from_str("[approval]\nbell = false").unwrap();
        assert!(!quiet.approval.bell);
        assert!(toml::from_str::<Config>("[approval]\nsound = true").is_err());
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
    #[test]
    fn parses_dotenv_and_redacts_syntax_errors() {
        let vars = parse_dotenv(
            "\u{feff}# comment\r\n\
             GATE_MCP_TOKEN=abc#notacomment # trailing comment\r\n\
             export GEMINI_API_KEY=\"line1\\n\\\"quoted\\\"\"\r\n\
             SINGLE='keep # and \\n literal'\r\n",
        )
        .unwrap();
        assert_eq!(vars.get("GATE_MCP_TOKEN").unwrap(), "abc#notacomment");
        assert_eq!(vars.get("GEMINI_API_KEY").unwrap(), "line1\n\"quoted\"");
        assert_eq!(vars.get("SINGLE").unwrap(), "keep # and \\n literal");
        let err = parse_dotenv("BAD_LINE_SECRET_VALUE").unwrap_err().to_string();
        assert!(err.contains("line 1"));
        assert!(!err.contains("SECRET_VALUE"));
        assert!(parse_dotenv("1INVALID=value").is_err());
        assert!(parse_dotenv("UNTERM=\"missing").is_err());
    }
    #[test]
    fn loads_dotenv_alongside_config_without_mutating_process_env() {
        let dir = env::temp_dir().join(format!("gate-mcp-dotenv-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join(".env"),
            "GATE_MCP_TEST_DOTENV_SECRET=from-dotenv\nGATE_MCP_OWNER_PASSWORD=dotenv-pass\n",
        )
        .unwrap();
        fs::write(
            dir.join("config.toml"),
            "[mcp_servers.demo]\ncommand = \"demo\"\ntrust = \"ask\"\n[mcp_servers.demo.env]\nAPI_KEY = \"${GATE_MCP_TEST_DOTENV_SECRET}\"\n",
        )
        .unwrap();
        let cfg = Config::load(&dir.join("config.toml")).unwrap();
        assert_eq!(
            cfg.mcp_servers["demo"].env.get("API_KEY").unwrap(),
            "from-dotenv"
        );
        assert!(env::var("GATE_MCP_TEST_DOTENV_SECRET").is_err());
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn upstream_timeout_ms_override_and_zero_rejection() {
        let dir = env::temp_dir().join(format!("gate-mcp-timeout-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("ok.toml"),
            "[mcp_servers.a]\ncommand = \"a\"\ntrust = \"ask\"\n\
             [mcp_servers.b]\ncommand = \"b\"\ntrust = \"decision\"\ntimeout_ms = 360000\n",
        )
        .unwrap();
        let cfg = Config::load(&dir.join("ok.toml")).unwrap();
        assert_eq!(cfg.mcp_servers["a"].timeout_ms, None);
        assert_eq!(cfg.mcp_servers["b"].timeout_ms, Some(360_000));
        fs::write(
            dir.join("zero.toml"),
            "[mcp_servers.bad]\ncommand = \"bad\"\ntrust = \"ask\"\ntimeout_ms = 0\n",
        )
        .unwrap();
        let err = Config::load(&dir.join("zero.toml"))
            .err()
            .expect("zero timeout_ms must fail")
            .to_string();
        assert!(err.contains("timeout_ms"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }
}
