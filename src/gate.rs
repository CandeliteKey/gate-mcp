use crate::{
    config::{Config, ShellConfig, Trust},
    decision,
    shell::Shell,
};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{self, IsTerminal, Write},
    path::Path,
    sync::Arc,
};
use tokio::sync::{Mutex, oneshot};

pub struct Gate {
    client: reqwest::Client,
    terminal: Arc<Mutex<()>>,
}
#[derive(Debug, PartialEq, Eq)]
enum Route {
    Pass,
    Decide,
    Ask(&'static str),
}
fn trust_route(trust: Trust) -> Route {
    match trust {
        Trust::Auto => Route::Pass,
        Trust::Decision => Route::Decide,
        Trust::Ask => Route::Ask("manual approval configured"),
    }
}
fn shell_route(cfg: &ShellConfig, command: &str, env_overrides: bool) -> Route {
    let lower = command.to_ascii_lowercase();
    // Match the literal pattern as well as simple shell token spacing.
    let normalized = format!(
        "{} ",
        lower.split_ascii_whitespace().collect::<Vec<_>>().join(" ")
    );
    if cfg.force_ask_patterns.iter().any(|s| {
        let pattern = s.to_ascii_lowercase();
        lower.contains(&pattern) || normalized.contains(&pattern)
    }) {
        return Route::Ask("matched a force-ask pattern");
    }
    if env_overrides {
        return Route::Ask("request overrides the shell environment");
    }
    if command.trim().is_empty() {
        return Route::Ask("complex or ambiguous shell syntax");
    }
    // Do not parse shell languages. Compound commands, expansions, paths and
    // quoting cannot safely inherit a simple command's static approval, but
    // they can still be evaluated by the decision API under Trust::Decision.
    let complex = !command
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b" -_.".contains(&b))
        || command.contains("..");
    if complex {
        return match cfg.trust {
            Trust::Decision => Route::Decide,
            Trust::Auto => Route::Ask("complex or ambiguous shell syntax"),
            Trust::Ask => trust_route(Trust::Ask),
        };
    }
    if cfg.trust == Trust::Ask {
        return trust_route(Trust::Ask);
    }
    let words: Vec<_> = command.split_ascii_whitespace().collect();
    if cfg.allow_prefixes.iter().any(|prefix| {
        let prefix: Vec<_> = prefix.split_ascii_whitespace().collect();
        !prefix.is_empty()
            && words.starts_with(&prefix)
            && words[prefix.len()..]
                .iter()
                .all(|arg| !arg.starts_with('-'))
    }) {
        return Route::Pass;
    }
    trust_route(cfg.trust)
}
impl Gate {
    pub fn new() -> Result<Self> {
        Ok(Self {
            client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            terminal: Arc::default(),
        })
    }
    pub async fn approve_shell(
        &self,
        cfg: &Config,
        cwd: &Path,
        shell: &Shell,
        command: &str,
        env: &BTreeMap<String, String>,
        timeout_ms: u64,
    ) -> Result<()> {
        ensure!(
            cfg.workspace.cwd(Some(cwd))? == cwd,
            "cwd changed before approval"
        );
        let detail = json!({"tool":"run_shell","workspace":cfg.workspace.root,"cwd":cwd,"shell":shell.executable(),"shell_args":shell.args(),"command":command,"env":env,"timeoutMs":timeout_ms});
        self.approve(
            cfg,
            shell_route(&cfg.shell, command, !env.is_empty()),
            detail,
        )
        .await
    }
    pub async fn approve_fs(
        &self,
        cfg: &Config,
        trust: Trust,
        force_ask: Option<&'static str>,
        tool: &str,
        path: &str,
        details: Value,
    ) -> Result<()> {
        self.approve(cfg, force_ask.map_or_else(|| trust_route(trust), Route::Ask),
            json!({"tool":tool, "workspace":cfg.workspace.root.to_string_lossy(), "path":path, "details":details})).await
    }

    pub async fn approve_tool(
        &self,
        cfg: &Config,
        trust: Trust,
        tool: &str,
        arguments: &Value,
    ) -> Result<()> {
        self.approve(
            cfg,
            trust_route(trust),
            json!({"tool":tool,"workspace":cfg.workspace.root,"arguments":arguments}),
        )
        .await
    }
    async fn approve(&self, cfg: &Config, route: Route, detail: Value) -> Result<()> {
        let reason = match route {
            Route::Pass => return Ok(()),
            Route::Ask(reason) => reason.into(),
            Route::Decide => {
                match decision::evaluate(&self.client, &cfg.decision_api, &detail.to_string()).await
                {
                    Ok((true, _)) => return Ok(()),
                    Ok((false, scores)) => scores,
                    Err(e) => format!("Decision unavailable: {e}"),
                }
            }
        };
        let lock = self.terminal.clone().lock_owned().await;
        ensure!(
            io::stdin().is_terminal() && io::stderr().is_terminal(),
            "manual approval requires a local terminal; denied"
        );
        let bell = cfg.approval.bell;
        let (tx, rx) = oneshot::channel();
        // Keep the lock with the reader even if the HTTP request is cancelled.
        // A detached reader does not hold Tokio's runtime open during shutdown.
        std::thread::Builder::new()
            .name("gate-approval".into())
            .spawn(move || {
                let _guard = lock;
                let result = (|| -> Result<bool> {
                    let mut stderr = io::stderr().lock();
                    prompt(&mut stderr, &reason, detail, bell)?;
                    drop(stderr);
                    Ok(answer(io::stdin().lock())?)
                })();
                let _ = tx.send(result);
            })?;
        ensure!(
            rx.await.context("approval reader stopped")??,
            "local approval denied"
        );
        Ok(())
    }
}
fn prompt(output: &mut impl Write, reason: &str, detail: Value, bell: bool) -> io::Result<()> {
    let hint = if detail.get("details").is_some() {
        " (press Enter)"
    } else {
        ""
    };
    let bell_prefix = if bell { "\x07" } else { "" };
    let prompt = format!(
        "{bell_prefix}\nApproval required: {}\n{}\nAllow this request? [y/N]{hint} ",
        display(reason),
        terminal_request(detail)
    );
    output.write_all(prompt.as_bytes())?;
    output.flush()
}

fn answer(mut input: impl io::BufRead) -> io::Result<bool> {
    let mut line = String::new();
    input.read_line(&mut line)?;
    Ok(affirmative(&line))
}

fn terminal_request(mut detail: Value) -> String {
    // Native file previews are multiline text, not terminal control sequences.
    // Prefix even untrusted lines so they cannot impersonate the approval prompt.
    let preview = detail
        .get_mut("details")
        .and_then(Value::as_object_mut)
        .and_then(|fields| fields.remove("preview"));
    let mut summary = display(&detail.to_string());
    if let Some(Value::String(preview)) = preview {
        summary.push_str("\nPreview:");
        // Bound the rendered output, not just the input: one Unicode scalar
        // can expand to ten ASCII bytes when escaped for the terminal.
        const MAX_RENDERED_LINE: usize = 160;
        const MAX_PREVIEW_LINES: usize = 20;
        for (index, line) in preview.lines().enumerate() {
            if index == MAX_PREVIEW_LINES {
                summary.push_str("\n  | ... (more preview lines omitted)");
                break;
            }
            summary.push_str("\n  | ");
            let escaped = display(line);
            if escaped.len() > MAX_RENDERED_LINE {
                summary.push_str(&escaped[..MAX_RENDERED_LINE]);
                summary.push_str("...");
            } else {
                summary.push_str(&escaped);
            }
        }
    }
    summary
}
fn display(value: &str) -> String {
    value
        .chars()
        .flat_map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                vec![c]
            } else {
                c.escape_default().collect()
            }
        })
        .collect()
}
fn affirmative(line: &str) -> bool {
    line.trim().eq_ignore_ascii_case("y")
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn force_and_ambiguous_override_trust() {
        let mut cfg = ShellConfig::default();
        for trust in [Trust::Auto, Trust::Decision, Trust::Ask] {
            cfg.trust = trust;
            for text in ["", "   ", "git PUSH origin", "git   push origin", "git reset  --hard"] {
                assert!(matches!(shell_route(&cfg, text, false), Route::Ask(_)));
            }
            assert!(matches!(
                shell_route(&cfg, "git status", true),
                Route::Ask(_)
            ));
        }
        let complex = [
            "git status && echo second",
            "rg ../secret",
            "git log\nwhoami",
            "git diff main..HEAD",
            "git commit -m \"msg\"",
        ];
        for trust in [Trust::Auto, Trust::Ask] {
            cfg.trust = trust;
            for text in complex {
                assert!(matches!(shell_route(&cfg, text, false), Route::Ask(_)));
            }
        }
        cfg.trust = Trust::Decision;
        for text in complex {
            assert_eq!(shell_route(&cfg, text, false), Route::Decide);
        }
    }
    #[test]
    fn shortcuts_require_token_boundary() {
        let mut cfg = ShellConfig::default();
        assert_eq!(shell_route(&cfg, "git status", false), Route::Pass);
        for text in ["git status-other", "git diff --output", "cargo testing"] {
            assert_eq!(shell_route(&cfg, text, false), Route::Decide);
        }
        cfg.trust = Trust::Ask;
        assert!(matches!(
            shell_route(&cfg, "git status", false),
            Route::Ask(_)
        ));
    }
    #[test]
    fn preview_lines_are_visible_but_cannot_control_the_terminal() {
        let prompt = terminal_request(
            json!({"tool":"edit","details":{"preview":"Before:\n2: old\nAfter:\n2: \x1b"}}),
        );
        assert!(prompt.contains("\n  | 2: old\n  | After:"));
        assert!(!prompt.contains('\x1b'));
    }

    #[test]
    fn large_unicode_preview_leaves_the_prompt_visible_and_accepts_crlf() {
        let detail =
            json!({"tool":"write","details":{"preview": "🙂漢字\u{202e}".repeat(120).repeat(20)}});
        let mut output = Vec::new();
        prompt(&mut output, "manual approval configured", detail, true).unwrap();
        let output = String::from_utf8(output).unwrap();
        assert!(output.is_ascii());
        assert!(output.len() < 500);
        assert!(output.ends_with("Allow this request? [y/N] (press Enter) "));
        assert!(answer(&b"y\r\n"[..]).unwrap());
        assert!(!answer(&b"n\r\n"[..]).unwrap());
        assert!(!answer(&b"\r\n"[..]).unwrap());
        assert!(!answer(&b""[..]).unwrap());
    }

    #[test]
    fn only_explicit_y_and_no_terminal_escapes() {
        for answer in ["", "\n", "yes", "n", "y x"] {
            assert!(!affirmative(answer));
        }
        assert!(affirmative("Y\r\n"));
        assert!(!display("\x1b[2J\u{202e}").contains('\x1b'));
    }

    #[test]
    fn prompt_respects_terminal_bell_setting() {
        let mut ringing = Vec::new();
        prompt(
            &mut ringing,
            "manual approval configured",
            json!({"tool":"run_shell","command":"echo \x07hi"}),
            true,
        )
        .unwrap();
        let ringing = String::from_utf8(ringing).unwrap();
        assert!(ringing.starts_with('\x07'));
        assert_eq!(ringing.matches('\x07').count(), 1);

        let mut silent = Vec::new();
        prompt(
            &mut silent,
            "manual approval configured",
            json!({"tool":"run_shell","command":"echo \x07hi"}),
            false,
        )
        .unwrap();
        let silent = String::from_utf8(silent).unwrap();
        assert!(!silent.contains('\x07'));
        assert!(silent.starts_with("\nApproval required:"));
    }
}
