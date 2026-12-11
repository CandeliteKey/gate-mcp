//! Opt-in, foreground tunnel processes. Discovery is an announcement, not a
//! reachability check. Dropping a handle requests a kill; prefer `stop` when
//! the caller needs confirmation that the child was reaped.

use crate::config::Provider;
use anyhow::{Context, Result, anyhow, ensure};
use std::{
    net::Ipv4Addr,
    process::{ExitStatus, Stdio},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::{Child, Command},
    sync::mpsc,
    task::JoinSet,
    time::timeout,
};

const DISCOVERY_LIMIT: Duration = Duration::from_secs(30);
const STOP_LIMIT: Duration = Duration::from_secs(5);
const LINE_LIMIT: usize = 8192;
const EXIT_GRACE: Duration = Duration::from_millis(300);

#[derive(Debug)]
enum Announcement {
    Origin(String),
    Diagnostic(&'static str),
}

// Provider output can contain private hostnames and login/enablement links.
// Report known conditions rather than copying arbitrary output to the terminal.
fn funnel_diagnostic(line: &[u8]) -> Option<&'static str> {
    let line = String::from_utf8_lossy(line).to_ascii_lowercase();
    if (line.contains("already")
        && ["configuration", "port", "listener"]
            .iter()
            .any(|s| line.contains(s)))
        || line.contains("address in use")
    {
        Some(
            "Tailscale reported a conflicting listener or configuration. Inspect `tailscale funnel status` before changing anything; the gateway requests foreground HTTPS on port 443.",
        )
    } else if line.contains("not logged in")
        || line.contains("logged out")
        || line.contains("needslogin")
    {
        Some("Tailscale requires login. Check `tailscale status` and sign in before retrying.")
    } else if line.contains("funnel")
        && [
            "not enabled",
            "not available",
            "not allowed",
            "enable funnel",
            "/f/funnel",
        ]
        .iter()
        .any(|s| line.contains(s))
    {
        Some(
            "Tailscale reported a Funnel enablement or permission issue. Check this node's Funnel permissions in your tailnet.",
        )
    } else {
        None
    }
}

pub struct Tunnel {
    child: Child,
    readers: JoinSet<()>,
    public_url: Option<String>,
}

impl Tunnel {
    /// The announced HTTPS origin without a trailing slash, or `None` when
    /// discovery was disabled.
    pub fn public_url(&self) -> Option<&str> {
        self.public_url.as_deref()
    }

    /// Cancellation safe: dropping the wait future does not kill the child
    /// or consume its status. Non-success statuses are returned as values.
    pub async fn wait(&mut self) -> Result<ExitStatus> {
        let status = self
            .child
            .wait()
            .await
            .context("waiting for tunnel provider")?;
        self.readers.shutdown().await;
        Ok(status)
    }

    /// Kill (if still running) and reap the foreground child. May be retried
    /// after cancellation or timeout; never waits for inherited pipes to close.
    pub async fn stop(&mut self) -> Result<()> {
        self.readers.abort_all();
        timeout(STOP_LIMIT, async {
            if self.child.try_wait()?.is_none() {
                self.child.kill().await?;
            }
            self.readers.shutdown().await;
            Ok::<_, std::io::Error>(())
        })
        .await
        .context("timed out stopping tunnel provider")?
        .context("stopping tunnel provider")
    }
}

/// `Provider::None` returns `Ok(None)` without validating the target or
/// spawning anything. Otherwise, `discover` selects whether startup waits
/// for a public origin. Without discovery, spawn success is not readiness.
pub async fn start(provider: Provider, local_url: &str, discover: bool) -> Result<Option<Tunnel>> {
    let mut command = match provider {
        Provider::None => return Ok(None),
        Provider::Cloudflare => {
            let mut c = Command::new("cloudflared");
            c.args(["tunnel", "--url"]);
            c
        }
        Provider::Tailscale => {
            let mut c = Command::new("tailscale");
            c.arg("funnel");
            c
        }
    };
    command.arg(local_origin(local_url)?.as_str());
    launch(command, provider, discover).await.map(Some)
}

fn local_origin(input: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(input).map_err(|_| anyhow!("invalid tunnel target URL"))?;
    let host = url.host_str().unwrap_or_default();
    ensure!(
        url.scheme() == "http"
            && (host == "localhost"
                || host == "[::1]"
                || host.parse::<Ipv4Addr>().is_ok_and(|a| a.is_loopback()))
            && url.username().is_empty()
            && url.password().is_none()
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none(),
        "tunnel target must be a loopback HTTP origin"
    );
    Ok(url)
}

async fn launch(mut command: Command, provider: Provider, discover: bool) -> Result<Tunnel> {
    let mut child = command
        .env_remove("GATE_MCP_OWNER_PASSWORD")
        .env_remove("GATE_MCP_TOKEN")
        .env_remove("GEMINI_API_KEY")
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawning foreground tunnel provider")?;
    let stdout = child.stdout.take().context("missing tunnel stdout")?;
    let stderr = child.stderr.take().context("missing tunnel stderr")?;
    let mut tunnel = Tunnel {
        child,
        readers: JoinSet::new(),
        public_url: None,
    };
    // Each pipe sends at most one diagnostic and one origin.
    let (tx, mut rx) = mpsc::channel(4);
    let tx = discover.then_some(tx);
    tunnel.readers.spawn(drain(stdout, provider, tx.clone()));
    tunnel.readers.spawn(drain(stderr, provider, tx));
    if discover {
        match discover_origin(&mut tunnel.child, &mut rx, provider).await {
            Ok(url) => tunnel.public_url = Some(url),
            Err(err) => {
                tunnel
                    .stop()
                    .await
                    .with_context(|| format!("{err}; tunnel cleanup failed"))?;
                return Err(err);
            }
        }
    }
    Ok(tunnel)
}

async fn next_origin(
    rx: &mut mpsc::Receiver<Announcement>,
    hint: &mut Option<&'static str>,
) -> Option<String> {
    while let Some(event) = rx.recv().await {
        match event {
            Announcement::Origin(url) => return Some(url),
            Announcement::Diagnostic(message) => *hint = Some(message),
        }
    }
    None
}

async fn discover_origin(
    child: &mut Child,
    rx: &mut mpsc::Receiver<Announcement>,
    provider: Provider,
) -> Result<String> {
    let mut hint = None;
    let mut status = None;
    let reason = tokio::select! {
        exited = child.wait() => {
            status = Some(exited?);
            // A fast failure may make wait() ready before either pipe has been read.
            let _ = timeout(EXIT_GRACE, async { while next_origin(rx, &mut hint).await.is_some() {} }).await;
            "provider exited during discovery"
        },
        result = timeout(DISCOVERY_LIMIT, next_origin(rx, &mut hint)) => match result {
            Ok(Some(url)) => {
                status = child.try_wait()?;
                if status.is_none() { return Ok(url); }
                "provider exited during discovery"
            }
            Ok(None) => {
                status = timeout(EXIT_GRACE, child.wait()).await.ok().transpose()?;
                "provider output ended without a public origin"
            }
            Err(_) => "timed out waiting for the public origin",
        },
    };
    let (provider, fallback) = match provider {
        Provider::Tailscale => (
            "Tailscale Funnel",
            "Inspect `tailscale status` and `tailscale funnel status`; check login, Funnel permissions and existing HTTPS listeners.",
        ),
        _ => (
            "Cloudflare Quick Tunnel",
            "Check the cloudflared installation and network connectivity.",
        ),
    };
    let status = status.map_or(String::new(), |s| match s.code() {
        Some(code) => format!(" (exit code {code})"),
        None => format!(" ({s})"),
    });
    Err(anyhow!(
        "{provider}: {reason}{status}. {}",
        hint.unwrap_or(fallback)
    ))
}

async fn drain(
    mut pipe: impl AsyncRead + Unpin,
    provider: Provider,
    mut tx: Option<mpsc::Sender<Announcement>>,
) {
    let mut chunk = [0; 4096];
    let mut line = Vec::new();
    let mut oversized = false;
    let mut sent_hint = false;
    while let Ok(n) = pipe.read(&mut chunk).await {
        if tx.as_ref().is_some_and(|s| s.is_closed()) {
            tx = None;
        }
        if tx.is_some() {
            // Treat CR progress lines and a final unterminated line as records.
            for &b in if n == 0 { b"\n" } else { &chunk[..n] } {
                if matches!(b, b'\r' | b'\n') {
                    if !oversized && let Some(url) = origin_in_line(&line, provider) {
                        if let Some(sender) = tx.take() {
                            let _ = sender.try_send(Announcement::Origin(url));
                        }
                        break;
                    }
                    if !oversized
                        && !sent_hint
                        && provider == Provider::Tailscale
                        && let Some(message) = funnel_diagnostic(&line)
                        && let Some(sender) = &tx
                    {
                        sent_hint = sender.try_send(Announcement::Diagnostic(message)).is_ok();
                    }
                    oversized = false;
                    line.clear();
                } else if line.len() < LINE_LIMIT {
                    line.push(b);
                } else {
                    oversized = true;
                }
            }
        }
        if n == 0 {
            break;
        }
    }
}

fn origin_in_line(line: &[u8], provider: Provider) -> Option<String> {
    // Strip terminal SGR styling only. Do not split on URL punctuation: doing
    // so can turn a userinfo, path, query or spoofed suffix into a valid host.
    let line = String::from_utf8_lossy(line);
    let mut words = line.split_ascii_whitespace();
    words.find_map(|word| {
        let mut token = word.trim_matches(|c| {
            matches!(
                c,
                '|' | '(' | ')' | '[' | ']' | '<' | '>' | '"' | '\'' | ','
            )
        });
        while let Some(style) = token.strip_prefix("\x1b[") {
            let (params, rest) = style.split_once('m')?;
            if !params.bytes().all(|b| b.is_ascii_digit() || b == b';') {
                return None;
            }
            token = rest;
        }
        token = token.trim_end_matches("\x1b[0m");
        let authority = token.strip_prefix("https://")?;
        let authority = authority.strip_suffix('/').unwrap_or(authority);
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
                (host, Some(port.parse::<u16>().ok()?))
            }
            Some(_) => return None,
            None => (authority, None),
        };
        let host = host.to_ascii_lowercase();
        let suffix = match provider {
            Provider::Cloudflare => ".trycloudflare.com",
            Provider::Tailscale => ".ts.net",
            Provider::None => return None,
        };
        if !host.ends_with(suffix)
            || host.len() > 253
            || port == Some(0)
            || !host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return None;
        }
        Some(match port {
            None | Some(443) => format!("https://{host}"),
            Some(port) => format!("https://{host}:{port}"),
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn cloudflare_transcript_and_long_line() {
        let (mut writer, reader) = tokio::io::duplex(256);
        let (tx, mut rx) = mpsc::channel(1);
        let task = tokio::spawn(drain(reader, Provider::Cloudflare, Some(tx)));
        writer.write_all(&vec![b' '; LINE_LIMIT + 1]).await.unwrap();
        writer.write_all(b"https://wrong.trycloudflare.com\r\n2026-01-01T12:00:00Z INF https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/\n2026-01-01T12:00:01Z INF | Your quick Tunnel has been created! Visit it at (it may take some time to be reachable): |\r\n2026-01-01T12:00:01Z INF |  https://bright-").await.unwrap();
        writer
            .write_all(b"bird.trycloudflare.com  |\r\n")
            .await
            .unwrap();
        assert_eq!(
            timeout(Duration::from_secs(5), next_origin(&mut rx, &mut None))
                .await
                .unwrap()
                .as_deref(),
            Some("https://bright-bird.trycloudflare.com")
        );
        writer.write_all(&vec![0xff; LINE_LIMIT * 4]).await.unwrap();
        drop(writer);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn funnel_transcript() {
        let output = b"To enable, visit: https://login.tailscale.com/f/funnel?node=example\nAvailable on the internet:\n\nhttps://desk.tail123.ts.net/\n|-- proxy http://127.0.0.1:3000\n\nPress Ctrl+C to exit.";
        let (tx, mut rx) = mpsc::channel(4);
        drain(&output[..], Provider::Tailscale, Some(tx)).await;
        assert_eq!(
            next_origin(&mut rx, &mut None).await.as_deref(),
            Some("https://desk.tail123.ts.net")
        );
        assert_eq!(
            origin_in_line(
                b"\x1b[1mhttps://Desk.tail123.ts.net:8443/\x1b[0m",
                Provider::Tailscale
            )
            .as_deref(),
            Some("https://desk.tail123.ts.net:8443")
        );
    }

    #[test]
    fn rejects_non_origins_and_wrong_domains() {
        for bad in [
            "http://x.ts.net",
            "https://ts.net",
            "https://notts.net",
            "https://x.ts.net.evil",
            "https://x.ts.net@evil",
            "https://evil@x.ts.net",
            "https://x.ts.net/docs",
            "https://x.ts.net/?secret",
            "https://x.ts.net#secret",
            "https://x.ts.net:65536",
            "https://x.ts.net:0",
            "https://.ts.net",
            "https://a-.ts.net",
            "https://x.trycloudflare.com",
            "https://evil/?next=https://x.ts.net",
        ] {
            assert!(
                origin_in_line(bad.as_bytes(), Provider::Tailscale).is_none(),
                "{bad}"
            );
        }
    }

    #[tokio::test]
    async fn disabled_does_not_require_a_target() {
        assert!(start(Provider::None, "", true).await.unwrap().is_none());
        assert!(local_origin("http://127.0.0.1:3000").is_ok());
        assert!(local_origin("http://[::1]:3000").is_ok());
        assert!(local_origin("http://example.com").is_err());
    }

    // Reuse the test binary as a platform-independent foreground provider.
    #[test]
    #[ignore]
    fn foreground_fixture() {
        if std::env::var("GATE_TUNNEL_TEST_CHILD").as_deref() == Ok("conflict") {
            eprintln!("error: background configuration already exists on port 443 (private-host)");
            std::process::exit(7);
        }
        if std::env::var_os("GATE_TUNNEL_TEST_CHILD").is_some() {
            eprintln!("https://fixture.trycloudflare.com");
            std::thread::sleep(Duration::from_secs(60));
        }
    }

    #[tokio::test]
    async fn conflict_on_fast_exit_reports_status_and_safe_hint() {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--ignored", "--nocapture", "foreground_fixture"])
            .env("GATE_TUNNEL_TEST_CHILD", "conflict");
        let err = timeout(
            Duration::from_secs(5),
            launch(cmd, Provider::Tailscale, true),
        )
        .await
        .unwrap()
        .err()
        .unwrap()
        .to_string();
        assert!(
            err.contains("exit code 7")
                && err.contains("tailscale funnel status")
                && err.contains("conflicting listener"),
            "{err}"
        );
        assert!(!err.contains("private-host"));
    }

    #[tokio::test]
    async fn discovery_requires_an_announcement() {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.arg("--list");
        let result = timeout(
            Duration::from_secs(5),
            launch(cmd, Provider::Tailscale, true),
        )
        .await
        .unwrap();
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn cancel_wait_then_stop_and_reap() {
        for discover in [true, false] {
            let mut cmd = Command::new(std::env::current_exe().unwrap());
            cmd.args(["--ignored", "--nocapture", "foreground_fixture"])
                .env("GATE_TUNNEL_TEST_CHILD", "1");
            let mut tunnel = launch(cmd, Provider::Cloudflare, discover).await.unwrap();
            assert_eq!(
                tunnel.public_url(),
                discover.then_some("https://fixture.trycloudflare.com")
            );
            assert!(
                timeout(Duration::from_millis(20), tunnel.wait())
                    .await
                    .is_err()
            );
            tunnel.stop().await.unwrap();
            assert!(tunnel.child.id().is_none());
            assert!(tunnel.readers.is_empty());
            tunnel.wait().await.unwrap();
            tunnel.stop().await.unwrap();
        }
    }
}
